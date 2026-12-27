package nodeagent_test

import (
	"context"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
)

func TestAdmissionBoundsConcurrencyWaitersAndDrain(t *testing.T) {
	t.Parallel()

	adm := nodeagent.NewAdmission(1, 1, 80*time.Millisecond)

	// Acquire only available slot.
	workCtx, release1, err := adm.Acquire(context.Background())
	if err != nil {
		t.Fatalf("first Acquire: %v", err)
	}

	// Second caller waits; third caller exceeds maxWaiters=1 and is rejected immediately.
	secondDone := make(chan error, 1)
	go func() {
		_, rel, acqErr := adm.Acquire(context.Background())
		if rel != nil {
			rel()
		}
		secondDone <- acqErr
	}()
	time.Sleep(15 * time.Millisecond)

	if _, _, err := adm.Acquire(context.Background()); err == nil {
		t.Fatal("third concurrent caller should fail with CAPACITY_EXHAUSTED")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrCapacityExhausted {
		t.Fatalf("code = %q, want CAPACITY_EXHAUSTED", code)
	}

	// Release slot 1 so waiter #2 succeeds.
	release1()
	if err := <-secondDone; err != nil {
		t.Fatalf("waiter #2 failed: %v", err)
	}

	// Re-acquire and verify Drain cancels active workCtx on timeout.
	workCtx, release3, err := adm.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer drainCancel()
	if err := adm.Drain(drainCtx); err == nil {
		t.Fatal("expected Drain timeout while slot held")
	}
	select {
	case <-workCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("expected active workCtx to be canceled when Drain times out")
	}
	release3()

	// New callers after Drain are rejected with NODE_UNAVAILABLE.
	if _, _, err := adm.Acquire(context.Background()); err == nil {
		t.Fatal("Acquire after Drain must fail")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrNodeUnavailable {
		t.Fatalf("post-drain code = %q, want NODE_UNAVAILABLE", code)
	}
}
