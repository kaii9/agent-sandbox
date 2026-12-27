package nodeagent

import (
	"context"
	"sync"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
)

// Admission bounds concurrent sandbox executions on a node, queues bursts up to
// maxWaiters / waitTimeout, and supports coordinated graceful Drain on shutdown.
type Admission struct {
	slots       chan struct{}
	waiters     chan struct{}
	waitTimeout time.Duration

	mu       sync.Mutex
	draining bool
	done     chan struct{}
	workCtx  context.Context
	cancel   context.CancelFunc
	active   sync.WaitGroup
}

// NewAdmission initializes a bounded concurrency gate.
func NewAdmission(maxConcurrency, maxWaiters int, waitTimeout time.Duration) *Admission {
	if maxConcurrency < 1 {
		maxConcurrency = 1
	}
	if maxWaiters < 0 {
		maxWaiters = 0
	}
	if waitTimeout <= 0 {
		waitTimeout = 5 * time.Second
	}
	workCtx, cancel := context.WithCancel(context.Background())
	return &Admission{
		slots:       make(chan struct{}, maxConcurrency),
		waiters:     make(chan struct{}, maxWaiters),
		waitTimeout: waitTimeout,
		done:        make(chan struct{}),
		workCtx:     workCtx,
		cancel:      cancel,
	}
}

// Acquire claims an execution slot, returning a derived context that is canceled
// if Drain times out and a release function that must be called exactly once.
func (a *Admission) Acquire(ctx context.Context) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	select {
	case <-a.done:
		return nil, nil, domain.NewError(domain.ErrNodeUnavailable, "sandbox node is draining")
	default:
	}

	select {
	case a.slots <- struct{}{}:
	default:
		if cap(a.waiters) == 0 {
			return nil, nil, domain.NewError(domain.ErrCapacityExhausted, "node execution capacity exhausted")
		}
		select {
		case a.waiters <- struct{}{}:
		default:
			return nil, nil, domain.NewError(domain.ErrCapacityExhausted, "node execution wait queue full")
		}
		timer := time.NewTimer(a.waitTimeout)
		defer timer.Stop()
		select {
		case a.slots <- struct{}{}:
			<-a.waiters
		case <-ctx.Done():
			<-a.waiters
			return nil, nil, ctx.Err()
		case <-a.done:
			<-a.waiters
			return nil, nil, domain.NewError(domain.ErrNodeUnavailable, "sandbox node is draining")
		case <-timer.C:
			<-a.waiters
			return nil, nil, domain.NewError(domain.ErrCapacityExhausted, "timed out waiting for execution slot")
		}
	}

	a.mu.Lock()
	if err := ctx.Err(); err != nil {
		a.mu.Unlock()
		<-a.slots
		return nil, nil, err
	}
	if a.draining {
		a.mu.Unlock()
		<-a.slots
		return nil, nil, domain.NewError(domain.ErrNodeUnavailable, "sandbox node is draining")
	}
	a.active.Add(1)
	a.mu.Unlock()

	workCtx, cancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(a.workCtx, cancel)
	var once sync.Once
	release := func() {
		once.Do(func() {
			stopAfter()
			cancel()
			<-a.slots
			a.active.Done()
		})
	}
	return workCtx, release, nil
}

// BeginDrain stops admitting new executions while allowing in-flight work to finish.
func (a *Admission) BeginDrain() {
	a.mu.Lock()
	if !a.draining {
		a.draining = true
		close(a.done)
	}
	a.mu.Unlock()
}

// Drain waits for all active executions to finish until ctx expires, at which point
// it cancels all remaining in-flight derived contexts.
func (a *Admission) Drain(ctx context.Context) error {
	a.BeginDrain()
	finished := make(chan struct{})
	go func() {
		a.active.Wait()
		close(finished)
	}()
	select {
	case <-finished:
		return nil
	case <-ctx.Done():
		a.cancel()
		return ctx.Err()
	}
}
