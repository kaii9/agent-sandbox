package scheduler_test

import (
	"context"
	"fmt"
	"testing"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
)

// BenchmarkSchedulerSelectNodeContention measures mutex contention and allocation
// overhead of SelectNode under concurrent scheduling bursts across 32 nodes.
func BenchmarkSchedulerSelectNodeContention(b *testing.B) {
	sched := scheduler.New(nil, scheduler.Config{})
	ctx := context.Background()
	for i := range 32 {
		_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
			NodeId:         fmt.Sprintf("node-%02d", i),
			GrpcAddr:       fmt.Sprintf("10.0.0.%d:8091", i+1),
			Status:         sandboxv1.NodeStatus_NODE_STATUS_READY,
			ActiveSessions: int32(i % 10),
			MaxSessions:    10000000,
			CpuUsagePct:    float64(i * 2),
			MemUsagePct:    float64(i),
			WarmSlots: []*sandboxv1.WarmPoolSlotStatus{
				{Template: "python3", Available: int32(10000000), TargetMin: 8, TargetMax: 16},
				{Template: "bash-alpine", Available: int32(10000000), TargetMin: 8, TargetMax: 16},
			},
		})
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := sched.SelectNode(ctx, domain.TemplatePython3); err != nil {
				b.Fatal(err)
			}
		}
	})
}
