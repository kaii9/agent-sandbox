package nodeagent

import (
	"os"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
)

type cpuTimes struct {
	total uint64
	idle  uint64
}

// resourceSampler collects host CPU and memory utilization percentages for
// Sandbox Node heartbeats so the Control Plane scheduler tie-breaker uses live
// host pressure. On Linux it reads /proc/stat (delta) and /proc/meminfo; on
// non-Linux dev hosts it falls back safely to Go runtime heap stats.
type resourceSampler struct {
	mu      sync.Mutex
	hasPrev bool
	prevCPU cpuTimes
}

func newResourceSampler() *resourceSampler {
	s := &resourceSampler{}
	// Seed initial /proc/stat baseline on Linux so the very first heartbeat
	// already has a reference window.
	if goruntime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/stat"); err == nil {
			if ct, ok := parseProcStat(string(raw)); ok {
				s.prevCPU = ct
				s.hasPrev = true
			}
		}
	}
	return s
}

func (s *resourceSampler) Sample() (cpuPct, memPct float64) {
	if goruntime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/stat"); err == nil {
			if cur, ok := parseProcStat(string(raw)); ok {
				s.mu.Lock()
				if s.hasPrev && cur.total > s.prevCPU.total {
					totalDelta := float64(cur.total - s.prevCPU.total)
					idleDelta := float64(0)
					if cur.idle > s.prevCPU.idle {
						idleDelta = float64(cur.idle - s.prevCPU.idle)
					}
					cpuPct = clampPct((totalDelta - idleDelta) / totalDelta * 100.0)
				}
				s.prevCPU = cur
				s.hasPrev = true
				s.mu.Unlock()
			}
		}
		if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
			if pct, ok := parseProcMeminfo(string(raw)); ok {
				memPct = pct
			}
		}
		return cpuPct, memPct
	}

	// Non-Linux local dev fallback: report Go process heap utilization safely.
	var ms goruntime.MemStats
	goruntime.ReadMemStats(&ms)
	if ms.HeapSys > 0 {
		memPct = clampPct(float64(ms.HeapInuse) / float64(ms.HeapSys) * 100.0)
	}
	return 0, memPct
}

// parseProcStat extracts aggregate CPU jiffies (total and idle+iowait) from
// Linux /proc/stat content.
func parseProcStat(content string) (cpuTimes, bool) {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return cpuTimes{}, false
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			total += v
			if i == 4 || i == 5 { // idle + iowait
				idle += v
			}
		}
		return cpuTimes{total: total, idle: idle}, true
	}
	return cpuTimes{}, false
}

// parseProcMeminfo computes memory utilization percentage from Linux /proc/meminfo.
func parseProcMeminfo(content string) (float64, bool) {
	var totalKB, availKB, freeKB, buffersKB, cachedKB uint64
	var hasTotal, hasAvail bool
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
			hasTotal = true
		case "MemAvailable:":
			availKB = val
			hasAvail = true
		case "MemFree:":
			freeKB = val
		case "Buffers:":
			buffersKB = val
		case "Cached:":
			cachedKB = val
		}
	}
	if !hasTotal || totalKB == 0 {
		return 0, false
	}
	if !hasAvail {
		availKB = freeKB + buffersKB + cachedKB
	}
	if availKB >= totalKB {
		return 0, true
	}
	return clampPct(float64(totalKB-availKB) / float64(totalKB) * 100.0), true
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
