package telemetry

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

// DBPoolCollector exposes pgxpool connection statistics to Prometheus on each
// scrape without background polling goroutines.
type DBPoolCollector struct {
	statFn   func() *pgxpool.Stat
	acquired *prometheus.Desc
	idle     *prometheus.Desc
	total    *prometheus.Desc
	maxConns *prometheus.Desc
}

// NewDBPoolCollector builds a collector for a pgxpool Stat provider.
func NewDBPoolCollector(statFn func() *pgxpool.Stat) *DBPoolCollector {
	return &DBPoolCollector{
		statFn: statFn,
		acquired: prometheus.NewDesc(
			"agent_sandbox_db_pool_acquired_conns",
			"Number of currently acquired connections in the PostgreSQL pool.",
			nil, nil,
		),
		idle: prometheus.NewDesc(
			"agent_sandbox_db_pool_idle_conns",
			"Number of currently idle connections in the PostgreSQL pool.",
			nil, nil,
		),
		total: prometheus.NewDesc(
			"agent_sandbox_db_pool_total_conns",
			"Total number of connections currently open in the PostgreSQL pool.",
			nil, nil,
		),
		maxConns: prometheus.NewDesc(
			"agent_sandbox_db_pool_max_conns",
			"Configured maximum connection count for the PostgreSQL pool.",
			nil, nil,
		),
	}
}

func (c *DBPoolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.acquired
	ch <- c.idle
	ch <- c.total
	ch <- c.maxConns
}

func (c *DBPoolCollector) Collect(ch chan<- prometheus.Metric) {
	if c == nil || c.statFn == nil {
		return
	}
	stat := c.statFn()
	if stat == nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(c.acquired, prometheus.GaugeValue, float64(stat.AcquiredConns()))
	ch <- prometheus.MustNewConstMetric(c.idle, prometheus.GaugeValue, float64(stat.IdleConns()))
	ch <- prometheus.MustNewConstMetric(c.total, prometheus.GaugeValue, float64(stat.TotalConns()))
	ch <- prometheus.MustNewConstMetric(c.maxConns, prometheus.GaugeValue, float64(stat.MaxConns()))
}
