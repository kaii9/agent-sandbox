//go:build integration

package store_test

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kaii9/agent-sandbox/internal/store"
)

func newIntegrationPostgresStore(t *testing.T) store.Store {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	if _, err := pool.Exec(ctx, `DROP TABLE IF EXISTS idempotency_keys, exec_runs, sessions, nodes, schema_migrations CASCADE`); err != nil {
		pool.Close()
		t.Fatalf("reset test schema: %v", err)
	}
	applied, err := store.ApplyMigrations(ctx, pool)
	if err != nil {
		pool.Close()
		t.Fatalf("ApplyMigrations: %v", err)
	}
	if applied < 1 {
		pool.Close()
		t.Fatalf("expected >=1 migration applied, got %d", applied)
	}
	// Verify second run is idempotent.
	appliedAgain, err := store.ApplyMigrations(ctx, pool)
	if err != nil || appliedAgain != 0 {
		pool.Close()
		t.Fatalf("idempotent ApplyMigrations = %d, %v; want 0, nil", appliedAgain, err)
	}
	t.Cleanup(pool.Close)
	return store.NewPostgresStoreFromPool(pool)
}

func TestPostgresStoreConformance(t *testing.T) {
	runStoreConformanceSuite(t, newIntegrationPostgresStore)
}
