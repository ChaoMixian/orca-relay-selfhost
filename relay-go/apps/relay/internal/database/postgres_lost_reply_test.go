package database

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// A lost reply is pg's query_timeout firing: the statement's reply never
// arrived.
func readTimeoutError() error { return errors.New(PostgresReadTimeoutMessage) }

type fakePoolClient struct {
	timesOut   func(string) bool
	statements []string
	released   []error
}

func (c *fakePoolClient) Query(_ context.Context, sqlText string, _ []any) (PgQueryResult, error) {
	c.statements = append(c.statements, sqlText)
	if c.timesOut(sqlText) {
		return PgQueryResult{}, readTimeoutError()
	}
	return PgQueryResult{Rows: []SqlRow{{"one": 1}}, RowCount: 1}, nil
}

func (c *fakePoolClient) SimpleQuery(_ context.Context, sqlText string) error {
	c.statements = append(c.statements, sqlText)
	if c.timesOut(sqlText) {
		return readTimeoutError()
	}
	return nil
}

func (c *fakePoolClient) EscapeLiteral(value string) string { return value }
func (c *fakePoolClient) Release(err error)                 { c.released = append(c.released, err) }
func (c *fakePoolClient) ConnectionKey() any                { return c }

type fakePool struct {
	mu      sync.Mutex
	clients []*fakePoolClient
	factory func() *fakePoolClient
}

func (p *fakePool) Acquire(context.Context) (pgQueryClient, error) {
	client := p.factory()
	p.mu.Lock()
	p.clients = append(p.clients, client)
	p.mu.Unlock()
	return client, nil
}

func (p *fakePool) MaxConns() int32      { return 10 }
func (p *fakePool) Metrics() PoolMetrics { return PoolMetrics{TotalCount: 1} }
func (p *fakePool) Close()               {}

func databaseOver(timesOut func(string) bool) (*PostgresDatabase, *fakePool) {
	pool := &fakePool{}
	pool.factory = func() *fakePoolClient {
		return &fakePoolClient{timesOut: timesOut}
	}
	return NewPostgresDatabase(pool, nil, PostgresDatabaseOptions{}), pool
}

func TestLostPostgresReply(t *testing.T) {
	ctx := context.Background()

	t.Run("never commits after an operation that caught the timeout and carried on", func(t *testing.T) {
		database, pool := databaseOver(func(sqlText string) bool {
			return sqlText == "UPDATE cells SET n = n + 1"
		})
		failure := database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
			_, _ = transaction.Query(ctx, "UPDATE cells SET n = n + 1", nil)
			// Every later statement on the poisoned transaction fails at once,
			// unsent.
			if _, err := transaction.Query(ctx, "SELECT 1", nil); !IsPostgresReadTimeout(err) {
				t.Fatalf("expected read timeout, got %v", err)
			}
			return nil
		}, nil)
		if !IsPostgresReadTimeout(failure) {
			t.Fatalf("expected read timeout, got %v", failure)
		}
		if len(pool.clients) != 1 {
			t.Fatalf("got %d clients, want 1", len(pool.clients))
		}
		client := pool.clients[0]
		want := []string{"BEGIN", "UPDATE cells SET n = n + 1"}
		if !equalStrings(client.statements, want) {
			t.Fatalf("got statements %v, want %v", client.statements, want)
		}
		if len(client.released) != 1 || !IsPostgresReadTimeout(client.released[0]) {
			t.Fatalf("got releases %v, want one read timeout", client.released)
		}
	})

	t.Run("treats a lost COMMIT reply as an unknown outcome: no ROLLBACK, no retry", func(t *testing.T) {
		database, pool := databaseOver(func(sqlText string) bool { return sqlText == "COMMIT" })
		err := database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
			_, queryErr := transaction.Query(ctx, "SELECT 1", nil)
			return queryErr
		}, nil)
		if !IsPostgresReadTimeout(err) {
			t.Fatalf("expected read timeout, got %v", err)
		}
		if len(pool.clients) != 1 {
			t.Fatalf("got %d clients, want 1", len(pool.clients))
		}
		client := pool.clients[0]
		want := []string{"BEGIN", "SELECT 1", "COMMIT"}
		if !equalStrings(client.statements, want) {
			t.Fatalf("got statements %v, want %v", client.statements, want)
		}
		if len(client.released) != 1 || !IsPostgresReadTimeout(client.released[0]) {
			t.Fatalf("got releases %v, want one read timeout", client.released)
		}
	})
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
