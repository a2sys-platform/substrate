package atepg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"

	"go.ate.dev/substrate/internal/apierror"
)

// statusCode is the code the server answers err with: ateinterceptors turns an
// error that is not an apierror into Internal.
func statusCode(err error) codes.Code {
	if s, ok := apierror.FromError(err); ok {
		return s.Code()
	}
	return codes.Internal
}

func TestMarkRetrySafe(t *testing.T) {
	_, connectErr := pgconn.Connect(t.Context(), "postgres://atepg@127.0.0.1:1/atepg?connect_timeout=1")
	if !errors.As(connectErr, new(*pgconn.ConnectError)) {
		t.Fatalf("connecting to a closed port: %v, want a ConnectError", connectErr)
	}
	terminated := &pgconn.PgError{Code: "57P01", Message: "terminating connection due to administrator command"}
	unique := &pgconn.PgError{Code: "23505"}
	eof := fmt.Errorf("failed to receive message: %w", io.ErrUnexpectedEOF)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name      string
		ctx       context.Context
		err       error
		unchanged bool
		want      codes.Code
	}{
		{"connect failure before a write", t.Context(), connectErr, false, codes.Unavailable},
		{"connect failure before a read", t.Context(), connectErr, true, codes.Unavailable},
		{"terminated connection during a read", t.Context(), terminated, true, codes.Unavailable},
		{"terminated connection during COMMIT or a write", t.Context(), terminated, false, codes.Internal},
		{"lost connection during a read", t.Context(), eof, true, codes.Unavailable},
		{"lost connection during COMMIT or a write", t.Context(), eof, false, codes.Internal},
		{"statement rejected", t.Context(), unique, true, codes.Internal},
		{"caller's context ended", canceled, connectErr, true, codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := statusCode(markRetrySafe(tc.ctx, tc.err, tc.unchanged)); got != tc.want {
				t.Errorf("code = %v, want %v", got, tc.want)
			}
		})
	}

	if err := markRetrySafe(t.Context(), pgx.ErrNoRows, true); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("markRetrySafe(ErrNoRows) = %v, want ErrNoRows kept", err)
	}
}

func TestReadOnly(t *testing.T) {
	for sql, want := range map[string]bool{
		"SELECT proto FROM actors":           true,
		"\n\t  select 1":                     true,
		"INSERT INTO actors VALUES ($1)":     false,
		"UPDATE actors SET proto = $1":       false,
		"DELETE FROM leases WHERE key = $1":  false,
		"WITH d AS (DELETE FROM t) SELECT 1": false,
		"SEL":                                false,
	} {
		if got := readOnly(sql); got != want {
			t.Errorf("readOnly(%q) = %v, want %v", sql, got, want)
		}
	}
}

// TestRetrySafePoolUnreachable checks that a request that cannot reach
// PostgreSQL is Unavailable whether it reads or writes.
func TestRetrySafePoolUnreachable(t *testing.T) {
	raw, err := pgxpool.New(t.Context(), "postgres://atepg:atepg@127.0.0.1:1/atepg?connect_timeout=1")
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(raw.Close)
	pool := retrySafePool{raw}

	var one int
	if got := statusCode(pool.QueryRow(t.Context(), "SELECT 1").Scan(&one)); got != codes.Unavailable {
		t.Errorf("read code = %v, want Unavailable", got)
	}
	if _, err := pool.Exec(t.Context(), "DELETE FROM leases"); statusCode(err) != codes.Unavailable {
		t.Errorf("write code = %v, want Unavailable", statusCode(err))
	}
	if _, err := pool.Begin(t.Context()); statusCode(err) != codes.Unavailable {
		t.Errorf("begin code = %v, want Unavailable", statusCode(err))
	}
}

// TestRetrySafePoolTerminatedConnection checks a pooled connection whose
// backend PostgreSQL ended, as a database restart does: a read and a statement
// inside a transaction are Unavailable.
func TestRetrySafePoolTerminatedConnection(t *testing.T) {
	admin := requirePool(t)
	config, err := pgxpool.ParseConfig(containerDSN)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	config.MaxConns = 1
	config.ConnConfig.RuntimeParams["application_name"] = "retrysafe-test"
	raw, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	t.Cleanup(raw.Close)
	pool := retrySafePool{raw}

	terminate := func(t *testing.T) {
		t.Helper()
		if err := pool.Ping(t.Context()); err != nil {
			t.Fatalf("Ping: %v", err)
		}
		var n int
		if err := admin.QueryRow(t.Context(), `SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name = 'retrysafe-test'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("terminating the pooled backend: n=%d err=%v", n, err)
		}
	}

	t.Run("read", func(t *testing.T) {
		terminate(t)
		var one int
		if got := statusCode(pool.QueryRow(t.Context(), "SELECT 1").Scan(&one)); got != codes.Unavailable {
			t.Errorf("code = %v, want Unavailable", got)
		}
	})
	t.Run("statement in a transaction", func(t *testing.T) {
		tx, err := pool.Begin(t.Context())
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		defer tx.Rollback(context.Background()) //nolint:errcheck // the connection is gone.
		var pid int
		if err := admin.QueryRow(t.Context(), `SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name = 'retrysafe-test'`).Scan(&pid); err != nil || pid != 1 {
			t.Fatalf("terminating the transaction's backend: n=%d err=%v", pid, err)
		}
		if _, err := tx.Exec(t.Context(), "SELECT 1"); statusCode(err) != codes.Unavailable {
			t.Errorf("code = %v, want Unavailable (err %v)", statusCode(err), err)
		}
	})
}
