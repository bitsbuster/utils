package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	commons "github.com/bitsbuster/utils/v3/errors"
	"github.com/bitsbuster/utils/v3/log"
	"github.com/bitsbuster/utils/v3/postgres"
	"github.com/bitsbuster/utils/v3/types"
	"github.com/jackc/pgx/v5"
)

// These tests need a PostgreSQL without TLS. They are skipped unless
// POSTGRES_TEST_HOST is set, together with POSTGRES_TEST_PORT and
// POSTGRES_TEST_PASSWORD for the user "postgres".
func testConfig(t *testing.T) postgres.Config {
	t.Helper()
	host := os.Getenv("POSTGRES_TEST_HOST")
	if host == "" {
		t.Skip("POSTGRES_TEST_HOST not set")
	}
	port, _ := strconv.Atoi(os.Getenv("POSTGRES_TEST_PORT"))
	return postgres.Config{
		Host: host, Port: port, User: "postgres", Password: os.Getenv("POSTGRES_TEST_PASSWORD"),
		Database: "postgres", SSLMode: "disable",
	}
}

func TestConnectRequiresFields(t *testing.T) {
	if _, err := postgres.Connect(context.Background(), postgres.Config{Host: "localhost"}); err == nil {
		t.Fatal("incomplete configuration accepted")
	}
}

func TestConnectUsesTLSByDefault(t *testing.T) {
	cfg := testConfig(t)
	cfg.SSLMode = ""
	if pool, err := postgres.Connect(context.Background(), cfg); err == nil {
		pool.Close()
		t.Fatal("connected without TLS")
	}
}

func TestPool(t *testing.T) {
	ctx := context.Background()
	pool, err := postgres.Connect(ctx, testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	exec := func(sql string, args ...any) error {
		_, err := pool.Exec(ctx, sql, args...)
		return err
	}
	if err := exec(`DROP TABLE IF EXISTS child, parent`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`CREATE TABLE parent (id uuid PRIMARY KEY, n int NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`CREATE TABLE child (parent_id uuid REFERENCES parent (id))`); err != nil {
		t.Fatal(err)
	}

	id := types.NewSqlUuid()
	insert := `INSERT INTO parent (id, n) VALUES ($1, 0)`
	if err := exec(insert, id); err != nil {
		t.Fatalf("insert SqlUuid: %v", err)
	}
	var back types.SqlUuid
	if err := pool.QueryRow(ctx, `SELECT id FROM parent WHERE id = $1`, id).Scan(&back); err != nil || back != id {
		t.Fatalf("scan SqlUuid = %v, %v", back, err)
	}

	err = exec(insert, id)
	if !postgres.IsUniqueViolation(err) || postgres.ConstraintName(err) != "parent_pkey" {
		t.Errorf("duplicate: %v", err)
	}
	if code := commons.Code(postgres.AsCommonsError(err)); code != commons.ErrorDatabaseDuplicated {
		t.Errorf("duplicate code = %q", code)
	}
	if err := exec(`INSERT INTO child VALUES ($1)`, types.NewSqlUuid()); !postgres.IsForeignKeyViolation(err) {
		t.Errorf("foreign key: %v", err)
	}
	err = pool.QueryRow(ctx, `SELECT id FROM parent WHERE n = 99`).Scan(&back)
	if !postgres.IsNotFound(err) {
		t.Errorf("not found: %v", err)
	}

	t.Run("InTx rolls back on error", func(t *testing.T) {
		failure := errors.New("failure")
		err := postgres.InTx(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE parent SET n = 100`); err != nil {
				return err
			}
			return failure
		})
		var n int
		if !errors.Is(err, failure) {
			t.Fatalf("err = %v", err)
		}
		if err := pool.QueryRow(ctx, `SELECT n FROM parent`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("n = %d, %v", n, err)
		}
	})

	t.Run("InSerializableTx retries conflicts", func(t *testing.T) {
		// Both transactions read before either writes, so one of them must fail once.
		var barrier, done sync.WaitGroup
		barrier.Add(2)
		var mu sync.Mutex
		attempts := 0
		for range 2 {
			done.Add(1)
			go func() {
				defer done.Done()
				first := true
				err := postgres.InSerializableTx(ctx, pool, func(tx pgx.Tx) error {
					mu.Lock()
					attempts++
					mu.Unlock()
					var n int
					if err := tx.QueryRow(ctx, `SELECT n FROM parent`).Scan(&n); err != nil {
						return err
					}
					if first {
						first = false
						barrier.Done()
						barrier.Wait()
					}
					_, err := tx.Exec(ctx, `UPDATE parent SET n = $1`, n+1)
					return err
				})
				if err != nil {
					t.Error(err)
				}
			}()
		}
		done.Wait()
		var n int
		if err := pool.QueryRow(ctx, `SELECT n FROM parent`).Scan(&n); err != nil || n != 2 || attempts < 3 {
			t.Fatalf("n = %d, attempts = %d, %v", n, attempts, err)
		}
	})
}

func TestSlowQueryLog(t *testing.T) {
	cfg := testConfig(t)
	cfg.SlowQuery = 50 * time.Millisecond
	ctx := context.Background()
	pool, err := postgres.Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	var output bytes.Buffer
	previous, level := log.Writer(), log.LogLevel
	log.SetOutput(&output)
	log.LogLevel = log.WARN
	defer func() { log.SetOutput(previous); log.LogLevel = level }()

	if _, err := pool.Exec(ctx, `SELECT pg_sleep(0.1), $1::text`, "secret-value"); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); !strings.Contains(got, "pg_sleep") || strings.Contains(got, "secret-value") {
		t.Errorf("log = %q", got)
	}
}
