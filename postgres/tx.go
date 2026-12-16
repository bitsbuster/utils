package postgres

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
)

const maxAttempts = 5

// Beginner is implemented by *pgxpool.Pool, *pgx.Conn and pgx.Tx.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// TxBeginner is implemented by *pgxpool.Pool and *pgx.Conn.
type TxBeginner interface {
	BeginTx(ctx context.Context, options pgx.TxOptions) (pgx.Tx, error)
}

// InTx runs fn in a transaction, committing if it returns nil and rolling back
// if it returns an error or panics.
func InTx(ctx context.Context, db Beginner, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, db, fn)
}

// InSerializableTx is InTx with serializable isolation. When PostgreSQL aborts
// the transaction because of a conflict or a deadlock, it is run again, up to
// five times. fn must therefore be safe to repeat: no side effects outside the
// database, and return the errors of its queries.
func InSerializableTx(ctx context.Context, db TxBeginner, fn func(pgx.Tx) error) error {
	options := pgx.TxOptions{IsoLevel: pgx.Serializable}
	for attempt := 1; ; attempt++ {
		err := pgx.BeginTxFunc(ctx, db, options, fn)
		if err == nil || attempt == maxAttempts || !IsRetryable(err) {
			return err
		}
		// Random wait, longer every time, so the competing transactions spread out.
		wait := time.Duration(rand.IntN(10*attempt)+1) * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}
