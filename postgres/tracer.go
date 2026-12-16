package postgres

import (
	"context"
	"time"

	"github.com/bitsbuster/utils/v3/log"
	"github.com/jackc/pgx/v5"
)

type traceKey struct{}

type traceData struct {
	sql   string
	start time.Time
}

// slowQueryTracer logs the SQL of slow queries. The arguments are left out
// because they may hold personal data or secrets.
type slowQueryTracer struct {
	threshold time.Duration
}

func (t slowQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, traceKey{}, traceData{sql: data.SQL, start: time.Now()})
}

func (t slowQueryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	data, ok := ctx.Value(traceKey{}).(traceData)
	if !ok {
		return
	}
	if elapsed := time.Since(data.start); elapsed >= t.threshold {
		log.Warnf(&ctx, "slow query (%s): %s", elapsed.Round(time.Millisecond), data.sql)
	}
}
