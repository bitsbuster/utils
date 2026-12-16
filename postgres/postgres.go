// Package postgres has helpers to use PostgreSQL through pgx.
package postgres

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultPort           = 5432
	defaultConnectTimeout = 5 * time.Second
	defaultSSLMode        = "verify-full"
)

// Config describes a connection pool. Host, User and Database are required.
type Config struct {
	Host     string
	Port     int // 5432 if zero
	User     string
	Password string
	Database string

	// SSLMode is any libpq sslmode. It is "verify-full" if empty, which checks
	// both the server certificate and its host name. Use "disable" only on a
	// trusted network, such as a local database.
	SSLMode string
	// SSLRootCert is the path of the CA certificate, if the system ones are not enough.
	SSLRootCert string
	// TLS, if set, is used as given and SSLMode and SSLRootCert are ignored.
	// An empty ServerName is filled in with Host.
	TLS *tls.Config

	// Zero values keep the pgxpool defaults.
	MaxConns        int32
	MinConns        int32
	MaxConnLifetime time.Duration

	// ConnectTimeout bounds every new connection, 5 seconds if zero.
	ConnectTimeout time.Duration
	// SlowQuery, if set, logs with level WARN the queries that take at least this long.
	SlowQuery time.Duration
}

// Connect opens a pool and checks that the database answers. Close the pool when done.
func Connect(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	poolConfig, err := cfg.poolConfig()
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("creating pool: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, poolConfig.ConnConfig.ConnectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connecting to %s: %w", cfg.Host, err)
	}
	return pool, nil
}

func (c Config) poolConfig() (*pgxpool.Config, error) {
	if c.Host == "" || c.User == "" || c.Database == "" {
		return nil, errors.New("Host, User and Database are required")
	}
	port := c.Port
	if port == 0 {
		port = defaultPort
	}
	query := url.Values{}
	sslMode := c.SSLMode
	if c.TLS != nil {
		sslMode = "require"
	} else if sslMode == "" {
		sslMode = defaultSSLMode
	}
	query.Set("sslmode", sslMode)
	if c.SSLRootCert != "" && c.TLS == nil {
		query.Set("sslrootcert", c.SSLRootCert)
	}
	dsn := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(c.User, c.Password),
		Host:     net.JoinHostPort(c.Host, strconv.Itoa(port)),
		Path:     "/" + c.Database,
		RawQuery: query.Encode(),
	}

	poolConfig, err := pgxpool.ParseConfig(dsn.String())
	if err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if c.TLS != nil {
		tlsConfig := c.TLS.Clone()
		if tlsConfig.ServerName == "" {
			tlsConfig.ServerName = c.Host
		}
		poolConfig.ConnConfig.TLSConfig = tlsConfig
		poolConfig.ConnConfig.Fallbacks = nil
	}
	if c.MaxConns > 0 {
		poolConfig.MaxConns = c.MaxConns
	}
	if c.MinConns > 0 {
		poolConfig.MinConns = c.MinConns
	}
	if c.MaxConnLifetime > 0 {
		poolConfig.MaxConnLifetime = c.MaxConnLifetime
	}
	poolConfig.ConnConfig.ConnectTimeout = c.ConnectTimeout
	if c.ConnectTimeout <= 0 {
		poolConfig.ConnConfig.ConnectTimeout = defaultConnectTimeout
	}
	if c.SlowQuery > 0 {
		poolConfig.ConnConfig.Tracer = slowQueryTracer{threshold: c.SlowQuery}
	}
	return poolConfig, nil
}
