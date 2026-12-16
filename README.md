# utils

Go helpers for HTTP services: token validation, middleware, database pools, cryptography and logging.

> **Security: upgrade from v2.** Token validation before v2.1.2 has serious flaws. Move to v3, or to v2.1.2 if you cannot migrate yet. See the [release notes](RELEASE_NOTES.md).

## Install

Go 1.26 or later.

```sh
go get github.com/bitsbuster/utils/v3
```

## Packages

| Package | What it has |
|---|---|
| `rest` | JSON responses, request decoding, pagination and streaming |
| `rest/interceptor` | Middleware for OIDC and JWT authentication, idempotency, request logging and panic recovery |
| `rest/oidc` | OpenID Connect token verification and introspection |
| `rest/jwt` | Creation and validation of your own RSA-signed tokens |
| `postgres` | PostgreSQL pools on pgx, transactions, error checks and slow query log |
| `database` | `database/sql` pools for MySQL and PostgreSQL |
| `crypto` | AES-GCM, RSA, ECDSA and one-time codes |
| `log` | Levelled logging, as text or JSON |
| `errors` | Errors with a code and a message |
| `net` | HTTP server start and shutdown |
| `types` | UUID and short date types |
| `arrays`, `cache`, `contextkeys`, `decoder`, `pointer` | Small helpers |
| root (`utils`) | Passwords, random strings, text cleanup and validation |

## Authentication with OpenID Connect

`OIDCInterceptor` checks the signature, issuer and expiration of the bearer token before calling your handler.

```go
client, err := oidc.NewClient(oidc.Config{
	Issuers:  []string{"https://sso.example.com/realms/app"},
	Audience: "my-api",
})
if err != nil {
	return err
}

protected := interceptor.OIDCInterceptor(interceptor.OIDCConfig{
	Client:         client,
	RequiredScopes: []string{"orders:read"},
	InjectClaims:   true,
}, ordersHandler)
```

Inside the handler, `interceptor.GetOIDCClaims(r)` returns the claims.

To accept several issuers, list them in `Issuers`, or use `IssuerPatterns` with regular expressions that match the whole issuer.

### Loading issuers at run time

Set `Resolve` instead of the fields above to read issuers from a database or a configuration service. Each one can have its own client credentials and audience.

```go
client, err := oidc.NewClient(oidc.Config{
	Resolve: func(ctx context.Context, issuer string) (oidc.Provider, error) {
		return providers.Find(ctx, issuer)
	},
})
```

The issuer has not been verified when `Resolve` receives it. Look it up by exact match and return an error for anything you have not registered. The function runs for every token, so cache slow lookups.

### Introspection

With `UseIntrospection: true` the provider is asked about every token, which also detects revoked ones. It needs `ClientID` and `ClientSecret`.

## PostgreSQL

The `postgres` package returns a plain [pgx](https://github.com/jackc/pgx) pool, so everything pgx offers is available.

```go
pool, err := postgres.Connect(ctx, postgres.Config{
	Host:      "db.example.com",
	User:      "app",
	Password:  os.Getenv("DB_PASSWORD"),
	Database:  "app",
	SlowQuery: 200 * time.Millisecond,
})
if err != nil {
	return err
}
defer pool.Close()

err = postgres.InTx(ctx, pool, func(tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "UPDATE orders SET paid = true WHERE id = $1", id)
	return err
})
if postgres.IsUniqueViolation(err) {
	// postgres.ConstraintName(err) says which one
}
```

TLS is verified by default (`sslmode=verify-full`). For a local database set `SSLMode: "disable"`.

`InSerializableTx` runs the function again when PostgreSQL aborts the transaction because of a conflict, so it must not have side effects outside the database.

Slow queries are logged with level `WARN`, which the default level `ERROR` hides: set `log.LogLevel = log.WARN` to see them. Arguments are never logged.

To read rows into structs use `pgx.CollectRows`.

## MySQL and database/sql

```go
pool, err := database.CreateDbPool(database.DbConfig{
	Driver: database.DB_DRIVER_MYSQL,
	Host:   "localhost",
	Port:   3306,
	User:   "app",
	Pass:   os.Getenv("DB_PASSWORD"),
	DBName: "app",
})
if err != nil {
	return err
}
defer pool.Close()

tx, err := pool.BeginEnhacedTx(ctx)
if err != nil {
	return err
}
defer tx.Rollback() // does nothing after Commit

if _, err := tx.Exec("UPDATE orders SET paid = true WHERE id = ?", id); err != nil {
	return database.GetSqlError(err)
}
return tx.Commit()
```

This package also connects to PostgreSQL, always with `sslmode=disable` and without escaping the user and password. Use `postgres` instead.

## Known issues

See [the list in the release notes](RELEASE_NOTES.md#known-issues).

## Tests

```sh
go test ./...
```

The `postgres` tests that need a database are skipped unless `POSTGRES_TEST_HOST` is set:

```sh
docker run -d --rm --name utils-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:5432:5432 postgres:17-alpine
POSTGRES_TEST_HOST=127.0.0.1 POSTGRES_TEST_PASSWORD=test go test ./postgres/
```

The tests in `crypto` read keys from a fixed local path and fail on other machines.

## License

[MIT](LICENSE)
