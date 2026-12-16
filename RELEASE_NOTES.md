# Release notes

## v3.1.0 (unreleased)

No signature changes. The `log` package now builds its entries with `log/slog`.

- JSON entries include `request_id` when the context carries one.
- `Errorln` and the other `ln` functions print their arguments separated by spaces, without the square brackets. Text entries end in `request_id=...`.
- In JSON, the order of the fields changes; their names do not.
- Entries below the log level are discarded before they are formatted.
- `interceptor.GetRequestID` returned `UNKNOWN` for every request. It now returns the id.

## v3.0.0 (2026-12-16)

v3 fixes several security problems in token validation. If your service uses `OIDCInterceptor` or `JwtInterceptor` from v2, plan the upgrade soon. If you cannot migrate yet, update to v2.1.2, which fixes the signature, issuer and header problems without removing anything from the v2 API. It requires Go 1.25, issuer patterns must now match the whole issuer, and expiration is still checked only with `CheckExpiration` enabled.

### Security fixes

- `OIDCInterceptor` without introspection never checked the token signature, so a forged, unsigned token was accepted. The signature is now verified against the provider's JWKS.
- A token with an unknown `kid` passed `ValidateKID`. It is now rejected.
- Issuer patterns were not anchored. A crafted issuer could pass the check and, with introspection on, receive your `ClientID` and `ClientSecret`. Issuers are now matched in full.
- `JwtInterceptor` appended the identity headers (`jti`, `User-Id`, `User-Name`, `Customer-Id`, `Service-Id`) to whatever the client had sent, and handlers read the client's value. Incoming values are now removed. Routes that do not go through `JwtInterceptor` still receive them as sent.
- The elapsed time interceptor now overwrites `Remote-Ip` too.
- The database password and bearer tokens are no longer written to the logs.
- `golang.org/x/text` is updated to 0.45.0, which fixes an infinite loop reachable through `RemoveDiacritics` (GO-2026-5970).

### New

- A `postgres` package built on pgx: pool with verified TLS by default, transactions with retry on serialization conflicts, error checks and slow query log.

### Other fixes

- `SqlUuid` can now be read from a PostgreSQL `uuid` column.

- `VerifyToken` panicked when no database connection was configured.
- Three log calls used format verbs with the wrong function, which made `go vet` fail.

### Breaking changes

The module path is now `github.com/bitsbuster/utils/v3`, and Go 1.26 or later is required.

| v2 | v3 |
|---|---|
| `oidc.OidcClient(cfg)` | `oidc.NewClient(cfg)` |
| `Config.Issuers` holds regular expressions | `Config.Issuers` holds literal values; expressions go in `Config.IssuerPatterns` |
| `Config.LeewaySeconds int64` | `Config.Leeway time.Duration` |
| `Client.Introspect(token)` | `Client.Introspect(ctx, token)` |
| `Client.ValidateIssuer`, `CheckExpiration`, `ValidateKID`, `DecodeClaims` | `Client.Verify(ctx, token)` |
| `OIDCConfig.CheckExpiration`, `ExpirationLeeway`, `ValidateKID` | removed, these checks always run |
| `oidc.Endpoints` | no longer exported |
| `database.DB_DRIVER_POSTGRES` | removed, use `postgres.Connect`, which returns a pgx pool and verifies TLS by default |

Behaviour also changes in these cases:

- Tokens must carry `exp` and `kid`, and be signed with an RS, PS or ES algorithm.
- `RequiredScopes` applies with and without introspection.
- The provider's discovery document must declare the same issuer as the token. It no longer needs an introspection endpoint unless you use introspection.
- `OIDCInterceptor` answers `invalid token` for any validation failure, where v2 gave a different message for issuer, expiry and `kid`.
- `VerifyToken` always calls your token validator, and returns an error if you pass none.

`Config.Resolve` is new. Use it instead of `Issuers` to decide at run time which issuers you accept, each with its own client credentials and audience:

```go
client, err := oidc.NewClient(oidc.Config{
	Resolve: func(ctx context.Context, issuer string) (oidc.Provider, error) {
		return repo.FindProvider(ctx, issuer) // exact match, error if unknown
	},
})
```

`Config.Audience` is new and optional. When set, the `aud` claim has to include it, also in introspection responses.

### Upgrading

```go
client, err := oidc.NewClient(oidc.Config{
	Issuers:  []string{"https://login.example.com"},
	Audience: "my-api",
})
if err != nil {
	return err
}

handler := interceptor.OIDCInterceptor(interceptor.OIDCConfig{
	Client:       client,
	InjectClaims: true,
}, next)
```

### Known issues

- The tests in `crypto` read keys from a fixed local path and fail on other machines.
- `GetSqlError` does not detect duplicate entries in MySQL.
- `RsaParsePublicKeyFromPEM` cannot read the public key produced by `RSACreatePairToPemFiles`.
- PBKDF2 (1,000 iterations) and bcrypt (cost 5) are set too low.

Vulnerabilities in the Go standard library depend on the toolchain that builds your service. Use the latest patch release.
