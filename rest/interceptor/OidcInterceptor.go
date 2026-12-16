package interceptor

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/bitsbuster/utils/v3/log"
	"github.com/bitsbuster/utils/v3/rest/oidc"
)

// OIDCConfig configures OIDCInterceptor.
type OIDCConfig struct {
	Client *oidc.Client
	// UseIntrospection asks the provider about every token. Otherwise the
	// signature is verified locally against the provider's JWKS.
	UseIntrospection bool
	RequiredScopes   []string
	// InjectClaims stores the claims in the request context, see GetOIDCClaims.
	InjectClaims bool
}

type ctxKey string

const oidcClaimsKey ctxKey = "oidc_claims"

// OIDCInterceptor only lets through requests carrying a valid bearer token.
func OIDCInterceptor(cfg OIDCConfig, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, found := strings.Cut(r.Header.Get(AUTHORIZATION), " ")
		if !found || !strings.EqualFold(scheme, "bearer") {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		token = strings.TrimSpace(token)
		ctx := r.Context()

		var claims map[string]any
		var scopes []string
		var err error
		if cfg.UseIntrospection {
			var result *oidc.IntrospectionResult
			if result, err = cfg.Client.Introspect(ctx, token); err == nil {
				claims, scopes = result.Claims, result.Scopes
			}
		} else if claims, err = cfg.Client.Verify(ctx, token); err == nil {
			scope, _ := claims["scope"].(string)
			scopes = strings.Fields(scope)
		}
		if err != nil {
			log.Errorf(&ctx, "token validation failed: %v", err)
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		for _, required := range cfg.RequiredScopes {
			if !slices.Contains(scopes, required) {
				log.Errorf(&ctx, "missing required scope: %s", required)
				http.Error(w, "insufficient scope", http.StatusForbidden)
				return
			}
		}

		if cfg.InjectClaims {
			r = r.WithContext(context.WithValue(ctx, oidcClaimsKey, claims))
		}
		next.ServeHTTP(w, r)
	})
}

// GetOIDCClaims returns the claims stored by OIDCInterceptor.
func GetOIDCClaims(r *http.Request) (map[string]any, bool) {
	claims, ok := r.Context().Value(oidcClaimsKey).(map[string]any)
	return claims, ok
}
