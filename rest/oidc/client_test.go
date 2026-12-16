package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitsbuster/utils/v3/rest/oidc"
	"github.com/golang-jwt/jwt/v5"
)

type provider struct {
	*httptest.Server
	key            *rsa.PrivateKey
	introspections atomic.Int32
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &provider{key: key}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "k1", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		case "/introspect":
			p.introspections.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"active": true, "scope": "read"})
		default:
			json.NewEncoder(w).Encode(map[string]string{
				"issuer": p.URL, "jwks_uri": p.URL + "/keys", "introspection_endpoint": p.URL + "/introspect",
			})
		}
	}))
	t.Cleanup(p.Close)
	return p
}

func sign(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestVerify(t *testing.T) {
	p := newProvider(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	client, err := oidc.NewClient(oidc.Config{Issuers: []string{p.URL}, Audience: "api"})
	if err != nil {
		t.Fatal(err)
	}
	valid := func() jwt.MapClaims {
		return jwt.MapClaims{"iss": p.URL, "aud": "api", "exp": time.Now().Add(time.Hour).Unix()}
	}
	with := func(name string, value any) jwt.MapClaims {
		c := valid()
		if value == nil {
			delete(c, name)
		} else {
			c[name] = value
		}
		return c
	}
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, valid()).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	hmac, err := jwt.NewWithClaims(jwt.SigningMethodHS256, valid()).SignedString([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.Verify(context.Background(), sign(t, p.key, "k1", valid())); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	rejected := map[string]string{
		"unsigned":       unsigned,
		"hmac":           hmac,
		"other key":      sign(t, other, "k1", valid()),
		"unknown kid":    sign(t, p.key, "k2", valid()),
		"expired":        sign(t, p.key, "k1", with("exp", time.Now().Add(-time.Hour).Unix())),
		"no expiration":  sign(t, p.key, "k1", with("exp", nil)),
		"wrong audience": sign(t, p.key, "k1", with("aud", "another")),
		"wrong issuer":   sign(t, p.key, "k1", with("iss", "https://evil.example")),
	}
	for name, token := range rejected {
		if _, err := client.Verify(context.Background(), token); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}
}

// Credentials must never reach a provider whose issuer is not allowed.
func TestIntrospectIssuerIsFullyMatched(t *testing.T) {
	evil := newProvider(t)
	client, err := oidc.NewClient(oidc.Config{
		Issuers:        []string{"https://login.example.com"},
		IssuerPatterns: []string{`https://[a-z]+\.example\.com`},
		ClientID:       "id",
		ClientSecret:   "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, iss := range []string{evil.URL + "/?https://login.example.com", "https://login.example.com.evil.test"} {
		token := sign(t, evil.key, "k1", jwt.MapClaims{"iss": iss})
		if _, err := client.Introspect(context.Background(), token); err == nil {
			t.Errorf("issuer %q accepted", iss)
		}
	}
	if n := evil.introspections.Load(); n != 0 {
		t.Errorf("credentials sent %d times", n)
	}
}
