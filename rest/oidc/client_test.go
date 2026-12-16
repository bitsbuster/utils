package oidc_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitsbuster/utils/v2/rest/oidc"
	"github.com/form3tech-oss/jwt-go"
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
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestSignatureAndIssuer(t *testing.T) {
	p := newProvider(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	client, err := oidc.OidcClient(oidc.Config{Issuers: []string{p.URL}, ClientID: "id", ClientSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{"iss": p.URL, "exp": time.Now().Add(time.Hour).Unix()}
	valid := sign(t, p.key, "k1", claims)
	if err := client.VerifySignature(valid); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := client.VerifySignature(sign(t, p.key, "", claims)); err != nil {
		t.Errorf("token without kid rejected with a single key: %v", err)
	}
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"unsigned":     unsigned,
		"other key":    sign(t, other, "k1", claims),
		"unknown kid":  sign(t, p.key, "k2", claims),
		"no signature": valid[:strings.LastIndex(valid, ".")+1],
	} {
		if err := client.VerifySignature(token); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}
	if err := client.ValidateKID(sign(t, p.key, "k2", claims)); err == nil {
		t.Error("ValidateKID accepted an unknown kid")
	}
}

// Credentials must never reach a provider whose issuer is not allowed.
func TestIntrospectIssuerIsFullyMatched(t *testing.T) {
	evil := newProvider(t)
	client, err := oidc.OidcClient(oidc.Config{Issuers: []string{`https://login\.example\.com`}, ClientID: "id", ClientSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	for _, iss := range []string{evil.URL + "/?https://login.example.com", "https://login.example.com.evil.test"} {
		if _, err := client.Introspect(sign(t, evil.key, "k1", jwt.MapClaims{"iss": iss})); err == nil {
			t.Errorf("issuer %q accepted", iss)
		}
	}
	if n := evil.introspections.Load(); n != 0 {
		t.Errorf("credentials sent %d times", n)
	}
}
