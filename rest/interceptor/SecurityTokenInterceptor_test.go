package interceptor_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/bitsbuster/utils/v2/rest/interceptor"
	"github.com/bitsbuster/utils/v2/rest/jwt"
	"github.com/bitsbuster/utils/v2/types"
)

func setupKeys(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	jwt.SetupJWT(write("key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), write("key.pub", "PUBLIC KEY", public))
}

func TestJwtInterceptorIgnoresClientIdentityHeaders(t *testing.T) {
	setupKeys(t)
	token, _, err := jwt.CreateToken("alice", "customer-1", 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	userID := types.NewSqlUuid()
	validator := func(string) (*jwt.DBTokenValidatorResult, error) {
		return &jwt.DBTokenValidatorResult{UserID: userID, Enabled: true, TokenEnabled: true}, nil
	}
	config := &interceptor.ServiceConfig{ServiceID: 7}
	allow := func(*http.Request, *jwt.CustomerInfo) bool { return true }

	var got http.Header
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set(interceptor.AUTHORIZATION, "Bearer "+*token)
	for _, header := range []string{interceptor.HEADER_USER_ID, interceptor.HEADER_USER_NAME, interceptor.HEADER_CUSTOMER_ID, interceptor.HEADER_SERVICE_ID} {
		request.Header.Set(header, "spoofed")
	}
	config.JwtInterceptor(allow, validator)(httptest.NewRecorder(), request, func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header
	})

	if got == nil {
		t.Fatal("request did not reach the handler")
	}
	want := map[string]string{
		interceptor.HEADER_USER_ID:     userID.String(),
		interceptor.HEADER_USER_NAME:   "alice",
		interceptor.HEADER_CUSTOMER_ID: "customer-1",
		interceptor.HEADER_SERVICE_ID:  "7",
	}
	for header, value := range want {
		if values := got.Values(header); len(values) != 1 || values[0] != value {
			t.Errorf("%s = %v, want %q", header, values, value)
		}
	}
}
