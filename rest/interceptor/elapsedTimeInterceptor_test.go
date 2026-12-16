package interceptor_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bitsbuster/utils/v3/rest/interceptor"
	"github.com/google/uuid"
)

func TestGetRequestID(t *testing.T) {
	var got string
	handler := interceptor.NewElapsedTimeInterceptor()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = interceptor.GetRequestID(r.Context())
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	if _, err := uuid.Parse(got); err != nil {
		t.Errorf("request id = %q", got)
	}
	if got := interceptor.GetRequestID(context.Background()); got != "UNKNOWN" {
		t.Errorf("without interceptor = %q", got)
	}
}
