package interceptor

import (
	"fmt"
	"net/http"

	"github.com/bitsbuster/utils/v3/log"
	"github.com/bitsbuster/utils/v3/rest/jwt"
)

// JwtInterceptor Executes all operations necessary to validate that the token received contains the credentials required for the request.
// Receives as parameter RoleValidator from the applica
func (config *ServiceConfig) JwtInterceptor(roleValidator RoleValidator, dbTokenValidator jwt.DBTokenValidator) MiddlewareInterceptor {

	return func(w http.ResponseWriter, r *http.Request, chain http.HandlerFunc) {

		ctx := r.Context()
		if r == nil {
			w.WriteHeader(http.StatusBadRequest)
			log.Errorln(&ctx, "***ERROR***: Missing Request")
			return
		}
		// These headers carry the identity to the next handlers, so whatever the client sent is dropped.
		for _, header := range []string{HEADER_JTI, HEADER_USER_NAME, HEADER_CUSTOMER_ID, HEADER_USER_ID, HEADER_SERVICE_ID} {
			r.Header.Del(header)
		}
		if r.Header.Get(AUTHORIZATION) == "" {
			log.Errorln(&ctx, "***ERROR***: AUTHORIZATION header is missing")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		token, err := StripBearerPrefixFromTokenString(r.Header.Get(AUTHORIZATION))
		if err != nil {
			log.Errorf(nil, "Incorrect Authorization Bearer header. %+v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		c, userID, err := jwt.VerifyTokenWityIP(dbTokenValidator, &token, "")

		if err != nil {
			log.Errorf(nil, "***ERROR*** There is an error verifying the token. %+v", err)
			returnErrorToCustomer(w, NewErrorDTO("TOKEN_EXCEPTION", err.Error()))
			return
		}

		if roleValidator(r, c) {
			log.Traceln(&ctx, r.UserAgent())
			r.Header.Set(HEADER_JTI, c.ID)
			r.Header.Set(HEADER_USER_NAME, c.Username)
			r.Header.Set(HEADER_CUSTOMER_ID, fmt.Sprintf("%s", c.CustomerID))
			if userID != nil {
				r.Header.Set(HEADER_USER_ID, userID.String())
			}
			r.Header.Set(HEADER_SERVICE_ID, fmt.Sprintf("%d", config.ServiceID))

			log.Infof(nil, "Request coming from user %s and customer %s", c.Username, c.CustomerID)
			chain(w, r)
		} else {
			log.Errorf(nil, "User %s is trying to access url %s with method %s with insuficient scope", c.Username, r.RequestURI, r.Method)
			returnErrorToCustomer(w, NewErrorDTO(INSUFFICIENT_SCOPE_ERROR, "Insufficient Scope"))
			return
		}

	}
}
