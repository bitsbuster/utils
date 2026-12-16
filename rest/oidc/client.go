// Package oidc validates tokens issued by OpenID Connect providers.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Upper bound for any document read from a provider.
const maxResponseBytes = 1 << 20

// Only asymmetric algorithms: "none" and HMAC are never accepted.
var allowedAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}

// Provider holds what is specific to one issuer.
type Provider struct {
	// ClientID and ClientSecret are only needed for introspection.
	ClientID     string
	ClientSecret string
	// Audience, if set, must be present in the "aud" claim.
	Audience string
}

// Config configures a Client. Either set Resolve, or list the accepted issuers in
// Issuers and IssuerPatterns.
type Config struct {
	// Resolve returns the provider settings of an issuer, or an error to reject it.
	// It is called for every token, so cache the answer if looking it up is costly.
	//
	// The issuer comes from a token that has not been verified yet, without its
	// trailing slash. Look it up by exact match and reject anything you have not
	// registered: the library will contact whatever you accept.
	//
	// When Resolve is set, Issuers, IssuerPatterns, Audience, ClientID and
	// ClientSecret must be empty.
	Resolve func(ctx context.Context, issuer string) (Provider, error)

	// Issuers are compared literally (a trailing slash is ignored).
	Issuers []string
	// IssuerPatterns are regular expressions that must match the whole issuer.
	// Escape dots, and do not let a wildcard reach into the host name of a domain you do not own.
	IssuerPatterns []string
	// Audience, if set, must be present in the "aud" claim.
	Audience     string
	ClientID     string
	ClientSecret string
	Timeout      time.Duration
	// CacheTTL is how long a JWKS is reused before asking the provider again.
	CacheTTL time.Duration
	// Leeway is the clock skew tolerated when checking exp and nbf.
	Leeway time.Duration
}

type endpoints struct {
	Issuer        string `json:"issuer"`
	Introspection string `json:"introspection_endpoint"`
	JWKS          string `json:"jwks_uri"`
}

type keySet struct {
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
}

// Client validates tokens. It is safe for concurrent use.
type Client struct {
	cfg      Config
	http     *http.Client
	issuers  map[string]struct{}
	patterns []*regexp.Regexp

	mu        sync.RWMutex
	endpoints map[string]endpoints
	keys      map[string]keySet
}

// IntrospectionResult holds the answer of an active token.
type IntrospectionResult struct {
	Claims map[string]any
	Scopes []string
}

// NewClient creates a client with the given configuration.
func NewClient(cfg Config) (*Client, error) {
	static := len(cfg.Issuers) > 0 || len(cfg.IssuerPatterns) > 0
	switch {
	case cfg.Resolve == nil && !static:
		return nil, errors.New("either Resolve or at least one issuer is required")
	case cfg.Resolve != nil && (static || cfg.Audience != "" || cfg.ClientID != "" || cfg.ClientSecret != ""):
		return nil, errors.New("Resolve cannot be combined with Issuers, IssuerPatterns, Audience, ClientID or ClientSecret")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 30 * time.Second
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = time.Minute
	}

	c := &Client{
		cfg:       cfg,
		http:      &http.Client{Timeout: cfg.Timeout},
		issuers:   make(map[string]struct{}, len(cfg.Issuers)),
		endpoints: make(map[string]endpoints),
		keys:      make(map[string]keySet),
	}
	for _, iss := range cfg.Issuers {
		c.issuers[normalizeIssuer(iss)] = struct{}{}
	}
	for _, pattern := range cfg.IssuerPatterns {
		re, err := regexp.Compile(`\A(?:` + pattern + `)\z`)
		if err != nil {
			return nil, fmt.Errorf("issuer pattern %q: %w", pattern, err)
		}
		c.patterns = append(c.patterns, re)
	}
	return c, nil
}

// Verify checks the signature, issuer, expiration and audience of a JWT and returns its claims.
func (c *Client) Verify(ctx context.Context, token string) (map[string]any, error) {
	iss, provider, err := c.providerFor(ctx, token)
	if err != nil {
		return nil, err
	}
	options := []jwt.ParserOption{
		jwt.WithValidMethods(allowedAlgorithms),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(c.cfg.Leeway),
	}
	if provider.Audience != "" {
		options = append(options, jwt.WithAudience(provider.Audience))
	}

	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token without kid")
		}
		return c.key(ctx, iss, kid)
	}, options...)
	if err != nil {
		return nil, err
	}
	return claims, nil
}

// Introspect asks the provider whether the token is active. It needs the client credentials.
func (c *Client) Introspect(ctx context.Context, token string) (*IntrospectionResult, error) {
	// The issuer has to be accepted before any credentials are sent anywhere.
	iss, provider, err := c.providerFor(ctx, token)
	if err != nil {
		return nil, err
	}
	if provider.ClientID == "" || provider.ClientSecret == "" {
		return nil, errors.New("ClientID and ClientSecret are required")
	}
	ep, err := c.discover(ctx, iss)
	if err != nil {
		return nil, err
	}
	if ep.Introspection == "" {
		return nil, fmt.Errorf("issuer %s has no introspection endpoint", iss)
	}

	form := url.Values{"token": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.Introspection, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(provider.ClientID, provider.ClientSecret)

	body := map[string]any{}
	if err := c.doJSON(req, &body); err != nil {
		return nil, fmt.Errorf("introspection: %w", err)
	}
	if active, _ := body["active"].(bool); !active {
		return nil, errors.New("token inactive or revoked")
	}
	if provider.Audience != "" {
		audience, err := jwt.MapClaims(body).GetAudience()
		if err != nil || !contains(audience, provider.Audience) {
			return nil, errors.New("token has an invalid audience")
		}
	}
	scope, _ := body["scope"].(string)
	return &IntrospectionResult{Claims: body, Scopes: strings.Fields(scope)}, nil
}

// providerFor reads the issuer of a token, without verifying it, and returns
// the settings to validate it with. It fails if the issuer is not accepted.
func (c *Client) providerFor(ctx context.Context, token string) (string, Provider, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		return "", Provider{}, err
	}
	raw, _ := claims["iss"].(string)
	iss := normalizeIssuer(raw)
	if iss == "" {
		return "", Provider{}, errors.New("claim iss absent")
	}
	if c.cfg.Resolve != nil {
		provider, err := c.cfg.Resolve(ctx, iss)
		if err != nil {
			return "", Provider{}, fmt.Errorf("issuer %q rejected: %w", iss, err)
		}
		return iss, provider, nil
	}
	static := Provider{ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret, Audience: c.cfg.Audience}
	if _, ok := c.issuers[iss]; ok {
		return iss, static, nil
	}
	for _, re := range c.patterns {
		if re.MatchString(iss) {
			return iss, static, nil
		}
	}
	return "", Provider{}, fmt.Errorf("issuer not allowed: %q", iss)
}

func (c *Client) discover(ctx context.Context, iss string) (endpoints, error) {
	c.mu.RLock()
	ep, ok := c.endpoints[iss]
	c.mu.RUnlock()
	if ok {
		return ep, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, iss+"/.well-known/openid-configuration", nil)
	if err != nil {
		return endpoints{}, err
	}
	if err := c.doJSON(req, &ep); err != nil {
		return endpoints{}, fmt.Errorf("discovery %s: %w", iss, err)
	}
	if normalizeIssuer(ep.Issuer) != iss {
		return endpoints{}, fmt.Errorf("discovery %s: document belongs to issuer %q", iss, ep.Issuer)
	}

	c.mu.Lock()
	c.endpoints[iss] = ep
	c.mu.Unlock()
	return ep, nil
}

// key returns the public key with the given kid. A kid that is not cached is
// looked up again only once the cached set is older than CacheTTL.
func (c *Client) key(ctx context.Context, iss, kid string) (crypto.PublicKey, error) {
	c.mu.RLock()
	set := c.keys[iss]
	c.mu.RUnlock()

	if time.Since(set.fetchedAt) >= c.cfg.CacheTTL {
		fresh, err := c.fetchKeys(ctx, iss)
		if err != nil {
			return nil, err
		}
		set = fresh
		c.mu.Lock()
		c.keys[iss] = set
		c.mu.Unlock()
	}

	key, ok := set.keys[kid]
	if !ok {
		return nil, fmt.Errorf("unknown kid %q for issuer %s", kid, iss)
	}
	return key, nil
}

type jsonWebKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (c *Client) fetchKeys(ctx context.Context, iss string) (keySet, error) {
	ep, err := c.discover(ctx, iss)
	if err != nil {
		return keySet{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.JWKS, nil)
	if err != nil {
		return keySet{}, err
	}
	var document struct {
		Keys []jsonWebKey `json:"keys"`
	}
	if err := c.doJSON(req, &document); err != nil {
		return keySet{}, fmt.Errorf("jwks %s: %w", iss, err)
	}

	set := keySet{keys: make(map[string]crypto.PublicKey), fetchedAt: time.Now()}
	for _, k := range document.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		// Keys of unsupported types are skipped so they do not break the others.
		if key, err := k.publicKey(); err == nil {
			set.keys[k.Kid] = key
		}
	}
	return set, nil
}

func (k jsonWebKey) publicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		exponent := new(big.Int).SetBytes(e)
		if len(n) == 0 || !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > 1<<31-1 {
			return nil, errors.New("invalid RSA key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent.Int64())}, nil
	case "EC":
		curves := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}
		curve, ok := curves[k.Crv]
		if !ok {
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		y, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		point := append([]byte{4}, append(x, y...)...)
		return ecdsa.ParseUncompressedPublicKey(curve, point)
	}
	return nil, fmt.Errorf("unsupported key type %q", k.Kty)
}

func (c *Client) doJSON(req *http.Request, dest any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(dest)
}

func normalizeIssuer(s string) string {
	return strings.TrimRight(s, "/")
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
