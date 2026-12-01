package oauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/roauth/roauth/internal/jose"
	"github.com/roauth/roauth/internal/store"
)

// KeyLookup resolves a local signing key by kid.
type KeyLookup func(kid string) (*jose.KeyPair, bool)

// AuthURLRequest configures an authorization endpoint URL (with optional PKCE, JAR, PAR, RAR).
type AuthURLRequest struct {
	ResponseType         string            `json:"response_type"`
	ResponseMode         string            `json:"response_mode"`
	Scope                string            `json:"scope"`
	RedirectURI          string            `json:"redirect_uri"`
	State                string            `json:"state"`
	Nonce                string            `json:"nonce"`
	UsePKCE              bool              `json:"use_pkce"`
	CodeChallengeMethod  string            `json:"code_challenge_method"`
	CodeVerifier         string            `json:"code_verifier"`
	Prompt               string            `json:"prompt"`
	MaxAge               string            `json:"max_age"`
	ACRValues            string            `json:"acr_values"`
	LoginHint            string            `json:"login_hint"`
	UILocales            string            `json:"ui_locales"`
	ClaimsJSON           string            `json:"claims_json"`
	AuthorizationDetails string            `json:"authorization_details"` // RAR RFC 9396
	UseJAR               bool              `json:"use_jar"`               // RFC 9101
	JARKeyID             string            `json:"jar_key_id"`
	UsePAR               bool              `json:"use_par"` // RFC 9126
	ExtraParams          map[string]string `json:"extra_params,omitempty"`
}

// AuthURLResult contains the generated authorization URL and PKCE/PAR metadata.
type AuthURLResult struct {
	AuthorizationURL string     `json:"authorization_url"`
	State            string     `json:"state"`
	Nonce            string     `json:"nonce,omitempty"`
	CodeVerifier     string     `json:"code_verifier,omitempty"`
	CodeChallenge    string     `json:"code_challenge,omitempty"`
	RequestJWT       string     `json:"request_jwt,omitempty"`
	RequestURI       string     `json:"request_uri,omitempty"`
	PARTrace         *HTTPTrace `json:"par_trace,omitempty"`
}

// TokenResult wraps a token endpoint response along with decoded JWTs and wire trace.
type TokenResult struct {
	Trace         *HTTPTrace       `json:"trace"`
	Raw           map[string]any   `json:"raw,omitempty"`
	AccessToken   string           `json:"access_token,omitempty"`
	IDToken       string           `json:"id_token,omitempty"`
	RefreshToken  string           `json:"refresh_token,omitempty"`
	TokenType     string           `json:"token_type,omitempty"`
	ExpiresIn     any              `json:"expires_in,omitempty"`
	Scope         string           `json:"scope,omitempty"`
	DecodedAccess *jose.DecodedJWT `json:"decoded_access,omitempty"`
	DecodedID     *jose.DecodedJWT `json:"decoded_id,omitempty"`
}

// Discover fetches OIDC Discovery or OAuth 2.0 Authorization Server Metadata.
func Discover(issuer string, insecure bool) (map[string]any, *HTTPTrace, error) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	if issuer == "" {
		return nil, nil, errors.New("issuer URL is required")
	}
	candidates := []string{
		issuer + "/.well-known/openid-configuration",
		issuer + "/.well-known/oauth-authorization-server",
	}
	if strings.Contains(issuer, "/.well-known/") {
		candidates = []string{issuer}
	}

	client := NewHTTPClient(insecure)
	var lastTrace *HTTPTrace
	var lastErr error
	for _, target := range candidates {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/json")
		trace, body, err := DoTraced(client, req, nil)
		lastTrace = trace
		if err != nil {
			lastErr = err
			continue
		}
		if trace.StatusCode >= 200 && trace.StatusCode < 300 {
			var meta map[string]any
			if err := json.Unmarshal(body, &meta); err == nil {
				return meta, trace, nil
			}
		}
		lastErr = fmt.Errorf("discovery failed with status %d", trace.StatusCode)
	}
	return nil, lastTrace, lastErr
}

// WebFinger performs an RFC 7033 WebFinger lookup for OpenID Connect issuer discovery.
func WebFinger(resource, rel string, insecure bool) (map[string]any, *HTTPTrace, error) {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return nil, nil, errors.New("resource is required")
	}
	if rel == "" {
		rel = "http://openid.net/specs/connect/1.0/issuer"
	}

	host := ""
	if strings.HasPrefix(resource, "acct:") {
		parts := strings.SplitN(strings.TrimPrefix(resource, "acct:"), "@", 2)
		if len(parts) == 2 {
			host = parts[1]
		}
	} else if u, err := url.Parse(resource); err == nil && u.Host != "" {
		host = u.Host
	} else if strings.Contains(resource, "@") {
		parts := strings.SplitN(resource, "@", 2)
		host = parts[1]
		resource = "acct:" + resource
	}
	if host == "" {
		return nil, nil, errors.New("could not determine host from resource")
	}

	scheme := "https"
	if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") {
		scheme = "http"
	}
	endpoint := fmt.Sprintf("%s://%s/.well-known/webfinger?resource=%s&rel=%s",
		scheme, host, url.QueryEscape(resource), url.QueryEscape(rel))

	client := NewHTTPClient(insecure)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/jrd+json, application/json")
	trace, body, err := DoTraced(client, req, nil)
	if err != nil {
		return nil, trace, err
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return out, trace, nil
}

// DynamicClientRegister sends an RFC 7591 Dynamic Client Registration request.
func DynamicClientRegister(regEndpoint string, payload map[string]any, bearerToken string, insecure bool) (map[string]any, *HTTPTrace, error) {
	if regEndpoint == "" {
		return nil, nil, errors.New("registration_endpoint is required")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, regEndpoint, bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	client := NewHTTPClient(insecure)
	trace, respBody, err := DoTraced(client, req, b)
	if err != nil {
		return nil, trace, err
	}
	var out map[string]any
	_ = json.Unmarshal(respBody, &out)
	return out, trace, nil
}

// KeyPairFromClient resolves the signing KeyPair for a client (from inline PrivateKeyPEM or KeyLookup).
func KeyPairFromClient(c *store.OAuthClient, lookup KeyLookup) (*jose.KeyPair, error) {
	if c != nil && strings.TrimSpace(c.PrivateKeyPEM) != "" {
		signer, err := jose.ParsePrivatePEM(c.PrivateKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("invalid client private_key_pem: %w", err)
		}
		alg := c.SigningAlg
		kty := ""
		switch k := signer.(type) {
		case *rsa.PrivateKey:
			kty = "RSA"
			if alg == "" {
				alg = "RS256"
			}
		case *ecdsa.PrivateKey:
			kty = "EC"
			if alg == "" {
				switch k.Curve {
				case elliptic.P384():
					alg = "ES384"
				case elliptic.P521():
					alg = "ES512"
				default:
					alg = "ES256"
				}
			}
		case ed25519.PrivateKey:
			kty = "OKP"
			if alg == "" {
				alg = "EdDSA"
			}
		default:
			return nil, fmt.Errorf("unsupported client private key type %T", signer)
		}
		kid := c.AssertionKeyID
		if kid == "" {
			if jwk, jErr := jose.PublicKeyToJWK(signer.Public()); jErr == nil {
				if tp, tErr := jose.Thumbprint(jwk); tErr == nil {
					kid = tp
				}
			}
		}
		return &jose.KeyPair{
			KID:        kid,
			Alg:        alg,
			Kty:        kty,
			Use:        "sig",
			PrivatePEM: c.PrivateKeyPEM,
		}, nil
	}
	if lookup == nil {
		return nil, errors.New("key lookup unavailable for private_key_jwt")
	}
	keyID := ""
	if c != nil {
		keyID = c.AssertionKeyID
	}
	kp, ok := lookup(keyID)
	if !ok {
		return nil, fmt.Errorf("client assertion key %q not found", keyID)
	}
	return kp, nil
}

// ClientPublicJWKS returns the public JWKS map for a client configured with private_key_jwt.
func ClientPublicJWKS(c *store.OAuthClient, lookup KeyLookup) (map[string]any, error) {
	if c != nil && strings.TrimSpace(c.PublicJWKS) != "" {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(c.PublicJWKS), &parsed); err == nil {
			if _, hasKeys := parsed["keys"]; hasKeys {
				return parsed, nil
			}
			return map[string]any{"keys": []any{parsed}}, nil
		}
	}
	kp, err := KeyPairFromClient(c, lookup)
	if err != nil {
		return nil, err
	}
	return jose.ToJWKS([]*jose.KeyPair{kp}), nil
}

// ApplyClientAuth attaches OAuth client authentication to form values or HTTP headers.
func ApplyClientAuth(env *store.Environment, clientCfg *store.OAuthClient, form url.Values, headers http.Header, audience string, lookup KeyLookup) error {
	if clientCfg == nil && env != nil {
		clientCfg = env.ResolveClient("")
	}
	method := clientCfg.AuthMethod
	if clientCfg.ClientType == "public" {
		method = "none"
	}
	if method == "" {
		method = "client_secret_basic"
	}

	switch method {
	case "none":
		if clientCfg.ClientID != "" {
			form.Set("client_id", clientCfg.ClientID)
		}
		return nil

	case "client_secret_basic":
		creds := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientCfg.ClientID) + ":" + url.QueryEscape(clientCfg.ClientSecret)))
		headers.Set("Authorization", "Basic "+creds)
		return nil

	case "client_secret_post":
		form.Set("client_id", clientCfg.ClientID)
		if clientCfg.ClientSecret != "" {
			form.Set("client_secret", clientCfg.ClientSecret)
		}
		return nil

	case "private_key_jwt":
		kp, err := KeyPairFromClient(clientCfg, lookup)
		if err != nil {
			return err
		}
		assertion, err := buildClientAssertion(clientCfg.ClientID, audience, kp)
		if err != nil {
			return err
		}
		form.Set("client_id", clientCfg.ClientID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
		return nil

	case "client_secret_jwt":
		if clientCfg.ClientSecret == "" {
			return errors.New("client_secret is required for client_secret_jwt")
		}
		kp := &jose.KeyPair{
			Alg:       "HS256",
			Kty:       "oct",
			SecretB64: base64.RawURLEncoding.EncodeToString([]byte(clientCfg.ClientSecret)),
		}
		assertion, err := buildClientAssertion(clientCfg.ClientID, audience, kp)
		if err != nil {
			return err
		}
		form.Set("client_id", clientCfg.ClientID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
		return nil

	default:
		return fmt.Errorf("unsupported client_auth_method: %s", method)
	}
}

func buildClientAssertion(clientID, audience string, kp *jose.KeyPair) (string, error) {
	now := time.Now().Unix()
	payload := map[string]any{
		"iss": clientID,
		"sub": clientID,
		"aud": audience,
		"jti": jose.RandomBase64URL(16),
		"iat": now,
		"exp": now + 300,
	}
	return jose.SignJWT(map[string]any{"typ": "JWT"}, payload, kp)
}

// BuildAuthorizationURL constructs the authorization URL (supporting PKCE, JAR, PAR, RAR).
func BuildAuthorizationURL(req AuthURLRequest, env *store.Environment, clientCfg *store.OAuthClient, lookup KeyLookup) (*AuthURLResult, error) {
	if env.AuthorizationEndpoint == "" {
		return nil, errors.New("authorization_endpoint is not configured")
	}
	if clientCfg == nil {
		clientCfg = env.ResolveClient("")
	}

	if req.ResponseType == "" {
		req.ResponseType = "code"
	}
	if req.State == "" {
		req.State = jose.RandomBase64URL(16)
	}
	if req.RedirectURI == "" {
		req.RedirectURI = clientCfg.DefaultRedirectURI(env.RedirectURI)
	}
	if req.Scope == "" {
		req.Scope = clientCfg.DefaultScopes
		if req.Scope == "" {
			req.Scope = env.DefaultScopes
		}
	}
	if (strings.Contains(req.ResponseType, "id_token") || strings.Contains(req.Scope, "openid")) && req.Nonce == "" {
		req.Nonce = jose.RandomBase64URL(16)
	}

	params := url.Values{}
	params.Set("client_id", clientCfg.ClientID)
	params.Set("response_type", req.ResponseType)
	if req.RedirectURI != "" {
		params.Set("redirect_uri", req.RedirectURI)
	}
	if req.Scope != "" {
		params.Set("scope", req.Scope)
	}
	params.Set("state", req.State)
	if req.Nonce != "" {
		params.Set("nonce", req.Nonce)
	}
	if req.ResponseMode != "" {
		params.Set("response_mode", req.ResponseMode)
	}
	if req.Prompt != "" {
		params.Set("prompt", req.Prompt)
	}
	if req.MaxAge != "" {
		params.Set("max_age", req.MaxAge)
	}
	if req.ACRValues != "" {
		params.Set("acr_values", req.ACRValues)
	}
	if req.LoginHint != "" {
		params.Set("login_hint", req.LoginHint)
	}
	if req.UILocales != "" {
		params.Set("ui_locales", req.UILocales)
	}
	if strings.TrimSpace(req.ClaimsJSON) != "" {
		params.Set("claims", strings.TrimSpace(req.ClaimsJSON))
	}
	if strings.TrimSpace(req.AuthorizationDetails) != "" {
		params.Set("authorization_details", strings.TrimSpace(req.AuthorizationDetails))
	}

	res := &AuthURLResult{
		State: req.State,
		Nonce: req.Nonce,
	}

	if req.UsePKCE {
		method := req.CodeChallengeMethod
		if method == "" {
			method = "S256"
		}
		verifier := req.CodeVerifier
		if verifier == "" {
			verifier = jose.RandomBase64URL(32)
		}
		challenge := jose.PKCEChallenge(verifier, method)
		params.Set("code_challenge", challenge)
		params.Set("code_challenge_method", method)
		res.CodeVerifier = verifier
		res.CodeChallenge = challenge
	}

	for k, v := range req.ExtraParams {
		if k != "" && v != "" {
			params.Set(k, v)
		}
	}

	// JAR (RFC 9101): wrap authorization parameters inside a signed `request` JWT
	if req.UseJAR {
		var kp *jose.KeyPair
		var err error
		if req.JARKeyID != "" {
			if lookup == nil {
				return nil, errors.New("key lookup required for JAR")
			}
			var ok bool
			kp, ok = lookup(req.JARKeyID)
			if !ok {
				return nil, fmt.Errorf("JAR signing key %q not found", req.JARKeyID)
			}
		} else {
			kp, err = KeyPairFromClient(clientCfg, lookup)
			if err != nil {
				return nil, err
			}
		}
		now := time.Now().Unix()
		claims := map[string]any{
			"iss": clientCfg.ClientID,
			"aud": env.Issuer,
			"iat": now,
			"exp": now + 300,
			"jti": jose.RandomBase64URL(12),
		}
		if claims["aud"] == "" {
			claims["aud"] = env.AuthorizationEndpoint
		}
		for k, vals := range params {
			if len(vals) > 0 {
				claims[k] = vals[0]
			}
		}
		reqJWT, err := jose.SignJWT(map[string]any{"typ": "oauth-authz-req+jwt"}, claims, kp)
		if err != nil {
			return nil, err
		}
		res.RequestJWT = reqJWT
		jarParams := url.Values{}
		jarParams.Set("client_id", clientCfg.ClientID)
		jarParams.Set("request", reqJWT)
		params = jarParams
	}

	// PAR (RFC 9126): POST parameters to PAR endpoint first, get request_uri
	if req.UsePAR {
		if env.PAREndpoint == "" {
			return nil, errors.New("pushed_authorization_request_endpoint is not configured")
		}
		headers := make(http.Header)
		if err := ApplyClientAuth(env, clientCfg, params, headers, env.PAREndpoint, lookup); err != nil {
			return nil, err
		}
		httpReq, bodyBytes, err := NewFormRequest(env.PAREndpoint, params.Encode(), env.ExtraHeaders)
		if err != nil {
			return nil, err
		}
		for k, vals := range headers {
			for _, v := range vals {
				httpReq.Header.Set(k, v)
			}
		}
		client := NewHTTPClient(env.InsecureSkipTLSVerify)
		trace, respBody, err := DoTraced(client, httpReq, bodyBytes)
		res.PARTrace = trace
		if err != nil {
			return res, err
		}
		if trace.StatusCode < 200 || trace.StatusCode >= 300 {
			return res, fmt.Errorf("PAR request failed with status %d", trace.StatusCode)
		}
		var parResp struct {
			RequestURI string `json:"request_uri"`
		}
		if err := json.Unmarshal(respBody, &parResp); err != nil || parResp.RequestURI == "" {
			return res, errors.New("PAR response missing request_uri")
		}
		res.RequestURI = parResp.RequestURI
		parParams := url.Values{}
		parParams.Set("client_id", clientCfg.ClientID)
		parParams.Set("request_uri", parResp.RequestURI)
		params = parParams
	}

	u, err := url.Parse(env.AuthorizationEndpoint)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	for k, vals := range params {
		for _, v := range vals {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	res.AuthorizationURL = u.String()
	return res, nil
}

// ExchangeToken executes a POST to the token_endpoint (code, client_credentials, password, refresh_token, device_code, ciba, token-exchange, jwt-bearer).
func ExchangeToken(env *store.Environment, clientCfg *store.OAuthClient, form url.Values, dpopKey *jose.KeyPair, lookup KeyLookup) (*TokenResult, error) {
	if env.TokenEndpoint == "" {
		return nil, errors.New("token_endpoint is not configured")
	}
	headers := make(http.Header)
	if err := ApplyClientAuth(env, clientCfg, form, headers, env.TokenEndpoint, lookup); err != nil {
		return nil, err
	}
	if dpopKey != nil {
		proof, err := jose.GenerateDPoPProof(http.MethodPost, env.TokenEndpoint, "", dpopKey)
		if err != nil {
			return nil, err
		}
		headers.Set("DPoP", proof)
	}

	req, bodyBytes, err := NewFormRequest(env.TokenEndpoint, form.Encode(), env.ExtraHeaders)
	if err != nil {
		return nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Set(k, v)
		}
	}

	client := NewHTTPClient(env.InsecureSkipTLSVerify)
	trace, respBytes, err := DoTraced(client, req, bodyBytes)
	result := &TokenResult{Trace: trace}
	if err != nil {
		return result, err
	}

	var raw map[string]any
	if json.Unmarshal(respBytes, &raw) == nil {
		result.Raw = raw
		result.AccessToken, _ = raw["access_token"].(string)
		result.IDToken, _ = raw["id_token"].(string)
		result.RefreshToken, _ = raw["refresh_token"].(string)
		result.TokenType, _ = raw["token_type"].(string)
		result.ExpiresIn = raw["expires_in"]
		result.Scope, _ = raw["scope"].(string)

		if result.AccessToken != "" && strings.Count(result.AccessToken, ".") == 2 {
			result.DecodedAccess = jose.DecodeJWT(result.AccessToken)
		}
		if result.IDToken != "" && strings.Count(result.IDToken, ".") == 2 {
			result.DecodedID = jose.DecodeJWT(result.IDToken)
		}
	}
	return result, nil
}

// CallDeviceAuthorization initiates the RFC 8628 Device Authorization Grant.
func CallDeviceAuthorization(env *store.Environment, clientCfg *store.OAuthClient, scope string, extra map[string]string, lookup KeyLookup) (map[string]any, *HTTPTrace, error) {
	if env.DeviceAuthorizationEndpoint == "" {
		return nil, nil, errors.New("device_authorization_endpoint is not configured")
	}
	form := url.Values{}
	if scope != "" {
		form.Set("scope", scope)
	}
	for k, v := range extra {
		if k != "" && v != "" {
			form.Set(k, v)
		}
	}
	headers := make(http.Header)
	if err := ApplyClientAuth(env, clientCfg, form, headers, env.DeviceAuthorizationEndpoint, lookup); err != nil {
		return nil, nil, err
	}
	req, bodyBytes, err := NewFormRequest(env.DeviceAuthorizationEndpoint, form.Encode(), env.ExtraHeaders)
	if err != nil {
		return nil, nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Set(k, v)
		}
	}
	client := NewHTTPClient(env.InsecureSkipTLSVerify)
	trace, respBytes, err := DoTraced(client, req, bodyBytes)
	var out map[string]any
	_ = json.Unmarshal(respBytes, &out)
	return out, trace, err
}

// CallCIBA initiates a Client-Initiated Backchannel Authentication request.
func CallCIBA(env *store.Environment, clientCfg *store.OAuthClient, params url.Values, lookup KeyLookup) (map[string]any, *HTTPTrace, error) {
	if env.BackchannelAuthEndpoint == "" {
		return nil, nil, errors.New("backchannel_authentication_endpoint is not configured")
	}
	headers := make(http.Header)
	if err := ApplyClientAuth(env, clientCfg, params, headers, env.BackchannelAuthEndpoint, lookup); err != nil {
		return nil, nil, err
	}
	req, bodyBytes, err := NewFormRequest(env.BackchannelAuthEndpoint, params.Encode(), env.ExtraHeaders)
	if err != nil {
		return nil, nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Set(k, v)
		}
	}
	client := NewHTTPClient(env.InsecureSkipTLSVerify)
	trace, respBytes, err := DoTraced(client, req, bodyBytes)
	var out map[string]any
	_ = json.Unmarshal(respBytes, &out)
	return out, trace, err
}

// CallIntrospect calls the RFC 7662 Token Introspection endpoint.
func CallIntrospect(env *store.Environment, clientCfg *store.OAuthClient, token, hint string, lookup KeyLookup) (map[string]any, *HTTPTrace, error) {
	if env.IntrospectionEndpoint == "" {
		return nil, nil, errors.New("introspection_endpoint is not configured")
	}
	form := url.Values{}
	form.Set("token", token)
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	headers := make(http.Header)
	if err := ApplyClientAuth(env, clientCfg, form, headers, env.IntrospectionEndpoint, lookup); err != nil {
		return nil, nil, err
	}
	req, bodyBytes, err := NewFormRequest(env.IntrospectionEndpoint, form.Encode(), env.ExtraHeaders)
	if err != nil {
		return nil, nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Set(k, v)
		}
	}
	client := NewHTTPClient(env.InsecureSkipTLSVerify)
	trace, respBytes, err := DoTraced(client, req, bodyBytes)
	var out map[string]any
	_ = json.Unmarshal(respBytes, &out)
	return out, trace, err
}

// CallRevoke calls the RFC 7009 Token Revocation endpoint.
func CallRevoke(env *store.Environment, clientCfg *store.OAuthClient, token, hint string, lookup KeyLookup) (*HTTPTrace, error) {
	if env.RevocationEndpoint == "" {
		return nil, errors.New("revocation_endpoint is not configured")
	}
	form := url.Values{}
	form.Set("token", token)
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	headers := make(http.Header)
	if err := ApplyClientAuth(env, clientCfg, form, headers, env.RevocationEndpoint, lookup); err != nil {
		return nil, err
	}
	req, bodyBytes, err := NewFormRequest(env.RevocationEndpoint, form.Encode(), env.ExtraHeaders)
	if err != nil {
		return nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Set(k, v)
		}
	}
	client := NewHTTPClient(env.InsecureSkipTLSVerify)
	trace, _, err := DoTraced(client, req, bodyBytes)
	return trace, err
}

// CallUserInfo calls the OIDC UserInfo endpoint using Bearer or DPoP.
func CallUserInfo(env *store.Environment, accessToken, method string, dpopKey *jose.KeyPair) (map[string]any, *HTTPTrace, error) {
	if env.UserinfoEndpoint == "" {
		return nil, nil, errors.New("userinfo_endpoint is not configured")
	}
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequest(strings.ToUpper(method), env.UserinfoEndpoint, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if dpopKey != nil {
		proof, err := jose.GenerateDPoPProof(req.Method, env.UserinfoEndpoint, accessToken, dpopKey)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Authorization", "DPoP "+accessToken)
		req.Header.Set("DPoP", proof)
	} else {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	for k, v := range env.ExtraHeaders {
		if k != "" {
			req.Header.Set(k, v)
		}
	}
	client := NewHTTPClient(env.InsecureSkipTLSVerify)
	trace, respBytes, err := DoTraced(client, req, nil)
	var out map[string]any
	_ = json.Unmarshal(respBytes, &out)
	return out, trace, err
}

// BuildLogoutURL constructs an OIDC RP-Initiated Logout URL.
func BuildLogoutURL(env *store.Environment, clientCfg *store.OAuthClient, idTokenHint, postLogoutURI, state string) (string, error) {
	if env.EndSessionEndpoint == "" {
		return "", errors.New("end_session_endpoint is not configured")
	}
	if clientCfg == nil {
		clientCfg = env.ResolveClient("")
	}
	u, err := url.Parse(env.EndSessionEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	if postLogoutURI == "" {
		postLogoutURI = clientCfg.DefaultPostLogoutURI(env.PostLogoutRedirectURI)
	}
	if postLogoutURI != "" {
		q.Set("post_logout_redirect_uri", postLogoutURI)
	}
	if state != "" {
		q.Set("state", state)
	}
	if clientCfg.ClientID != "" {
		q.Set("client_id", clientCfg.ClientID)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
