package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/roauth/roauth/internal/jose"
	"github.com/roauth/roauth/internal/oauth"
	"github.com/roauth/roauth/internal/sandboxidp"
	"github.com/roauth/roauth/internal/store"
)

func setupTestServer(t *testing.T) (*httptest.Server, *Server) {
	t.Helper()
	st, err := store.New("")
	if err != nil {
		t.Fatal(err)
	}

	var srv *Server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	if err := st.EnsureDefaults(ts.URL); err != nil {
		t.Fatal(err)
	}
	idp, err := sandboxidp.New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	srv = New(st, idp, ts.URL)
	return ts, srv
}

func postJSON(t *testing.T, url string, body any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode %s: %v", url, err)
	}
	return out
}

func TestEndToEndAllFlows(t *testing.T) {
	ts, _ := setupTestServer(t)

	// 1. Discovery
	disc := postJSON(t, ts.URL+"/api/discover", map[string]any{
		"issuer": ts.URL + "/sandbox-idp",
	})
	if disc["metadata"] == nil {
		t.Fatalf("expected discovery metadata, got %v", disc)
	}

	// 2. Authorization Code Flow (with PKCE + PAR)
	authRes := postJSON(t, ts.URL+"/api/flows/authorize-url", map[string]any{
		"env_id":        "sandbox-idp",
		"response_type": "code",
		"scope":         "openid profile email",
		"use_pkce":      true,
		"use_par":       true,
	})
	authURL, _ := authRes["authorization_url"].(string)
	codeVerifier, _ := authRes["code_verifier"].(string)
	if authURL == "" || codeVerifier == "" {
		t.Fatalf("missing authURL or codeVerifier: %v", authRes)
	}

	// Follow authorize redirect without auto-following to inspect Location, or follow to /callback
	noRedirect := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("expected authorization code in redirect, got %s", loc.String())
	}

	// Exchange code for tokens (with DPoP)
	tokRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":        "sandbox-idp",
		"grant_type":    "authorization_code",
		"code":          code,
		"redirect_uri":  ts.URL + "/callback",
		"code_verifier": codeVerifier,
		"use_dpop":      true,
	})
	at, _ := tokRes["access_token"].(string)
	idt, _ := tokRes["id_token"].(string)
	rt, _ := tokRes["refresh_token"].(string)
	if at == "" || idt == "" || rt == "" {
		t.Fatalf("expected access_token, id_token, refresh_token, got %v", tokRes)
	}

	// 3. Verify ID Token against Sandbox JWKS
	verifyRes := postJSON(t, ts.URL+"/api/jwt/verify", map[string]any{
		"token":    idt,
		"jwks_uri": ts.URL + "/sandbox-idp/jwks.json",
	})
	if valid, _ := verifyRes["valid"].(bool); !valid {
		t.Fatalf("ID token signature verification failed: %v", verifyRes)
	}

	// 4. UserInfo
	uiRes := postJSON(t, ts.URL+"/api/flows/userinfo", map[string]any{
		"env_id":       "sandbox-idp",
		"access_token": at,
		"method":       "GET",
	})
	uiData, _ := uiRes["data"].(map[string]any)
	if uiData["sub"] == nil {
		t.Fatalf("expected userinfo sub, got %v", uiRes)
	}

	// 5. Introspection
	introRes := postJSON(t, ts.URL+"/api/flows/introspect", map[string]any{
		"env_id": "sandbox-idp",
		"token":  at,
	})
	introData, _ := introRes["data"].(map[string]any)
	if active, _ := introData["active"].(bool); !active {
		t.Fatalf("expected active=true from introspect, got %v", introRes)
	}

	// 6. Refresh Token
	rfRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":        "sandbox-idp",
		"grant_type":    "refresh_token",
		"refresh_token": rt,
	})
	if rfRes["access_token"] == "" {
		t.Fatalf("expected refreshed access_token, got %v", rfRes)
	}

	// 7. Revocation & re-introspect
	_ = postJSON(t, ts.URL+"/api/flows/revoke", map[string]any{
		"env_id": "sandbox-idp",
		"token":  at,
	})
	introAfter := postJSON(t, ts.URL+"/api/flows/introspect", map[string]any{
		"env_id": "sandbox-idp",
		"token":  at,
	})
	if active, _ := introAfter["data"].(map[string]any)["active"].(bool); active {
		t.Fatalf("expected active=false after revocation")
	}

	// 8. Client Credentials
	ccRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":     "sandbox-idp",
		"grant_type": "client_credentials",
		"scope":      "api:read",
	})
	if ccRes["access_token"] == "" {
		t.Fatalf("client_credentials failed: %v", ccRes)
	}

	// 9. ROPC
	ropcRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":     "sandbox-idp",
		"grant_type": "password",
		"username":   "alice",
		"password":   "secret",
		"scope":      "openid profile",
	})
	if ropcRes["access_token"] == "" {
		t.Fatalf("ROPC failed: %v", ropcRes)
	}

	// 10. Device Authorization Grant
	devRes := postJSON(t, ts.URL+"/api/flows/device-auth", map[string]any{
		"env_id": "sandbox-idp",
		"scope":  "openid profile",
	})
	devData, _ := devRes["data"].(map[string]any)
	dc, _ := devData["device_code"].(string)
	uc, _ := devData["user_code"].(string)
	if dc == "" || uc == "" {
		t.Fatalf("device_auth failed: %v", devRes)
	}
	// Approve device
	_, err = http.PostForm(ts.URL+"/sandbox-idp/device", url.Values{"user_code": {uc}})
	if err != nil {
		t.Fatal(err)
	}
	devTok := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":      "sandbox-idp",
		"grant_type":  "urn:ietf:params:oauth:grant-type:device_code",
		"device_code": dc,
	})
	if devTok["access_token"] == "" {
		t.Fatalf("device_code token exchange failed: %v", devTok)
	}

	// 11. CIBA
	cibaRes := postJSON(t, ts.URL+"/api/flows/ciba", map[string]any{
		"env_id":     "sandbox-idp",
		"login_hint": "alice@sandbox.local",
		"scope":      "openid profile",
	})
	authReqID, _ := cibaRes["data"].(map[string]any)["auth_req_id"].(string)
	if authReqID == "" {
		t.Fatalf("CIBA failed: %v", cibaRes)
	}
	time.Sleep(2200 * time.Millisecond)
	cibaTok := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":      "sandbox-idp",
		"grant_type":  "urn:ietf:params:oauth:grant-type:ciba",
		"auth_req_id": authReqID,
	})
	if cibaTok["access_token"] == "" {
		t.Fatalf("CIBA token exchange failed: %v", cibaTok)
	}

	// 12. Token Exchange (RFC 8693)
	teRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":             "sandbox-idp",
		"grant_type":         "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token":      idt,
		"subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
	})
	if teRes["access_token"] == "" {
		t.Fatalf("token exchange failed: %v", teRes)
	}

	// 13. JWT Bearer Grant (RFC 7523)
	signed := postJSON(t, ts.URL+"/api/jwt/sign", map[string]any{
		"header":  map[string]any{"typ": "JWT"},
		"payload": map[string]any{"sub": "svc-acct", "iss": "roauth", "aud": ts.URL + "/sandbox-idp/token"},
	})
	assertion, _ := signed["token"].(string)
	jbRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":     "sandbox-idp",
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":  assertion,
	})
	if jbRes["access_token"] == "" {
		t.Fatalf("jwt-bearer failed: %v", jbRes)
	}

	// 14. Dynamic Client Registration (RFC 7591)
	dcrRes := postJSON(t, ts.URL+"/api/dcr", map[string]any{
		"registration_endpoint": ts.URL + "/sandbox-idp/register",
		"payload":               map[string]any{"client_name": "test-dcr"},
	})
	if dcrRes["client"].(map[string]any)["client_id"] == "" {
		t.Fatalf("DCR failed: %v", dcrRes)
	}

	// 15. JAR Authorization URL + Implicit/Hybrid URL check
	jarRes := postJSON(t, ts.URL+"/api/flows/authorize-url", map[string]any{
		"env_id":        "sandbox-idp",
		"response_type": "code id_token",
		"use_jar":       true,
	})
	jarURL, _ := jarRes["authorization_url"].(string)
	if !strings.Contains(jarURL, "request=") {
		t.Fatalf("expected request= in JAR authorization URL, got %s", jarURL)
	}

	// 16. Logout URL
	loRes := postJSON(t, ts.URL+"/api/flows/logout-url", map[string]any{
		"env_id":        "sandbox-idp",
		"id_token_hint": idt,
	})
	if loURL, _ := loRes["logout_url"].(string); !strings.Contains(loURL, "id_token_hint=") {
		t.Fatalf("expected id_token_hint in logout URL, got %v", loRes)
	}

	// Ensure unused oauth import isn't an issue
	_ = oauth.AuthURLRequest{}
}

func TestClientManagementPublicAndPrivateKeyJWT(t *testing.T) {
	ts, _ := setupTestServer(t)

	// 1. Create a Public Client in sandbox-idp
	pubClient := postJSON(t, ts.URL+"/api/environments/sandbox-idp/clients", map[string]any{
		"name":        "My SPA Public",
		"client_type": "public",
		"client_id":   "spa-public-123",
		"use_pkce":    true,
	})
	pubID, _ := pubClient["id"].(string)
	if pubID == "" || pubClient["auth_method"] != "none" {
		t.Fatalf("expected public client with auth_method=none, got %v", pubClient)
	}

	// Run Authorization Code + PKCE with the public client
	authRes := postJSON(t, ts.URL+"/api/flows/authorize-url", map[string]any{
		"env_id":           "sandbox-idp",
		"client_record_id": pubID,
		"response_type":    "code",
		"scope":            "openid profile",
		"use_pkce":         true,
	})
	authURL, _ := authRes["authorization_url"].(string)
	if !strings.Contains(authURL, "client_id=spa-public-123") {
		t.Fatalf("expected public client_id in auth URL, got %s", authURL)
	}
	noRedirect := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	code := loc.Query().Get("code")
	tokRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":           "sandbox-idp",
		"client_record_id": pubID,
		"grant_type":       "authorization_code",
		"code":             code,
		"redirect_uri":     ts.URL + "/callback",
		"code_verifier":    authRes["code_verifier"],
	})
	if tokRes["access_token"] == "" {
		t.Fatalf("public client token exchange failed: %v", tokRes)
	}
	traceHeaders := tokRes["trace"].(map[string]any)["request_headers"].(map[string]any)
	if _, hasAuth := traceHeaders["Authorization"]; hasAuth {
		t.Fatalf("public client should not send Authorization Basic header")
	}

	// 2. Create a Confidential private_key_jwt client with inline PrivateKeyPEM
	kp, err := jose.GenerateKey("inline-jwt-key", "ES256")
	if err != nil {
		t.Fatal(err)
	}
	jwtClient := postJSON(t, ts.URL+"/api/environments/sandbox-idp/clients", map[string]any{
		"name":            "Service PrivateKeyJWT",
		"client_type":     "confidential",
		"client_id":       "svc-jwt-456",
		"auth_method":     "private_key_jwt",
		"private_key_pem": kp.PrivatePEM,
		"signing_alg":     "ES256",
	})
	jwtClientID, _ := jwtClient["id"].(string)
	if jwtClientID == "" {
		t.Fatalf("failed to create private_key_jwt client: %v", jwtClient)
	}

	// Verify Public JWKS export endpoint
	jwksResp, err := http.Get(ts.URL + "/api/environments/sandbox-idp/clients/" + jwtClientID + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer jwksResp.Body.Close()
	var jwks map[string]any
	if err := json.NewDecoder(jwksResp.Body).Decode(&jwks); err != nil {
		t.Fatal(err)
	}
	if keys, _ := jwks["keys"].([]any); len(keys) != 1 {
		t.Fatalf("expected 1 public JWK in client JWKS, got %v", jwks)
	}

	// Run Client Credentials using private_key_jwt
	ccRes := postJSON(t, ts.URL+"/api/flows/token", map[string]any{
		"env_id":           "sandbox-idp",
		"client_record_id": jwtClientID,
		"grant_type":       "client_credentials",
		"scope":            "api:read",
	})
	if ccRes["access_token"] == "" {
		t.Fatalf("private_key_jwt client_credentials failed: %v", ccRes)
	}
	reqBody, _ := ccRes["trace"].(map[string]any)["request_body"].(string)
	if !strings.Contains(reqBody, "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer") {
		t.Fatalf("expected client_assertion_type in request body, got %s", reqBody)
	}
	if !strings.Contains(reqBody, "client_assertion=") {
		t.Fatalf("expected client_assertion in request body, got %s", reqBody)
	}

	// 3. Delete the created client
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/environments/sandbox-idp/clients/"+pubID, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete client failed: err=%v status=%v", err, delResp)
	}
	delResp.Body.Close()
}
