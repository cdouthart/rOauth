package sandboxidp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/roauth/roauth/internal/jose"
)

// IDP is an optional, built-in lightweight OAuth 2.0 / OIDC provider for local & air-gapped testing.
type IDP struct {
	mu          sync.RWMutex
	baseURL     string
	signingKey  *jose.KeyPair
	codes       map[string]*authCodeData
	parRequests map[string]url.Values
	deviceCodes map[string]*deviceData
	cibaReqs    map[string]*cibaData
	tokens      map[string]*tokenRecord
	refreshMap  map[string]*tokenRecord
}

type authCodeData struct {
	ClientID            string
	RedirectURI         string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Subject             string
	ExpiresAt           time.Time
}

type deviceData struct {
	ClientID   string
	Scope      string
	UserCode   string
	Approved   bool
	ExpiresAt  time.Time
}

type cibaData struct {
	ClientID  string
	Scope     string
	LoginHint string
	Approved  bool
	ExpiresAt time.Time
}

type tokenRecord struct {
	Active    bool
	Subject   string
	ClientID  string
	Scope     string
	TokenType string
	Exp       int64
}

// New creates a new Sandbox IDP mounted at baseURL + "/sandbox-idp".
func New(baseURL string) (*IDP, error) {
	kp, err := jose.GenerateKey("sandbox-idp-rs256", "RS256")
	if err != nil {
		return nil, err
	}
	return &IDP{
		baseURL:     strings.TrimRight(baseURL, "/"),
		signingKey:  kp,
		codes:       make(map[string]*authCodeData),
		parRequests: make(map[string]url.Values),
		deviceCodes: make(map[string]*deviceData),
		cibaReqs:    make(map[string]*cibaData),
		tokens:      make(map[string]*tokenRecord),
		refreshMap:  make(map[string]*tokenRecord),
	}, nil
}

// Handler returns an http.Handler for all /sandbox-idp/* routes (strip prefix /sandbox-idp before calling or mount on ServeMux).
func (idp *IDP) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", idp.handleDiscovery)
	mux.HandleFunc("/.well-known/oauth-authorization-server", idp.handleDiscovery)
	mux.HandleFunc("/jwks.json", idp.handleJWKS)
	mux.HandleFunc("/authorize", idp.handleAuthorize)
	mux.HandleFunc("/par", idp.handlePAR)
	mux.HandleFunc("/token", idp.handleToken)
	mux.HandleFunc("/device_authorization", idp.handleDeviceAuth)
	mux.HandleFunc("/device", idp.handleDeviceVerifyPage)
	mux.HandleFunc("/bc-authorize", idp.handleCIBA)
	mux.HandleFunc("/userinfo", idp.handleUserInfo)
	mux.HandleFunc("/introspect", idp.handleIntrospect)
	mux.HandleFunc("/revoke", idp.handleRevoke)
	mux.HandleFunc("/register", idp.handleRegister)
	mux.HandleFunc("/logout", idp.handleLogout)
	return mux
}

func (idp *IDP) issuer() string {
	return idp.baseURL + "/sandbox-idp"
}

func (idp *IDP) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	iss := idp.issuer()
	meta := map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/authorize",
		"token_endpoint":                        iss + "/token",
		"userinfo_endpoint":                     iss + "/userinfo",
		"introspection_endpoint":                iss + "/introspect",
		"revocation_endpoint":                   iss + "/revoke",
		"device_authorization_endpoint":         iss + "/device_authorization",
		"backchannel_authentication_endpoint":   iss + "/bc-authorize",
		"pushed_authorization_request_endpoint": iss + "/par",
		"registration_endpoint":                 iss + "/register",
		"end_session_endpoint":                  iss + "/logout",
		"jwks_uri":                              iss + "/jwks.json",
		"response_types_supported": []string{
			"code", "token", "id_token", "id_token token",
			"code id_token", "code token", "code id_token token",
		},
		"response_modes_supported": []string{"query", "fragment", "form_post"},
		"grant_types_supported": []string{
			"authorization_code",
			"implicit",
			"client_credentials",
			"password",
			"refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code",
			"urn:ietf:params:oauth:grant-type:ciba",
			"urn:ietf:params:oauth:grant-type:token-exchange",
			"urn:ietf:params:oauth:grant-type:jwt-bearer",
		},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access", "api:read", "api:write"},
		"token_endpoint_auth_methods_supported": []string{
			"client_secret_basic", "client_secret_post", "private_key_jwt", "client_secret_jwt", "none",
		},
		"code_challenge_methods_supported": []string{"S256", "plain"},
		"dpop_signing_alg_values_supported": []string{"ES256", "RS256", "EdDSA"},
	}
	writeJSON(w, http.StatusOK, meta)
}

func (idp *IDP) handleJWKS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, jose.ToJWKS([]*jose.KeyPair{idp.signingKey}))
}

func (idp *IDP) handlePAR(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	reqURI := "urn:ietf:params:oauth:request_uri:" + jose.RandomBase64URL(16)
	idp.mu.Lock()
	idp.parRequests[reqURI] = r.Form
	idp.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{
		"request_uri": reqURI,
		"expires_in":  90,
	})
}

func (idp *IDP) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if reqURI := q.Get("request_uri"); reqURI != "" {
		idp.mu.RLock()
		parForm, ok := idp.parRequests[reqURI]
		idp.mu.RUnlock()
		if !ok {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request_uri", "unknown or expired request_uri")
			return
		}
		q = parForm
	} else if reqJWT := q.Get("request"); reqJWT != "" {
		decoded := jose.DecodeJWT(reqJWT)
		if !decoded.ValidFormat {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request_object", decoded.Error)
			return
		}
		q = url.Values{}
		for k, v := range decoded.Payload {
			if s, ok := v.(string); ok {
				q.Set(k, s)
			}
		}
	}

	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is required")
		return
	}
	clientID := q.Get("client_id")
	respType := q.Get("response_type")
	if respType == "" {
		respType = "code"
	}
	respMode := q.Get("response_mode")
	if respMode == "" {
		if strings.Contains(respType, "token") || strings.Contains(respType, "id_token") {
			respMode = "fragment"
		} else {
			respMode = "query"
		}
	}
	state := q.Get("state")
	nonce := q.Get("nonce")
	scope := q.Get("scope")
	if scope == "" {
		scope = "openid profile email"
	}

	subject := q.Get("login_hint")
	if subject == "" {
		subject = "sandbox-user-01"
	}

	out := url.Values{}
	if state != "" {
		out.Set("state", state)
	}

	parts := strings.Fields(respType)
	hasCode := false
	hasToken := false
	hasIDToken := false
	for _, p := range parts {
		switch p {
		case "code":
			hasCode = true
		case "token":
			hasToken = true
		case "id_token":
			hasIDToken = true
		}
	}

	if hasCode {
		code := "code-" + jose.RandomBase64URL(18)
		idp.mu.Lock()
		idp.codes[code] = &authCodeData{
			ClientID:            clientID,
			RedirectURI:         redirectURI,
			Scope:               scope,
			Nonce:               nonce,
			CodeChallenge:       q.Get("code_challenge"),
			CodeChallengeMethod: q.Get("code_challenge_method"),
			Subject:             subject,
			ExpiresAt:           time.Now().Add(5 * time.Minute),
		}
		idp.mu.Unlock()
		out.Set("code", code)
	}

	if hasToken {
		at, _ := idp.mintAccessToken(subject, clientID, scope, "")
		out.Set("access_token", at)
		out.Set("token_type", "Bearer")
		out.Set("expires_in", "3600")
	}

	if hasIDToken {
		idt, _ := idp.mintIDToken(subject, clientID, nonce, out.Get("code"), out.Get("access_token"))
		out.Set("id_token", idt)
	}

	if respMode == "form_post" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var inputs strings.Builder
		for k, vals := range out {
			for _, v := range vals {
				inputs.WriteString(fmt.Sprintf(`<input type="hidden" name="%s" value="%s" />`,
					html.EscapeString(k), html.EscapeString(v)))
			}
		}
		fmt.Fprintf(w, `<!doctype html><html><body onload="document.forms[0].submit()">
<form method="post" action="%s">%s<noscript><button type="submit">Continue</button></noscript></form>
</body></html>`, html.EscapeString(redirectURI), inputs.String())
		return
	}

	target, err := url.Parse(redirectURI)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid redirect_uri")
		return
	}
	if respMode == "fragment" {
		target.Fragment = out.Encode()
	} else {
		existing := target.Query()
		for k, vals := range out {
			for _, v := range vals {
				existing.Set(k, v)
			}
		}
		target.RawQuery = existing.Encode()
	}
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (idp *IDP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	grantType := r.Form.Get("grant_type")
	clientID := extractClientID(r)
	if clientID == "" {
		clientID = "roauth-sandbox-client"
	}

	dpopThumbprint := ""
	if dpopHeader := r.Header.Get("DPoP"); dpopHeader != "" {
		dec := jose.DecodeJWT(dpopHeader)
		if dec.ValidFormat {
			if jwk, ok := dec.Header["jwk"].(map[string]any); ok {
				if tp, err := jose.Thumbprint(jwk); err == nil {
					dpopThumbprint = tp
				}
			}
		}
	}

	var subject, scope, nonce string

	switch grantType {
	case "authorization_code":
		code := r.Form.Get("code")
		idp.mu.Lock()
		cd, ok := idp.codes[code]
		if ok {
			delete(idp.codes, code)
		}
		idp.mu.Unlock()
		if !ok || time.Now().After(cd.ExpiresAt) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
			return
		}
		if cd.CodeChallenge != "" {
			verifier := r.Form.Get("code_verifier")
			if verifier == "" || jose.PKCEChallenge(verifier, cd.CodeChallengeMethod) != cd.CodeChallenge {
				writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier mismatch")
				return
			}
		}
		subject = cd.Subject
		scope = cd.Scope
		nonce = cd.Nonce

	case "client_credentials":
		subject = clientID
		scope = r.Form.Get("scope")
		if scope == "" {
			scope = "api:read api:write"
		}

	case "password":
		username := r.Form.Get("username")
		if username == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "username is required")
			return
		}
		subject = username
		scope = r.Form.Get("scope")
		if scope == "" {
			scope = "openid profile email"
		}

	case "refresh_token":
		rt := r.Form.Get("refresh_token")
		idp.mu.RLock()
		rec, ok := idp.refreshMap[rt]
		idp.mu.RUnlock()
		if !ok || !rec.Active {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or revoked refresh_token")
			return
		}
		subject = rec.Subject
		scope = rec.Scope
		if reqScope := r.Form.Get("scope"); reqScope != "" {
			scope = reqScope
		}

	case "urn:ietf:params:oauth:grant-type:device_code":
		dc := r.Form.Get("device_code")
		idp.mu.RLock()
		dd, ok := idp.deviceCodes[dc]
		idp.mu.RUnlock()
		if !ok || time.Now().After(dd.ExpiresAt) {
			writeOAuthError(w, http.StatusBadRequest, "expired_token", "invalid or expired device_code")
			return
		}
		if !dd.Approved {
			writeOAuthError(w, http.StatusBadRequest, "authorization_pending", "user has not yet approved the device")
			return
		}
		subject = "sandbox-device-user"
		scope = dd.Scope

	case "urn:ietf:params:oauth:grant-type:ciba":
		reqID := r.Form.Get("auth_req_id")
		idp.mu.RLock()
		cd, ok := idp.cibaReqs[reqID]
		idp.mu.RUnlock()
		if !ok || time.Now().After(cd.ExpiresAt) {
			writeOAuthError(w, http.StatusBadRequest, "expired_token", "invalid or expired auth_req_id")
			return
		}
		if !cd.Approved {
			writeOAuthError(w, http.StatusBadRequest, "authorization_pending", "backchannel authentication pending")
			return
		}
		subject = cd.LoginHint
		if subject == "" {
			subject = "sandbox-ciba-user"
		}
		scope = cd.Scope

	case "urn:ietf:params:oauth:grant-type:token-exchange":
		subjToken := r.Form.Get("subject_token")
		if subjToken == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token is required")
			return
		}
		subject = "exchanged-user"
		if dec := jose.DecodeJWT(subjToken); dec.ValidFormat {
			if sub, ok := dec.Payload["sub"].(string); ok && sub != "" {
				subject = sub
			}
		}
		scope = r.Form.Get("scope")
		if scope == "" {
			scope = "openid profile"
		}

	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		assertion := r.Form.Get("assertion")
		if assertion == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "assertion is required")
			return
		}
		dec := jose.DecodeJWT(assertion)
		if !dec.ValidFormat {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid JWT assertion")
			return
		}
		subject, _ = dec.Payload["sub"].(string)
		if subject == "" {
			subject = "jwt-bearer-user"
		}
		scope = r.Form.Get("scope")
		if scope == "" {
			scope = "api:read"
		}

	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type: "+grantType)
		return
	}

	at, err := idp.mintAccessToken(subject, clientID, scope, dpopThumbprint)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}

	tokenType := "Bearer"
	if dpopThumbprint != "" {
		tokenType = "DPoP"
	}

	resp := map[string]any{
		"access_token": at,
		"token_type":   tokenType,
		"expires_in":   3600,
		"scope":        scope,
	}

	if grantType == "urn:ietf:params:oauth:grant-type:token-exchange" {
		resp["issued_token_type"] = "urn:ietf:params:oauth:token-type:access_token"
	}

	if strings.Contains(scope, "openid") && grantType != "client_credentials" {
		idt, err := idp.mintIDToken(subject, clientID, nonce, "", at)
		if err == nil {
			resp["id_token"] = idt
		}
	}

	if grantType != "client_credentials" {
		rt := "rt-" + jose.RandomBase64URL(24)
		idp.mu.Lock()
		idp.refreshMap[rt] = &tokenRecord{
			Active:    true,
			Subject:   subject,
			ClientID:  clientID,
			Scope:     scope,
			TokenType: "refresh_token",
			Exp:       time.Now().Add(24 * time.Hour).Unix(),
		}
		idp.mu.Unlock()
		resp["refresh_token"] = rt
	}

	writeJSON(w, http.StatusOK, resp)
}

func (idp *IDP) handleDeviceAuth(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	dc := "dc-" + jose.RandomBase64URL(18)
	uc := strings.ToUpper(jose.RandomHex(2) + "-" + jose.RandomHex(2))
	scope := r.Form.Get("scope")
	if scope == "" {
		scope = "openid profile"
	}
	idp.mu.Lock()
	idp.deviceCodes[dc] = &deviceData{
		ClientID:  extractClientID(r),
		Scope:     scope,
		UserCode:  uc,
		Approved:  false,
		ExpiresAt: time.Now().Add(10 * time.Minute),
	}
	idp.mu.Unlock()

	verifyURI := idp.issuer() + "/device"
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":               dc,
		"user_code":                 uc,
		"verification_uri":          verifyURI,
		"verification_uri_complete": verifyURI + "?user_code=" + url.QueryEscape(uc),
		"expires_in":                600,
		"interval":                  2,
	})
}

func (idp *IDP) handleDeviceVerifyPage(w http.ResponseWriter, r *http.Request) {
	uc := strings.TrimSpace(r.URL.Query().Get("user_code"))
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		uc = strings.TrimSpace(r.Form.Get("user_code"))
		approved := false
		idp.mu.Lock()
		for _, dd := range idp.deviceCodes {
			if strings.EqualFold(dd.UserCode, uc) {
				dd.Approved = true
				approved = true
			}
		}
		idp.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if approved {
			fmt.Fprintf(w, `<!doctype html><html><body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:40px">
<h2>Device Approved</h2><p>Code <code>%s</code> has been authorized. You may close this tab and return to rOauth.</p></body></html>`, html.EscapeString(uc))
		} else {
			fmt.Fprintf(w, `<!doctype html><html><body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:40px">
<h2>Unknown Code</h2><p>Could not find device code <code>%s</code>.</p></body></html>`, html.EscapeString(uc))
		}
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><html><body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:40px">
<h2>Sandbox IdP — Device Verification</h2>
<form method="post">
  <label>User Code: <input name="user_code" value="%s" style="padding:8px;font-size:16px" /></label>
  <button type="submit" style="padding:8px 16px;font-size:16px;cursor:pointer">Approve Device</button>
</form></body></html>`, html.EscapeString(uc))
}

func (idp *IDP) handleCIBA(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	reqID := "ciba-" + jose.RandomBase64URL(18)
	scope := r.Form.Get("scope")
	if scope == "" {
		scope = "openid profile"
	}
	hint := r.Form.Get("login_hint")
	idp.mu.Lock()
	idp.cibaReqs[reqID] = &cibaData{
		ClientID:  extractClientID(r),
		Scope:     scope,
		LoginHint: hint,
		Approved:  false,
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	idp.mu.Unlock()

	// Simulate user approving on their mobile authenticator after 2 seconds
	go func(id string) {
		time.Sleep(2 * time.Second)
		idp.mu.Lock()
		if cd, ok := idp.cibaReqs[id]; ok {
			cd.Approved = true
		}
		idp.mu.Unlock()
	}(reqID)

	writeJSON(w, http.StatusOK, map[string]any{
		"auth_req_id": reqID,
		"expires_in":  300,
		"interval":    2,
	})
}

func (idp *IDP) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	token := ""
	if strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimPrefix(auth, "Bearer ")
	} else if strings.HasPrefix(auth, "DPoP ") {
		token = strings.TrimPrefix(auth, "DPoP ")
	}
	idp.mu.RLock()
	rec, ok := idp.tokens[token]
	idp.mu.RUnlock()
	if !ok || !rec.Active {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "token is invalid or revoked")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sub":                rec.Subject,
		"name":               "Sandbox User",
		"preferred_username": rec.Subject,
		"email":              rec.Subject + "@sandbox.local",
		"email_verified":     true,
	})
}

func (idp *IDP) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tok := r.Form.Get("token")
	idp.mu.RLock()
	rec, ok := idp.tokens[tok]
	if !ok {
		rec, ok = idp.refreshMap[tok]
	}
	idp.mu.RUnlock()
	if !ok || !rec.Active || time.Now().Unix() > rec.Exp {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active":     true,
		"sub":        rec.Subject,
		"client_id":  rec.ClientID,
		"scope":      rec.Scope,
		"token_type": rec.TokenType,
		"exp":        rec.Exp,
		"iss":        idp.issuer(),
	})
}

func (idp *IDP) handleRevoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tok := r.Form.Get("token")
	idp.mu.Lock()
	if rec, ok := idp.tokens[tok]; ok {
		rec.Active = false
	}
	if rec, ok := idp.refreshMap[tok]; ok {
		rec.Active = false
	}
	idp.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (idp *IDP) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	body["client_id"] = "dcr-" + jose.RandomHex(6)
	body["client_secret"] = "secret-" + jose.RandomBase64URL(16)
	body["client_id_issued_at"] = time.Now().Unix()
	writeJSON(w, http.StatusCreated, body)
}

func (idp *IDP) handleLogout(w http.ResponseWriter, r *http.Request) {
	postLogout := r.URL.Query().Get("post_logout_redirect_uri")
	state := r.URL.Query().Get("state")
	if postLogout != "" {
		u, err := url.Parse(postLogout)
		if err == nil {
			if state != "" {
				q := u.Query()
				q.Set("state", state)
				u.RawQuery = q.Encode()
			}
			http.Redirect(w, r, u.String(), http.StatusFound)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<!doctype html><html><body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:40px">
<h2>Logged Out</h2><p>Sandbox IdP session ended.</p></body></html>`)
}

func (idp *IDP) mintAccessToken(subject, clientID, scope, dpopJKT string) (string, error) {
	now := time.Now().Unix()
	exp := now + 3600
	claims := map[string]any{
		"iss":       idp.issuer(),
		"sub":       subject,
		"aud":       "sandbox-api",
		"client_id": clientID,
		"scope":     scope,
		"jti":       jose.RandomBase64URL(12),
		"iat":       now,
		"exp":       exp,
	}
	if dpopJKT != "" {
		claims["cnf"] = map[string]any{"jkt": dpopJKT}
	}
	tok, err := jose.SignJWT(map[string]any{"typ": "at+jwt"}, claims, idp.signingKey)
	if err != nil {
		return "", err
	}
	idp.mu.Lock()
	idp.tokens[tok] = &tokenRecord{
		Active:    true,
		Subject:   subject,
		ClientID:  clientID,
		Scope:     scope,
		TokenType: "Bearer",
		Exp:       exp,
	}
	idp.mu.Unlock()
	return tok, nil
}

func (idp *IDP) mintIDToken(subject, clientID, nonce, code, accessToken string) (string, error) {
	now := time.Now().Unix()
	claims := map[string]any{
		"iss":                idp.issuer(),
		"sub":                subject,
		"aud":                clientID,
		"iat":                now,
		"exp":                now + 3600,
		"auth_time":          now,
		"name":               "Sandbox User",
		"preferred_username": subject,
		"email":              subject + "@sandbox.local",
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if code != "" {
		claims["c_hash"] = leftHalfHash(code)
	}
	if accessToken != "" {
		claims["at_hash"] = leftHalfHash(accessToken)
	}
	return jose.SignJWT(map[string]any{"typ": "JWT"}, claims, idp.signingKey)
}

func leftHalfHash(val string) string {
	sum := sha256.Sum256([]byte(val))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func extractClientID(r *http.Request) string {
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		return u
	}
	if cid := r.Form.Get("client_id"); cid != "" {
		return cid
	}
	if assertion := r.Form.Get("client_assertion"); assertion != "" {
		if dec := jose.DecodeJWT(assertion); dec.ValidFormat {
			if sub, _ := dec.Payload["sub"].(string); sub != "" {
				return sub
			}
			if iss, _ := dec.Payload["iss"].(string); iss != "" {
				return iss
			}
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
