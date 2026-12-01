package server

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/roauth/roauth/internal/jose"
	"github.com/roauth/roauth/internal/oauth"
	"github.com/roauth/roauth/internal/sandboxidp"
	"github.com/roauth/roauth/internal/store"
)

//go:embed web/*
var webFS embed.FS

type pendingAuth struct {
	EnvID        string    `json:"env_id"`
	RedirectURI  string    `json:"redirect_uri"`
	CodeVerifier string    `json:"code_verifier,omitempty"`
	Nonce        string    `json:"nonce,omitempty"`
	UseDPoP      bool      `json:"use_dpop,omitempty"`
	DPoPKeyID    string    `json:"dpop_key_id,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type CallbackPayload struct {
	State       string            `json:"state"`
	Code        string            `json:"code,omitempty"`
	AccessToken string            `json:"access_token,omitempty"`
	IDToken     string            `json:"id_token,omitempty"`
	TokenType   string            `json:"token_type,omitempty"`
	ExpiresIn   string            `json:"expires_in,omitempty"`
	Scope       string            `json:"scope,omitempty"`
	Error       string            `json:"error,omitempty"`
	ErrorDesc   string            `json:"error_description,omitempty"`
	RawParams   map[string]string `json:"raw_params"`
	ReceivedAt  string            `json:"received_at"`
	DecodedID   *jose.DecodedJWT  `json:"decoded_id,omitempty"`
	DecodedAT   *jose.DecodedJWT  `json:"decoded_access,omitempty"`
}

// Server wires together the Store, SandboxIdP, OAuth APIs, and embedded Web UI.
type Server struct {
	store      *store.Store
	idp        *sandboxidp.IDP
	baseURL    string
	mu         sync.RWMutex
	pending    map[string]*pendingAuth
	callbacks  map[string]*CallbackPayload
	lastLogout *CallbackPayload
}

// New creates a configured Server.
func New(st *store.Store, idp *sandboxidp.IDP, baseURL string) *Server {
	return &Server{
		store:     st,
		idp:       idp,
		baseURL:   strings.TrimRight(baseURL, "/"),
		pending:   make(map[string]*pendingAuth),
		callbacks: make(map[string]*CallbackPayload),
	}
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Built-in Sandbox IdP
	if s.idp != nil {
		mux.Handle("/sandbox-idp/", http.StripPrefix("/sandbox-idp", s.idp.Handler()))
	}

	// OAuth/OIDC Callbacks
	mux.HandleFunc("/callback", s.handleCallback)
	mux.HandleFunc("/api/callbacks/ingest", s.handleCallbackIngest)
	mux.HandleFunc("/api/callbacks/", s.handleGetCallback)
	mux.HandleFunc("/logout-callback", s.handleLogoutCallback)

	// Environments
	mux.HandleFunc("/api/environments", s.handleEnvironments)
	mux.HandleFunc("/api/environments/", s.handleEnvironmentByID)

	// Discovery / WebFinger / DCR / JWKS
	mux.HandleFunc("/api/discover", s.handleDiscover)
	mux.HandleFunc("/api/webfinger", s.handleWebFinger)
	mux.HandleFunc("/api/dcr", s.handleDCR)
	mux.HandleFunc("/api/jwks-fetch", s.handleJWKSFetch)

	// Keys & JWT utilities
	mux.HandleFunc("/api/keys", s.handleKeys)
	mux.HandleFunc("/api/keys/", s.handleKeyByID)
	mux.HandleFunc("/api/jwt/decode", s.handleJWTDecode)
	mux.HandleFunc("/api/jwt/sign", s.handleJWTSign)
	mux.HandleFunc("/api/jwt/verify", s.handleJWTVerify)

	// OAuth / OIDC Flows
	mux.HandleFunc("/api/flows/authorize-url", s.handleAuthorizeURL)
	mux.HandleFunc("/api/flows/token", s.handleTokenFlow)
	mux.HandleFunc("/api/flows/device-auth", s.handleDeviceAuth)
	mux.HandleFunc("/api/flows/ciba", s.handleCIBA)
	mux.HandleFunc("/api/flows/introspect", s.handleIntrospect)
	mux.HandleFunc("/api/flows/revoke", s.handleRevoke)
	mux.HandleFunc("/api/flows/userinfo", s.handleUserInfo)
	mux.HandleFunc("/api/flows/logout-url", s.handleLogoutURL)

	// History
	mux.HandleFunc("/api/history", s.handleHistory)

	// Embedded Web UI
	sub, err := fs.Sub(webFS, "web")
	if err == nil {
		mux.Handle("/", http.FileServer(http.FS(sub)))
	}

	return mux
}

func (s *Server) keyLookup(kid string) (*jose.KeyPair, bool) {
	if kid == "" {
		keys := s.store.ListKeys()
		if len(keys) > 0 {
			return keys[0], true
		}
		return nil, false
	}
	return s.store.GetKey(kid)
}

func (s *Server) handleEnvironments(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.ListEnvironments())
	case http.MethodPost:
		var env store.Environment
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if env.RedirectURI == "" {
			env.RedirectURI = s.baseURL + "/callback"
		}
		if env.PostLogoutRedirectURI == "" {
			env.PostLogoutRedirectURI = s.baseURL + "/logout-callback"
		}
		if err := s.store.SaveEnvironment(&env); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, env)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleEnvironmentByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/environments/")
	if rest == "" {
		http.NotFound(w, r)
		return
	}
	if parts := strings.Split(rest, "/"); len(parts) >= 2 && parts[1] == "clients" {
		s.handleEnvironmentClients(w, r, parts[0], parts[2:])
		return
	}
	id := rest
	switch r.Method {
	case http.MethodGet:
		env, ok := s.store.GetEnvironment(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusOK, env)
	case http.MethodPut:
		var env store.Environment
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		env.ID = id
		if err := s.store.SaveEnvironment(&env); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, env)
	case http.MethodDelete:
		if err := s.store.DeleteEnvironment(id); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleEnvironmentClients(w http.ResponseWriter, r *http.Request, envID string, sub []string) {
	env, ok := s.store.GetEnvironment(envID)
	if !ok {
		http.NotFound(w, r)
		return
	}

	// GET /api/environments/{envId}/clients
	if len(sub) == 0 || sub[0] == "" {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, env.Clients)
		case http.MethodPost:
			var client store.OAuthClient
			if err := json.NewDecoder(r.Body).Decode(&client); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if len(client.RedirectURIs) == 0 {
				client.RedirectURIs = []string{s.baseURL + "/callback"}
			}
			if len(client.PostLogoutRedirectURIs) == 0 {
				client.PostLogoutRedirectURIs = []string{s.baseURL + "/logout-callback"}
			}
			saved, err := s.store.SaveClient(envID, &client)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, saved)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}

	clientID := sub[0]
	// GET /api/environments/{envId}/clients/{clientId}/jwks
	if len(sub) == 2 && sub[1] == "jwks" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		c := env.ResolveClient(clientID)
		jwks, err := oauth.ClientPublicJWKS(c, s.keyLookup)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, jwks)
		return
	}

	// PUT / DELETE /api/environments/{envId}/clients/{clientId}
	switch r.Method {
	case http.MethodPut:
		var client store.OAuthClient
		if err := json.NewDecoder(r.Body).Decode(&client); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		client.ID = clientID
		saved, err := s.store.SaveClient(envID, &client)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		if err := s.store.DeleteClient(envID, clientID); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDiscover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Issuer   string `json:"issuer"`
		Insecure bool   `json:"insecure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	meta, trace, err := oauth.Discover(req.Issuer, req.Insecure)
	resp := map[string]any{"metadata": meta, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
		writeJSON(w, http.StatusBadGateway, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWebFinger(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Resource string `json:"resource"`
		Rel      string `json:"rel"`
		Insecure bool   `json:"insecure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	data, trace, err := oauth.WebFinger(req.Resource, req.Rel, req.Insecure)
	resp := map[string]any{"data": data, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDCR(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RegistrationEndpoint string         `json:"registration_endpoint"`
		BearerToken          string         `json:"bearer_token"`
		Payload              map[string]any `json:"payload"`
		Insecure             bool           `json:"insecure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	data, trace, err := oauth.DynamicClientRegister(req.RegistrationEndpoint, req.Payload, req.BearerToken, req.Insecure)
	resp := map[string]any{"client": data, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleJWKSFetch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JWKSUri  string `json:"jwks_uri"`
		Insecure bool   `json:"insecure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	httpReq, err := http.NewRequest(http.MethodGet, req.JWKSUri, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	trace, body, err := oauth.DoTraced(oauth.NewHTTPClient(req.Insecure), httpReq, nil)
	var jwks map[string]any
	_ = json.Unmarshal(body, &jwks)
	resp := map[string]any{"jwks": jwks, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		keys := s.store.ListKeys()
		writeJSON(w, http.StatusOK, map[string]any{
			"keys": keys,
			"jwks": jose.ToJWKS(keys),
		})
	case http.MethodPost:
		var req struct {
			KID string `json:"kid"`
			Alg string `json:"alg"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		kp, err := jose.GenerateKey(req.KID, req.Alg)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.store.SaveKey(kp); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, kp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleKeyByID(w http.ResponseWriter, r *http.Request) {
	kid := strings.TrimPrefix(r.URL.Path, "/api/keys/")
	if kid == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodDelete {
		if err := s.store.DeleteKey(kid); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleJWTDecode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, jose.DecodeJWT(req.Token))
}

func (s *Server) handleJWTSign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		KID     string         `json:"kid"`
		Header  map[string]any `json:"header"`
		Payload map[string]any `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kp, ok := s.keyLookup(req.KID)
	if !ok {
		writeError(w, http.StatusNotFound, "signing key not found")
		return
	}
	tok, err := jose.SignJWT(req.Header, req.Payload, kp)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":   tok,
		"decoded": jose.DecodeJWT(tok),
	})
}

func (s *Server) handleJWTVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token      string `json:"token"`
		KeyID      string `json:"kid"`
		JWKSUri    string `json:"jwks_uri"`
		JWKSJSON   string `json:"jwks_json"`
		PublicPEM  string `json:"public_pem"`
		HMACSecret string `json:"hmac_secret"`
		Insecure   bool   `json:"insecure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var valid bool
	var alg string
	var err error

	switch {
	case req.JWKSUri != "":
		httpReq, _ := http.NewRequest(http.MethodGet, req.JWKSUri, nil)
		_, body, fetchErr := oauth.DoTraced(oauth.NewHTTPClient(req.Insecure), httpReq, nil)
		if fetchErr != nil {
			writeError(w, http.StatusBadGateway, fetchErr.Error())
			return
		}
		var jwks map[string]any
		if uErr := json.Unmarshal(body, &jwks); uErr != nil {
			writeError(w, http.StatusBadRequest, uErr.Error())
			return
		}
		valid, alg, err = jose.VerifyJWTWithJWKS(req.Token, jwks)

	case strings.TrimSpace(req.JWKSJSON) != "":
		var raw map[string]any
		if uErr := json.Unmarshal([]byte(req.JWKSJSON), &raw); uErr != nil {
			writeError(w, http.StatusBadRequest, uErr.Error())
			return
		}
		if _, hasKeys := raw["keys"]; hasKeys {
			valid, alg, err = jose.VerifyJWTWithJWKS(req.Token, raw)
		} else {
			pub, sec, pErr := jose.ParseJWK(raw)
			if pErr != nil {
				writeError(w, http.StatusBadRequest, pErr.Error())
				return
			}
			valid, alg, err = jose.VerifyJWT(req.Token, pub, sec)
		}

	case strings.TrimSpace(req.PublicPEM) != "":
		pub, pErr := jose.ParsePublicPEM(req.PublicPEM)
		if pErr != nil {
			writeError(w, http.StatusBadRequest, pErr.Error())
			return
		}
		valid, alg, err = jose.VerifyJWT(req.Token, pub, nil)

	case req.HMACSecret != "":
		valid, alg, err = jose.VerifyJWT(req.Token, nil, []byte(req.HMACSecret))

	case req.KeyID != "":
		kp, ok := s.store.GetKey(req.KeyID)
		if !ok {
			writeError(w, http.StatusNotFound, "key not found")
			return
		}
		if kp.Kty == "oct" {
			sec, _ := kp.SecretBytes()
			valid, alg, err = jose.VerifyJWT(req.Token, nil, sec)
		} else {
			pub, _ := kp.PublicKey()
			valid, alg, err = jose.VerifyJWT(req.Token, pub, nil)
		}

	default:
		writeError(w, http.StatusBadRequest, "provide a key, JWKS URI, JWK/JWKS JSON, PEM, or HMAC secret")
		return
	}

	resp := map[string]any{"valid": valid, "alg": alg}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthorizeURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID          string `json:"env_id"`
		ClientRecordID string `json:"client_record_id"`
		oauth.AuthURLRequest
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	clientCfg := env.ResolveClient(req.ClientRecordID)

	res, err := oauth.BuildAuthorizationURL(req.AuthURLRequest, env, clientCfg, s.keyLookup)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res})
		return
	}

	s.mu.Lock()
	s.pending[res.State] = &pendingAuth{
		EnvID:        env.ID,
		RedirectURI:  firstNonEmpty(req.RedirectURI, clientCfg.DefaultRedirectURI(env.RedirectURI)),
		CodeVerifier: res.CodeVerifier,
		Nonce:        res.Nonce,
		CreatedAt:    time.Now(),
	}
	s.mu.Unlock()

	_ = s.store.AddHistory(&store.HistoryEntry{
		Flow:    "authorize (" + firstNonEmpty(req.ResponseType, "code") + ")",
		EnvName: env.Name + " / " + clientCfg.Name,
		Success: true,
		Summary: "Generated authorization URL for state " + res.State,
		Detail:  map[string]any{"url": res.AuthorizationURL, "par_trace": res.PARTrace},
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTokenFlow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID            string            `json:"env_id"`
		ClientRecordID   string            `json:"client_record_id"`
		GrantType        string            `json:"grant_type"`
		Code             string            `json:"code"`
		RedirectURI      string            `json:"redirect_uri"`
		CodeVerifier     string            `json:"code_verifier"`
		Scope            string            `json:"scope"`
		RefreshToken     string            `json:"refresh_token"`
		Username         string            `json:"username"`
		Password         string            `json:"password"`
		DeviceCode       string            `json:"device_code"`
		AuthReqID        string            `json:"auth_req_id"`
		SubjectToken     string            `json:"subject_token"`
		SubjectTokenType string            `json:"subject_token_type"`
		ActorToken       string            `json:"actor_token"`
		ActorTokenType   string            `json:"actor_token_type"`
		RequestedType    string            `json:"requested_token_type"`
		Audience         string            `json:"audience"`
		Resource         string            `json:"resource"`
		Assertion        string            `json:"assertion"`
		UseDPoP          bool              `json:"use_dpop"`
		DPoPKeyID        string            `json:"dpop_key_id"`
		ExtraParams      map[string]string `json:"extra_params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	clientCfg := env.ResolveClient(req.ClientRecordID)

	form := url.Values{}
	form.Set("grant_type", req.GrantType)
	setIfNotEmpty(form, "code", req.Code)
	setIfNotEmpty(form, "redirect_uri", req.RedirectURI)
	setIfNotEmpty(form, "code_verifier", req.CodeVerifier)
	setIfNotEmpty(form, "scope", req.Scope)
	setIfNotEmpty(form, "refresh_token", req.RefreshToken)
	setIfNotEmpty(form, "username", req.Username)
	setIfNotEmpty(form, "password", req.Password)
	setIfNotEmpty(form, "device_code", req.DeviceCode)
	setIfNotEmpty(form, "auth_req_id", req.AuthReqID)
	setIfNotEmpty(form, "subject_token", req.SubjectToken)
	setIfNotEmpty(form, "subject_token_type", req.SubjectTokenType)
	setIfNotEmpty(form, "actor_token", req.ActorToken)
	setIfNotEmpty(form, "actor_token_type", req.ActorTokenType)
	setIfNotEmpty(form, "requested_token_type", req.RequestedType)
	setIfNotEmpty(form, "audience", req.Audience)
	setIfNotEmpty(form, "resource", req.Resource)
	setIfNotEmpty(form, "assertion", req.Assertion)
	for k, v := range req.ExtraParams {
		if k != "" && v != "" {
			form.Set(k, v)
		}
	}

	var dpopKey *jose.KeyPair
	if req.UseDPoP {
		if k, found := s.keyLookup(req.DPoPKeyID); found && k.Kty != "oct" {
			dpopKey = k
		} else {
			dpopKey, _ = jose.GenerateKey("ephemeral-dpop", "ES256")
		}
	}

	res, err := oauth.ExchangeToken(env, clientCfg, form, dpopKey, s.keyLookup)
	success := err == nil && res != nil && res.Trace != nil && res.Trace.StatusCode >= 200 && res.Trace.StatusCode < 300
	summary := fmt.Sprintf("grant_type=%s -> HTTP %d", req.GrantType, statusOf(res))
	_ = s.store.AddHistory(&store.HistoryEntry{
		Flow:    "token (" + req.GrantType + ")",
		EnvName: env.Name + " / " + clientCfg.Name,
		Success: success,
		Summary: summary,
		Detail:  map[string]any{"trace": res.Trace},
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeviceAuth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID          string            `json:"env_id"`
		ClientRecordID string            `json:"client_record_id"`
		Scope          string            `json:"scope"`
		ExtraParams    map[string]string `json:"extra_params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	clientCfg := env.ResolveClient(req.ClientRecordID)
	data, trace, err := oauth.CallDeviceAuthorization(env, clientCfg, req.Scope, req.ExtraParams, s.keyLookup)
	resp := map[string]any{"data": data, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	_ = s.store.AddHistory(&store.HistoryEntry{
		Flow:    "device_authorization",
		EnvName: env.Name + " / " + clientCfg.Name,
		Success: err == nil && trace != nil && trace.StatusCode < 300,
		Summary: "Device authorization initiated",
		Detail:  map[string]any{"trace": trace},
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCIBA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID           string            `json:"env_id"`
		ClientRecordID  string            `json:"client_record_id"`
		Scope           string            `json:"scope"`
		LoginHint       string            `json:"login_hint"`
		LoginHintToken  string            `json:"login_hint_token"`
		IDTokenHint     string            `json:"id_token_hint"`
		BindingMessage  string            `json:"binding_message"`
		UserCode        string            `json:"user_code"`
		RequestedExpiry string            `json:"requested_expiry"`
		ACRValues       string            `json:"acr_values"`
		ExtraParams     map[string]string `json:"extra_params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	clientCfg := env.ResolveClient(req.ClientRecordID)
	form := url.Values{}
	setIfNotEmpty(form, "scope", req.Scope)
	setIfNotEmpty(form, "login_hint", req.LoginHint)
	setIfNotEmpty(form, "login_hint_token", req.LoginHintToken)
	setIfNotEmpty(form, "id_token_hint", req.IDTokenHint)
	setIfNotEmpty(form, "binding_message", req.BindingMessage)
	setIfNotEmpty(form, "user_code", req.UserCode)
	setIfNotEmpty(form, "requested_expiry", req.RequestedExpiry)
	setIfNotEmpty(form, "acr_values", req.ACRValues)
	for k, v := range req.ExtraParams {
		if k != "" && v != "" {
			form.Set(k, v)
		}
	}
	data, trace, err := oauth.CallCIBA(env, clientCfg, form, s.keyLookup)
	resp := map[string]any{"data": data, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	_ = s.store.AddHistory(&store.HistoryEntry{
		Flow:    "ciba",
		EnvName: env.Name + " / " + clientCfg.Name,
		Success: err == nil && trace != nil && trace.StatusCode < 300,
		Summary: "CIBA backchannel authentication initiated",
		Detail:  map[string]any{"trace": trace},
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID          string `json:"env_id"`
		ClientRecordID string `json:"client_record_id"`
		Token          string `json:"token"`
		TokenTypeHint  string `json:"token_type_hint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	clientCfg := env.ResolveClient(req.ClientRecordID)
	data, trace, err := oauth.CallIntrospect(env, clientCfg, req.Token, req.TokenTypeHint, s.keyLookup)
	resp := map[string]any{"data": data, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID          string `json:"env_id"`
		ClientRecordID string `json:"client_record_id"`
		Token          string `json:"token"`
		TokenTypeHint  string `json:"token_type_hint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	clientCfg := env.ResolveClient(req.ClientRecordID)
	trace, err := oauth.CallRevoke(env, clientCfg, req.Token, req.TokenTypeHint, s.keyLookup)
	resp := map[string]any{"trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID       string `json:"env_id"`
		AccessToken string `json:"access_token"`
		Method      string `json:"method"`
		UseDPoP     bool   `json:"use_dpop"`
		DPoPKeyID   string `json:"dpop_key_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	var dpopKey *jose.KeyPair
	if req.UseDPoP {
		if k, found := s.keyLookup(req.DPoPKeyID); found && k.Kty != "oct" {
			dpopKey = k
		}
	}
	data, trace, err := oauth.CallUserInfo(env, req.AccessToken, req.Method, dpopKey)
	resp := map[string]any{"data": data, "trace": trace}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogoutURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnvID                 string `json:"env_id"`
		ClientRecordID        string `json:"client_record_id"`
		IDTokenHint           string `json:"id_token_hint"`
		PostLogoutRedirectURI string `json:"post_logout_redirect_uri"`
		State                 string `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, ok := s.store.GetEnvironment(req.EnvID)
	if !ok {
		writeError(w, http.StatusNotFound, "environment not found")
		return
	}
	clientCfg := env.ResolveClient(req.ClientRecordID)
	if req.State == "" {
		req.State = jose.RandomBase64URL(10)
	}
	u, err := oauth.BuildLogoutURL(env, clientCfg, req.IDTokenHint, req.PostLogoutRedirectURI, req.State)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"logout_url": u, "state": req.State})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.ListHistory())
	case http.MethodDelete:
		_ = s.store.ClearHistory()
		writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleCallback receives query, form_post, or fragment callbacks from the IdP.
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	params := make(map[string]string)
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			params[k] = vals[0]
		}
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		for k, vals := range r.PostForm {
			if len(vals) > 0 {
				params[k] = vals[0]
			}
		}
	}

	if len(params) > 0 {
		s.storeCallback(params)
	}

	// Render a small self-contained HTML page that also forwards URL #fragment parameters (for implicit/hybrid flows)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	initialJSON, _ := json.Marshal(params)
	fmt.Fprintf(w, `<!doctype html>
<html>
<head><meta charset="utf-8"><title>rOauth Callback</title></head>
<body style="font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
<div style="background:#111827;border:1px solid #1e293b;border-radius:12px;padding:28px;max-width:520px;text-align:center">
  <h2 style="margin-top:0;color:#38bdf8">Authorization Response Captured</h2>
  <p id="status" style="color:#94a3b8">Delivering response to rOauth...</p>
  <button onclick="window.close()" style="margin-top:12px;padding:8px 18px;border-radius:8px;border:none;background:#0284c7;color:#fff;cursor:pointer">Close Window</button>
</div>
<script>
(async function(){
  const params = %s;
  if (window.location.hash && window.location.hash.length > 1) {
    const hashParams = new URLSearchParams(window.location.hash.substring(1));
    for (const [k, v] of hashParams.entries()) {
      params[k] = v;
    }
    await fetch('/api/callbacks/ingest', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(params)
    });
  }
  if (window.opener) {
    window.opener.postMessage({type: 'roauth_callback', payload: params}, '*');
    document.getElementById('status').textContent = 'Delivered to main window. You can close this tab.';
    setTimeout(() => window.close(), 600);
  } else {
    document.getElementById('status').textContent = 'Captured! Return to the rOauth tab.';
  }
})();
</script>
</body>
</html>`, string(initialJSON))
}

func (s *Server) handleCallbackIngest(w http.ResponseWriter, r *http.Request) {
	var params map[string]string
	if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	payload := s.storeCallback(params)
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleGetCallback(w http.ResponseWriter, r *http.Request) {
	state := strings.TrimPrefix(r.URL.Path, "/api/callbacks/")
	s.mu.RLock()
	cb, ok := s.callbacks[state]
	s.mu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"ready": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ready": true, "callback": cb})
}

func (s *Server) handleLogoutCallback(w http.ResponseWriter, r *http.Request) {
	params := make(map[string]string)
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			params[k] = vals[0]
		}
	}
	s.mu.Lock()
	s.lastLogout = &CallbackPayload{
		State:      params["state"],
		RawParams:  params,
		ReceivedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<!doctype html><html><body style="font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;padding:40px;text-align:center">
<h2 style="color:#38bdf8">Logout Complete</h2><p>RP-Initiated Logout callback received.</p>
<script>if(window.opener){window.opener.postMessage({type:'roauth_logout'},'*');setTimeout(()=>window.close(),600);}</script>
</body></html>`)
}

func (s *Server) storeCallback(params map[string]string) *CallbackPayload {
	cp := &CallbackPayload{
		State:       params["state"],
		Code:        params["code"],
		AccessToken: params["access_token"],
		IDToken:     params["id_token"],
		TokenType:   params["token_type"],
		ExpiresIn:   params["expires_in"],
		Scope:       params["scope"],
		Error:       params["error"],
		ErrorDesc:   params["error_description"],
		RawParams:   params,
		ReceivedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	if cp.IDToken != "" && strings.Count(cp.IDToken, ".") == 2 {
		cp.DecodedID = jose.DecodeJWT(cp.IDToken)
	}
	if cp.AccessToken != "" && strings.Count(cp.AccessToken, ".") == 2 {
		cp.DecodedAT = jose.DecodeJWT(cp.AccessToken)
	}
	if cp.State != "" {
		s.mu.Lock()
		s.callbacks[cp.State] = cp
		s.mu.Unlock()
	}
	return cp
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func setIfNotEmpty(form url.Values, k, v string) {
	if strings.TrimSpace(v) != "" {
		form.Set(k, strings.TrimSpace(v))
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func statusOf(res *oauth.TokenResult) int {
	if res != nil && res.Trace != nil {
		return res.Trace.StatusCode
	}
	return 0
}
