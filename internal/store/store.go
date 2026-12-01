package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/roauth/roauth/internal/jose"
)

// OAuthClient represents an individual OAuth 2.0 / OIDC client configured under an Environment.
type OAuthClient struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	ClientType             string   `json:"client_type"` // "confidential" or "public"
	ClientID               string   `json:"client_id"`
	ClientSecret           string   `json:"client_secret,omitempty"`
	AuthMethod             string   `json:"auth_method"` // none, client_secret_basic, client_secret_post, client_secret_jwt, private_key_jwt
	AssertionKeyID         string   `json:"assertion_key_id,omitempty"`
	PrivateKeyPEM          string   `json:"private_key_pem,omitempty"`
	PublicJWKS             string   `json:"public_jwks,omitempty"`
	SigningAlg             string   `json:"signing_alg,omitempty"`
	RedirectURIs           []string `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	GrantTypes             []string `json:"grant_types,omitempty"`
	ResponseTypes          []string `json:"response_types,omitempty"`
	DefaultScopes          string   `json:"default_scopes,omitempty"`
	Audience               string   `json:"audience,omitempty"`
	UsePKCE                bool     `json:"use_pkce,omitempty"`
	DPoPBound              bool     `json:"dpop_bound,omitempty"`
	DPoPKeyID              string   `json:"dpop_key_id,omitempty"`
	Notes                  string   `json:"notes,omitempty"`
}

// DefaultRedirectURI returns the first configured redirect URI or fallback.
func (c *OAuthClient) DefaultRedirectURI(fallback string) string {
	if len(c.RedirectURIs) > 0 && c.RedirectURIs[0] != "" {
		return c.RedirectURIs[0]
	}
	return fallback
}

// DefaultPostLogoutURI returns the first configured post-logout redirect URI or fallback.
func (c *OAuthClient) DefaultPostLogoutURI(fallback string) string {
	if len(c.PostLogoutRedirectURIs) > 0 && c.PostLogoutRedirectURIs[0] != "" {
		return c.PostLogoutRedirectURIs[0]
	}
	return fallback
}

// Environment holds an OAuth/OIDC provider configuration and its managed OAuth clients.
type Environment struct {
	ID                          string            `json:"id"`
	Name                        string            `json:"name"`
	Issuer                      string            `json:"issuer"`
	AuthorizationEndpoint       string            `json:"authorization_endpoint"`
	TokenEndpoint               string            `json:"token_endpoint"`
	UserinfoEndpoint            string            `json:"userinfo_endpoint"`
	IntrospectionEndpoint       string            `json:"introspection_endpoint"`
	RevocationEndpoint          string            `json:"revocation_endpoint"`
	DeviceAuthorizationEndpoint string            `json:"device_authorization_endpoint"`
	BackchannelAuthEndpoint     string            `json:"backchannel_authentication_endpoint"`
	PAREndpoint                 string            `json:"pushed_authorization_request_endpoint"`
	RegistrationEndpoint        string            `json:"registration_endpoint"`
	EndSessionEndpoint          string            `json:"end_session_endpoint"`
	JWKSUri                     string            `json:"jwks_uri"`
	Clients                     []*OAuthClient    `json:"clients,omitempty"`
	ActiveClientID              string            `json:"active_client_id,omitempty"`
	ClientID                    string            `json:"client_id,omitempty"`
	ClientSecret                string            `json:"client_secret,omitempty"`
	RedirectURI                 string            `json:"redirect_uri,omitempty"`
	PostLogoutRedirectURI       string            `json:"post_logout_redirect_uri,omitempty"`
	ClientAuthMethod            string            `json:"client_auth_method,omitempty"` // client_secret_basic, client_secret_post, private_key_jwt, client_secret_jwt, none
	ClientAssertionKeyID        string            `json:"client_assertion_key_id,omitempty"`
	DefaultScopes               string            `json:"default_scopes,omitempty"`
	InsecureSkipTLSVerify       bool              `json:"insecure_skip_tls_verify"`
	ExtraHeaders                map[string]string `json:"extra_headers,omitempty"`
	DiscoveryMetadata           map[string]any    `json:"discovery_metadata,omitempty"`
	IsBuiltInSandbox            bool              `json:"is_built_in_sandbox,omitempty"`
}

// ResolveClient returns the client matching clientRecordID (or ActiveClientID, or first client, or legacy fields).
func (env *Environment) ResolveClient(clientRecordID string) *OAuthClient {
	if clientRecordID != "" {
		for _, c := range env.Clients {
			if c.ID == clientRecordID {
				cp := *c
				return &cp
			}
		}
	}
	if env.ActiveClientID != "" {
		for _, c := range env.Clients {
			if c.ID == env.ActiveClientID {
				cp := *c
				return &cp
			}
		}
	}
	if len(env.Clients) > 0 {
		cp := *env.Clients[0]
		return &cp
	}
	authMethod := env.ClientAuthMethod
	if authMethod == "" {
		authMethod = "client_secret_basic"
	}
	clientType := "confidential"
	if authMethod == "none" {
		clientType = "public"
	}
	var redirs []string
	if env.RedirectURI != "" {
		redirs = []string{env.RedirectURI}
	}
	var postRedirs []string
	if env.PostLogoutRedirectURI != "" {
		postRedirs = []string{env.PostLogoutRedirectURI}
	}
	return &OAuthClient{
		ID:                     "default",
		Name:                   "Default Client",
		ClientType:             clientType,
		ClientID:               env.ClientID,
		ClientSecret:           env.ClientSecret,
		AuthMethod:             authMethod,
		AssertionKeyID:         env.ClientAssertionKeyID,
		RedirectURIs:           redirs,
		PostLogoutRedirectURIs: postRedirs,
		DefaultScopes:          env.DefaultScopes,
	}
}

// HistoryEntry records a flow or endpoint execution for debugging.
type HistoryEntry struct {
	ID        string         `json:"id"`
	Timestamp string         `json:"timestamp"`
	Flow      string         `json:"flow"`
	EnvName   string         `json:"env_name"`
	Success   bool           `json:"success"`
	Summary   string         `json:"summary"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// Data is the persisted root JSON document.
type Data struct {
	Environments []*Environment  `json:"environments"`
	Keys         []*jose.KeyPair `json:"keys"`
	History      []*HistoryEntry `json:"history"`
}

// Store manages environments, local JWK keys, and history.
type Store struct {
	mu       sync.RWMutex
	filePath string
	data     Data
}

// New creates a Store, loading from filePath if it exists.
func New(filePath string) (*Store, error) {
	s := &Store{filePath: filePath}
	if filePath != "" {
		if raw, err := os.ReadFile(filePath); err == nil {
			_ = json.Unmarshal(raw, &s.data)
		}
	}
	return s, nil
}

// EnsureDefaults seeds a default signing key and the built-in Sandbox IdP environment if empty.
func (s *Store) EnsureDefaults(baseURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	if len(s.data.Keys) == 0 {
		if kp, err := jose.GenerateKey("roauth-default-es256", "ES256"); err == nil {
			kp.CreatedAt = time.Now().UTC().Format(time.RFC3339)
			s.data.Keys = append(s.data.Keys, kp)
			changed = true
		}
		if rsaKp, err := jose.GenerateKey("roauth-default-rs256", "RS256"); err == nil {
			rsaKp.CreatedAt = time.Now().UTC().Format(time.RFC3339)
			s.data.Keys = append(s.data.Keys, rsaKp)
			changed = true
		}
	}

	hasSandbox := false
	for _, env := range s.data.Environments {
		if len(env.Clients) == 0 && env.ClientID != "" {
			migrated := env.ResolveClient("")
			migrated.ID = "client-" + jose.RandomHex(4)
			migrated.Name = "Default Client"
			env.Clients = []*OAuthClient{migrated}
			env.ActiveClientID = migrated.ID
			changed = true
		}
		if env.IsBuiltInSandbox {
			hasSandbox = true
		}
	}
	if !hasSandbox && baseURL != "" {
		issuer := baseURL + "/sandbox-idp"
		callbackURI := baseURL + "/callback"
		logoutURI := baseURL + "/logout-callback"
		allGrants := []string{
			"authorization_code", "implicit", "client_credentials", "password",
			"refresh_token", "urn:ietf:params:oauth:grant-type:device_code",
			"urn:ietf:params:oauth:grant-type:ciba",
			"urn:ietf:params:oauth:grant-type:token-exchange",
			"urn:ietf:params:oauth:grant-type:jwt-bearer",
		}
		s.data.Environments = append(s.data.Environments, &Environment{
			ID:                          "sandbox-idp",
			Name:                        "Built-in Sandbox IdP (Local)",
			Issuer:                      issuer,
			AuthorizationEndpoint:       issuer + "/authorize",
			TokenEndpoint:               issuer + "/token",
			UserinfoEndpoint:            issuer + "/userinfo",
			IntrospectionEndpoint:       issuer + "/introspect",
			RevocationEndpoint:          issuer + "/revoke",
			DeviceAuthorizationEndpoint: issuer + "/device_authorization",
			BackchannelAuthEndpoint:     issuer + "/bc-authorize",
			PAREndpoint:                 issuer + "/par",
			RegistrationEndpoint:        issuer + "/register",
			EndSessionEndpoint:          issuer + "/logout",
			JWKSUri:                     issuer + "/jwks.json",
			ActiveClientID:              "sandbox-confidential-secret",
			Clients: []*OAuthClient{
				{
					ID:                     "sandbox-confidential-secret",
					Name:                   "Confidential (Client Secret)",
					ClientType:             "confidential",
					ClientID:               "roauth-sandbox-client",
					ClientSecret:           "roauth-sandbox-secret",
					AuthMethod:             "client_secret_basic",
					RedirectURIs:           []string{callbackURI},
					PostLogoutRedirectURIs: []string{logoutURI},
					GrantTypes:             allGrants,
					ResponseTypes:          []string{"code", "id_token token", "code id_token"},
					DefaultScopes:          "openid profile email offline_access",
					UsePKCE:                true,
				},
				{
					ID:                     "sandbox-public-pkce",
					Name:                   "Public Client (PKCE / SPA)",
					ClientType:             "public",
					ClientID:               "roauth-sandbox-public",
					AuthMethod:             "none",
					RedirectURIs:           []string{callbackURI},
					PostLogoutRedirectURIs: []string{logoutURI},
					GrantTypes:             []string{"authorization_code", "implicit", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
					ResponseTypes:          []string{"code", "id_token token", "code id_token"},
					DefaultScopes:          "openid profile email offline_access",
					UsePKCE:                true,
				},
				{
					ID:                     "sandbox-confidential-jwt",
					Name:                   "Confidential (private_key_jwt)",
					ClientType:             "confidential",
					ClientID:               "roauth-sandbox-jwt-client",
					AuthMethod:             "private_key_jwt",
					AssertionKeyID:         "roauth-default-es256",
					SigningAlg:             "ES256",
					RedirectURIs:           []string{callbackURI},
					PostLogoutRedirectURIs: []string{logoutURI},
					GrantTypes:             allGrants,
					ResponseTypes:          []string{"code", "code id_token"},
					DefaultScopes:          "openid profile email offline_access",
					UsePKCE:                true,
				},
			},
			ClientID:              "roauth-sandbox-client",
			ClientSecret:          "roauth-sandbox-secret",
			RedirectURI:           callbackURI,
			PostLogoutRedirectURI: logoutURI,
			ClientAuthMethod:      "client_secret_basic",
			DefaultScopes:         "openid profile email offline_access",
			IsBuiltInSandbox:      true,
		})
		changed = true
	}

	if changed {
		return s.saveLocked()
	}
	return nil
}

func (s *Store) saveLocked() error {
	if s.filePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.filePath, b, 0o600)
}

func (s *Store) ListEnvironments() []*Environment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Environment, len(s.data.Environments))
	copy(out, s.data.Environments)
	return out
}

func (s *Store) GetEnvironment(id string) (*Environment, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, env := range s.data.Environments {
		if env.ID == id {
			cp := *env
			return &cp, true
		}
	}
	return nil, false
}

func (s *Store) SaveEnvironment(env *Environment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if env.ID == "" {
		env.ID = "env-" + jose.RandomHex(6)
	}
	if len(env.Clients) == 0 && env.ClientID != "" {
		c := env.ResolveClient("")
		c.ID = "client-" + jose.RandomHex(4)
		c.Name = "Default Client"
		env.Clients = []*OAuthClient{c}
		env.ActiveClientID = c.ID
	}
	for i, existing := range s.data.Environments {
		if existing.ID == env.ID {
			if len(env.Clients) == 0 && len(existing.Clients) > 0 {
				env.Clients = existing.Clients
			}
			if env.ActiveClientID == "" {
				env.ActiveClientID = existing.ActiveClientID
			}
			s.data.Environments[i] = env
			return s.saveLocked()
		}
	}
	s.data.Environments = append(s.data.Environments, env)
	return s.saveLocked()
}

// SaveClient creates or updates an OAuthClient inside the given environment.
func (s *Store) SaveClient(envID string, client *OAuthClient) (*OAuthClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, env := range s.data.Environments {
		if env.ID != envID {
			continue
		}
		if client.ID == "" {
			client.ID = "client-" + jose.RandomHex(5)
		}
		if client.ClientType == "public" {
			client.AuthMethod = "none"
			client.ClientSecret = ""
		} else if client.ClientType == "" {
			if client.AuthMethod == "none" {
				client.ClientType = "public"
			} else {
				client.ClientType = "confidential"
			}
		}
		if client.AuthMethod == "" {
			if client.ClientType == "public" {
				client.AuthMethod = "none"
			} else {
				client.AuthMethod = "client_secret_basic"
			}
		}
		replaced := false
		for i, existing := range env.Clients {
			if existing.ID == client.ID {
				env.Clients[i] = client
				replaced = true
				break
			}
		}
		if !replaced {
			env.Clients = append(env.Clients, client)
		}
		if env.ActiveClientID == "" {
			env.ActiveClientID = client.ID
		}
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		cp := *client
		return &cp, nil
	}
	return nil, os.ErrNotExist
}

// DeleteClient removes an OAuthClient from the given environment.
func (s *Store) DeleteClient(envID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, env := range s.data.Environments {
		if env.ID != envID {
			continue
		}
		for i, c := range env.Clients {
			if c.ID == clientID {
				env.Clients = append(env.Clients[:i], env.Clients[i+1:]...)
				if env.ActiveClientID == clientID {
					if len(env.Clients) > 0 {
						env.ActiveClientID = env.Clients[0].ID
					} else {
						env.ActiveClientID = ""
					}
				}
				return s.saveLocked()
			}
		}
	}
	return nil
}

func (s *Store) DeleteEnvironment(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, existing := range s.data.Environments {
		if existing.ID == id {
			s.data.Environments = append(s.data.Environments[:i], s.data.Environments[i+1:]...)
			return s.saveLocked()
		}
	}
	return nil
}

func (s *Store) ListKeys() []*jose.KeyPair {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*jose.KeyPair, len(s.data.Keys))
	copy(out, s.data.Keys)
	return out
}

func (s *Store) GetKey(kid string) (*jose.KeyPair, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.data.Keys {
		if k.KID == kid {
			cp := *k
			return &cp, true
		}
	}
	return nil, false
}

func (s *Store) SaveKey(kp *jose.KeyPair) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kp.CreatedAt == "" {
		kp.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	for i, existing := range s.data.Keys {
		if existing.KID == kp.KID {
			s.data.Keys[i] = kp
			return s.saveLocked()
		}
	}
	s.data.Keys = append(s.data.Keys, kp)
	return s.saveLocked()
}

func (s *Store) DeleteKey(kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, existing := range s.data.Keys {
		if existing.KID == kid {
			s.data.Keys = append(s.data.Keys[:i], s.data.Keys[i+1:]...)
			return s.saveLocked()
		}
	}
	return nil
}

func (s *Store) AddHistory(entry *HistoryEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.ID == "" {
		entry.ID = "hist-" + jose.RandomHex(6)
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	s.data.History = append([]*HistoryEntry{entry}, s.data.History...)
	if len(s.data.History) > 100 {
		s.data.History = s.data.History[:100]
	}
	return s.saveLocked()
}

func (s *Store) ListHistory() []*HistoryEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*HistoryEntry, len(s.data.History))
	copy(out, s.data.History)
	return out
}

func (s *Store) ClearHistory() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.History = nil
	return s.saveLocked()
}
