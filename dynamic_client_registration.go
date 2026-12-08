// Package traefikoidc provides OIDC authentication middleware for Traefik
package traefikoidc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/dcrstorage"
)

// ClientRegistrationResponse represents the response from a successful client registration (RFC 7591)
type ClientRegistrationResponse struct {
	SubjectType             string   `json:"subject_type,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	RegistrationAccessToken string   `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string   `json:"registration_client_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	TOSURI                  string   `json:"tos_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name,omitempty"`
	JWKSURI                 string   `json:"jwks_uri,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at,omitempty"`
	// Integrity is the HMAC over the storage key and record; it is excluded from the MAC input.
	Integrity string `json:"integrity,omitempty"`
}

// ClientRegistrationError represents an error response from client registration (RFC 7591)
type ClientRegistrationError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// DynamicClientRegistrar handles OIDC Dynamic Client Registration (RFC 7591)
type DynamicClientRegistrar struct {
	httpClient           *http.Client
	logger               *Logger
	config               *DynamicClientRegistrationConfig
	registrationResponse *ClientRegistrationResponse
	store                DCRCredentialsStore // Storage backend for credentials
	providerURL          string
	scopes               []string // Runtime auth/scopes from the operator config (merged)
	integrityKey         []byte   // MAC key for persisted records; nil disables persistence
	mu                   sync.RWMutex
}

// NewDynamicClientRegistrar creates a new dynamic client registrar
func NewDynamicClientRegistrar(
	httpClient *http.Client,
	logger *Logger,
	dcrConfig *DynamicClientRegistrationConfig,
	providerURL string,
) *DynamicClientRegistrar {
	if logger == nil {
		logger = GetSingletonNoOpLogger()
	}

	return &DynamicClientRegistrar{
		httpClient:  httpClient,
		logger:      logger,
		config:      dcrConfig,
		providerURL: providerURL,
	}
}

// NewDynamicClientRegistrarWithStore creates a new dynamic client registrar with a specific storage backend
func NewDynamicClientRegistrarWithStore(
	httpClient *http.Client,
	logger *Logger,
	dcrConfig *DynamicClientRegistrationConfig,
	providerURL string,
	store DCRCredentialsStore,
) *DynamicClientRegistrar {
	if logger == nil {
		logger = GetSingletonNoOpLogger()
	}

	return &DynamicClientRegistrar{
		httpClient:  httpClient,
		logger:      logger,
		config:      dcrConfig,
		providerURL: providerURL,
		store:       store,
	}
}

// SetStore sets the credentials store for the registrar
// This allows setting the store after creation when the cache manager is available
func (r *DynamicClientRegistrar) SetStore(store DCRCredentialsStore) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.store = store
}

// SetIntegrityKey derives the MAC key for persisted credentials from the
// instance session key. Without a key the registrar neither loads nor saves.
func (r *DynamicClientRegistrar) SetIntegrityKey(sessionKey string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.integrityKey = deriveDCRIntegrityKey(sessionKey)
}

// dcrStorageKey returns the per-instance storage key (provider URL plus a hash
// of the registration request body).
func (r *DynamicClientRegistrar) dcrStorageKey() (string, error) {
	body, err := r.buildRegistrationRequest()
	if err != nil {
		return "", err
	}
	return dcrStorageKeyFor(r.providerURL, body), nil
}

// EffectiveTokenEndpointAuthMethod returns the token-endpoint auth method that
// was (or will be) advertised to the IdP during registration:
// ClientMetadata.TokenEndpointAuthMethod if set, else client_secret_post
// (RFC 7591 confidential-client default). The IdP provisions the client
// according to this method, so the runtime must authenticate to the token
// endpoint with the SAME method or every exchange fails (R157).
func (r *DynamicClientRegistrar) EffectiveTokenEndpointAuthMethod() string {
	if r.config != nil && r.config.ClientMetadata != nil && r.config.ClientMetadata.TokenEndpointAuthMethod != "" {
		return r.config.ClientMetadata.TokenEndpointAuthMethod
	}
	return "client_secret_post"
}

// RegisterClient performs dynamic client registration with the OIDC provider
// It first attempts to load existing credentials from storage if persistence is enabled,
// then registers a new client if no valid credentials exist.
func (r *DynamicClientRegistrar) RegisterClient(ctx context.Context, registrationEndpoint string) (*ClientRegistrationResponse, error) {
	if r.config == nil || !r.config.Enabled {
		return nil, fmt.Errorf("dynamic client registration is not enabled")
	}

	endpoint := registrationEndpoint
	if r.config.RegistrationEndpoint != "" {
		endpoint = r.config.RegistrationEndpoint
	}
	storageKey, err := r.dcrStorageKey()
	if err != nil {
		return nil, fmt.Errorf("failed to build registration request: %w", err)
	}
	r.mu.RLock()
	integrityKey := r.integrityKey
	held := r.registrationResponse
	r.mu.RUnlock()
	flight := dcrFlightFor(dcrFlightKey(storageKey, endpoint, r.config.InitialAccessToken, integrityKey))
	if err := flight.acquire(ctx); err != nil {
		return nil, fmt.Errorf("waiting for another instance's registration: %w", err)
	}
	defer flight.release()

	// Reuse the shared client unless this registrar already holds it. A
	// holder calls again only to replace it, for example after its secret
	// expired (dcrRegistrationNeeded), so it must register a new one.
	if r.areCredentialsValid(flight.resp) && !sameDCRClient(held, flight.resp) {
		shared := *flight.resp
		r.logger.Info("Reusing client credentials registered by another instance in this process")
		r.mu.Lock()
		r.registrationResponse = &shared
		r.mu.Unlock()
		return &shared, nil
	}

	resp, err := r.loadOrRegister(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	kept := *resp
	flight.resp = &kept
	return resp, nil
}

// loadOrRegister returns valid persisted credentials or registers a new
// client at endpoint. The caller holds the flight lock.
func (r *DynamicClientRegistrar) loadOrRegister(ctx context.Context, endpoint string) (*ClientRegistrationResponse, error) {
	// Try to load existing credentials if persistence is enabled
	if r.config.PersistCredentials {
		resp, err := r.loadCredentialsFromStore(ctx)
		if err != nil {
			r.logger.Debugf("Failed to load credentials from store: %v", err)
		} else if resp != nil {
			// Check if credentials are still valid (not expired)
			if r.areCredentialsValid(resp) {
				r.logger.Info("Loaded existing client credentials from storage")
				r.mu.Lock()
				r.registrationResponse = resp
				r.mu.Unlock()
				return resp, nil
			}
			r.logger.Info("Existing credentials expired or invalid, registering new client")
		}
	}

	if endpoint == "" {
		return nil, fmt.Errorf("no registration endpoint available: provider does not support dynamic client registration or endpoint not configured")
	}

	// Validate the endpoint URL
	if !strings.HasPrefix(endpoint, "https://") {
		// Allow http only for loopback/development endpoints. Use a
		// host-boundary check (not a prefix) so e.g.
		// http://localhost.evil.com isn't treated as localhost.
		if !isLoopbackRegistrationEndpoint(endpoint) {
			return nil, fmt.Errorf("registration endpoint must use HTTPS for security")
		}
		r.logger.Infof("Warning: using insecure HTTP for registration endpoint (development only): %s", endpoint)
	}

	// Build registration request
	reqBody, err := r.buildRegistrationRequest()
	if err != nil {
		return nil, fmt.Errorf("failed to build registration request: %w", err)
	}

	r.logger.Debugf("Registering client at endpoint: %s", endpoint)

	// Create HTTP request
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create registration request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	// Add Initial Access Token if provided
	if r.config.InitialAccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+r.config.InitialAccessToken)
	}

	// Execute request
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("registration request failed: %w", err)
	}
	defer resp.Body.Close()

	// Read response body
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	if err != nil {
		return nil, fmt.Errorf("failed to read registration response: %w", err)
	}

	// Handle error responses
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var regError ClientRegistrationError
		if jsonErr := json.Unmarshal(body, &regError); jsonErr == nil && regError.Error != "" {
			return nil, fmt.Errorf("registration failed: %s - %s", regError.Error, regError.ErrorDescription)
		}
		return nil, fmt.Errorf("registration failed with status %d: %s", resp.StatusCode, string(body))
	}

	// Parse successful response
	var regResp ClientRegistrationResponse
	if err := json.Unmarshal(body, &regResp); err != nil {
		return nil, fmt.Errorf("failed to parse registration response: %w", err)
	}

	// Validate response
	if regResp.ClientID == "" {
		return nil, fmt.Errorf("registration response missing client_id")
	}

	// The plugin's runtime client-auth default is client_secret_post
	// (settings.go Config.Validate); RFC 7591 registers a confidential
	// client. For a secret-based auth method the response must carry a
	// client_secret, otherwise every token exchange fails. Adopting a
	// secret-less client would silently break all auth.
	authMethod := "client_secret_post"
	if r.config != nil && r.config.ClientMetadata != nil && r.config.ClientMetadata.TokenEndpointAuthMethod != "" {
		authMethod = r.config.ClientMetadata.TokenEndpointAuthMethod
	}
	if (authMethod == "client_secret_post" || authMethod == "client_secret_basic") && regResp.ClientSecret == "" {
		return nil, fmt.Errorf("registration response missing client_secret for auth method %q", authMethod)
	}

	r.logger.Infof("Successfully registered client with ID: %s", regResp.ClientID)

	// Cache the response
	r.mu.Lock()
	r.registrationResponse = &regResp
	r.mu.Unlock()

	// Persist credentials if enabled
	if r.config.PersistCredentials {
		if err := r.saveCredentialsToStore(ctx, &regResp); err != nil {
			r.logger.Errorf("Failed to persist client credentials: %v", err)
			// Don't fail registration if persistence fails
		}
	}

	return &regResp, nil
}

// buildRegistrationRequest creates the JSON request body for client registration
func (r *DynamicClientRegistrar) buildRegistrationRequest() ([]byte, error) {
	metadata := r.config.ClientMetadata
	if metadata == nil {
		metadata = &ClientRegistrationMetadata{}
	}

	// Build request object
	reqData := make(map[string]interface{})

	// Required: redirect_uris
	if len(metadata.RedirectURIs) > 0 {
		// Reject malformed or wrong-scheme entries before they reach the IdP:
		// RFC 7591 expects absolute http/https redirect URIs, and an invalid
		// one sent to the IdP would corrupt the registered callback.
		for _, uri := range metadata.RedirectURIs {
			parsed, perr := url.ParseRequestURI(uri)
			if perr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				return nil, fmt.Errorf("redirect_uri %q must be an absolute http(s) URL", uri)
			}
		}
		reqData["redirect_uris"] = metadata.RedirectURIs
	} else {
		return nil, fmt.Errorf("redirect_uris is required for client registration")
	}

	// Validate the optional URI metadata fields with the same absolute
	// http(s) rule as redirect_uris. A relative or non-http(s) value
	// (e.g. a malformed jwks_uri on a private_key_jwt client) would be
	// forwarded to the IdP and make the registered client unverifiable at
	// runtime (R141).
	for _, field := range []struct{ val, name string }{
		{metadata.LogoURI, "logo_uri"},
		{metadata.ClientURI, "client_uri"},
		{metadata.PolicyURI, "policy_uri"},
		{metadata.TOSURI, "tos_uri"},
		{metadata.JWKSURI, "jwks_uri"},
	} {
		if field.val == "" {
			continue
		}
		parsed, perr := url.ParseRequestURI(field.val)
		if perr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, fmt.Errorf("%s %q must be an absolute http(s) URL", field.name, field.val)
		}
	}

	// Optional fields - only include if set
	if len(metadata.ResponseTypes) > 0 {
		reqData["response_types"] = metadata.ResponseTypes
	} else {
		// Default to authorization code flow
		reqData["response_types"] = []string{"code"}
	}

	if len(metadata.GrantTypes) > 0 {
		reqData["grant_types"] = metadata.GrantTypes
	} else {
		// Default grant types for authorization code flow
		reqData["grant_types"] = []string{"authorization_code", "refresh_token"}
	}

	if metadata.ApplicationType != "" {
		reqData["application_type"] = metadata.ApplicationType
	}

	if len(metadata.Contacts) > 0 {
		reqData["contacts"] = metadata.Contacts
	}

	if metadata.ClientName != "" {
		reqData["client_name"] = metadata.ClientName
	}

	if metadata.LogoURI != "" {
		reqData["logo_uri"] = metadata.LogoURI
	}

	if metadata.ClientURI != "" {
		reqData["client_uri"] = metadata.ClientURI
	}

	if metadata.PolicyURI != "" {
		reqData["policy_uri"] = metadata.PolicyURI
	}

	if metadata.TOSURI != "" {
		reqData["tos_uri"] = metadata.TOSURI
	}

	if metadata.JWKSURI != "" {
		reqData["jwks_uri"] = metadata.JWKSURI
	}

	if metadata.SubjectType != "" {
		reqData["subject_type"] = metadata.SubjectType
	}

	if metadata.TokenEndpointAuthMethod != "" {
		reqData["token_endpoint_auth_method"] = metadata.TokenEndpointAuthMethod
	} else {
		// Default must match the plugin's runtime client-auth default
		// (client_secret_post, settings.go Config.Validate) so an IdP that
		// enforces the registered method does not reject the token exchange.
		reqData["token_endpoint_auth_method"] = "client_secret_post"
	}

	if metadata.DefaultMaxAge > 0 {
		reqData["default_max_age"] = metadata.DefaultMaxAge
	}

	if metadata.RequireAuthTime {
		reqData["require_auth_time"] = metadata.RequireAuthTime
	}

	if len(metadata.DefaultACRValues) > 0 {
		reqData["default_acr_values"] = metadata.DefaultACRValues
	}

	if metadata.Scope != "" {
		reqData["scope"] = metadata.Scope
	} else if len(r.scopes) > 0 {
		// Register with the union of runtime auth scopes when the operator
		// gave no explicit registration scope. IdPs that only grant
		// registered/advertised scopes (Keycloak offline_access, Auth0)
		// otherwise register a client whose later token/refresh grant is
		// rejected with invalid_scope, breaking refresh (R124).
		reqData["scope"] = strings.Join(deduplicateScopes(r.scopes), " ")
	}

	return json.Marshal(reqData)
}

// GetCachedResponse returns the cached registration response
func (r *DynamicClientRegistrar) GetCachedResponse() *ClientRegistrationResponse {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.registrationResponse
}

// areCredentialsValid checks if the cached credentials are still valid
func (r *DynamicClientRegistrar) areCredentialsValid(resp *ClientRegistrationResponse) bool {
	if resp == nil || resp.ClientID == "" {
		return false
	}

	// For a secret-based auth method the response must carry a client_secret,
	// mirroring the fresh-registration check (RegisterClient). A stored
	// record with a client_id but empty secret would otherwise be accepted
	// and installed as t.clientSecret="", breaking every token exchange
	// (R124).
	authMethod := "client_secret_post"
	if r.config != nil && r.config.ClientMetadata != nil && r.config.ClientMetadata.TokenEndpointAuthMethod != "" {
		authMethod = r.config.ClientMetadata.TokenEndpointAuthMethod
	}
	if (authMethod == "client_secret_post" || authMethod == "client_secret_basic") && resp.ClientSecret == "" {
		return false
	}

	// Check if secret has expired
	if resp.ClientSecretExpiresAt > 0 {
		expiresAt := time.Unix(resp.ClientSecretExpiresAt, 0)
		// Add 5 minute buffer before expiration
		if time.Now().Add(5 * time.Minute).After(expiresAt) {
			return false
		}
	}

	return true
}

// credentialsFilePath returns the path for storing credentials
func (r *DynamicClientRegistrar) credentialsFilePath() string {
	if r.config.CredentialsFile != "" {
		return r.config.CredentialsFile
	}
	return "/tmp/oidc-client-credentials.json"
}

// loadCredentialsFromStore loads client credentials from the configured storage backend
// Falls back to legacy file-based loading if no store is configured.
// A record without a valid MAC for this instance's storage key is ignored.
func (r *DynamicClientRegistrar) loadCredentialsFromStore(ctx context.Context) (*ClientRegistrationResponse, error) {
	r.mu.RLock()
	macKey := r.integrityKey
	r.mu.RUnlock()
	if macKey == nil {
		r.logger.Debugf("No integrity key available, not loading persisted DCR credentials")
		return nil, nil
	}
	key, err := r.dcrStorageKey()
	if err != nil {
		return nil, err
	}

	var resp *ClientRegistrationResponse
	if r.store != nil {
		resp, err = r.store.Load(ctx, key)
	} else {
		resp, err = r.loadCredentials()
	}
	if err != nil || resp == nil {
		return nil, err
	}
	if !verifyDCRRecord(macKey, key, resp) {
		r.logger.Info("Ignoring unauthenticated persisted DCR credentials, registering a new client")
		return nil, nil
	}
	return resp, nil
}

// saveCredentialsToStore persists client credentials to the configured storage backend
// Falls back to legacy file-based saving if no store is configured.
// Nothing is persisted without an integrity key.
func (r *DynamicClientRegistrar) saveCredentialsToStore(ctx context.Context, resp *ClientRegistrationResponse) error {
	r.mu.RLock()
	macKey := r.integrityKey
	r.mu.RUnlock()
	if macKey == nil {
		r.logger.Debugf("No integrity key available, not persisting DCR credentials")
		return nil
	}
	key, err := r.dcrStorageKey()
	if err != nil {
		return err
	}
	sealed, err := sealDCRRecord(macKey, key, resp)
	if err != nil {
		return err
	}
	if r.store != nil {
		return r.store.Save(ctx, key, sealed)
	}
	return r.saveCredentials(sealed)
}

// saveCredentials persists client credentials to a file (legacy method)
func (r *DynamicClientRegistrar) saveCredentials(resp *ClientRegistrationResponse) error {
	filePath := r.credentialsFilePath()

	data, err := json.MarshalIndent(resp, "", "  ") // #nosec G117 -- the registration response, including client_secret, is the credential this function persists
	if err != nil {
		return fmt.Errorf("failed to marshal credentials: %w", err)
	}

	if err := dcrstorage.WriteFileAtomic(filePath, data); err != nil {
		return fmt.Errorf("failed to write credentials file: %w", err)
	}

	r.logger.Debugf("Saved client credentials to %s", filePath)
	return nil
}

// loadCredentials loads client credentials from a file (legacy method)
func (r *DynamicClientRegistrar) loadCredentials() (*ClientRegistrationResponse, error) {
	filePath := r.credentialsFilePath()

	data, err := dcrstorage.ReadRegularFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // No credentials file exists
		}
		return nil, fmt.Errorf("failed to read credentials file: %w", err)
	}

	var resp ClientRegistrationResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("failed to parse credentials file: %w", err)
	}

	return &resp, nil
}

// isLoopbackRegistrationEndpoint reports whether the (plaintext) registration
// endpoint targets a loopback host, matching the hostname boundary (not a
// string prefix) so http://localhost.evil.com is not treated as localhost.
func isLoopbackRegistrationEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || !u.IsAbs() {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
