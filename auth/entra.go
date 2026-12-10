// Copyright 2026 Cloudbase Solutions SRL
//
//    Licensed under the Apache License, Version 2.0 (the "License"); you may
//    not use this file except in compliance with the License. You may obtain
//    a copy of the License at
//
//         http://www.apache.org/licenses/LICENSE-2.0
//
//    Unless required by applicable law or agreed to in writing, software
//    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
//    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
//    License for the specific language governing permissions and limitations
//    under the License.

package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"

	runnerErrors "github.com/cloudbase/garm-provider-common/errors"
	"github.com/cloudbase/garm/config"
	"github.com/cloudbase/garm/database/common"
	"github.com/cloudbase/garm/params"
)

const (
	oidcStateTTL        = 10 * time.Minute
	maxPendingOIDCState = 10000
)

type oidcStateEntry struct {
	nonce        string
	codeVerifier string
	cliRedirect  string
	expiresAt    time.Time
}

// EntraCallbackResult contains the minted GARM JWT, provisioned user, and
// optional local CLI callback URL from a completed Entra OIDC login.
type EntraCallbackResult struct {
	Token       string
	User        params.User
	CLIRedirect string
}

type entraIDTokenClaims struct {
	Nonce             string   `json:"nonce"`
	Email             string   `json:"email"`
	PreferredUsername string   `json:"preferred_username"`
	UPN               string   `json:"upn"`
	Name              string   `json:"name"`
	OID               string   `json:"oid"`
	Groups            []string `json:"groups"`
	jwt.RegisteredClaims
}

// EntraAuthenticator handles Microsoft Entra ID OIDC login, callback
// verification, authorization, user provisioning, and GARM JWT minting.
type EntraAuthenticator struct {
	cfg        config.EntraAuth
	store      common.Store
	jwtAuth    *Authenticator
	jwks       *jwksCache
	httpClient *http.Client

	stateMu sync.Mutex
	states  map[string]oidcStateEntry
}

// NewEntraAuthenticator creates a new EntraAuthenticator. If cfg.Enable is
// false, Enabled() returns false and no network calls are made.
func NewEntraAuthenticator(cfg config.EntraAuth, store common.Store, jwtAuth *Authenticator) *EntraAuthenticator {
	return NewEntraAuthenticatorWithHTTPClient(cfg, store, jwtAuth, &http.Client{Timeout: 15 * time.Second})
}

// NewEntraAuthenticatorWithHTTPClient creates an EntraAuthenticator using a
// custom HTTP client (primarily for testing or custom TLS/proxy configurations).
func NewEntraAuthenticatorWithHTTPClient(cfg config.EntraAuth, store common.Store, jwtAuth *Authenticator, client *http.Client) *EntraAuthenticator {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	var cache *jwksCache
	if cfg.Enable {
		cache = newJWKSCache(cfg.GetIssuerURL(), "", client)
	}
	return &EntraAuthenticator{
		cfg:        cfg,
		store:      store,
		jwtAuth:    jwtAuth,
		jwks:       cache,
		httpClient: client,
		states:     make(map[string]oidcStateEntry),
	}
}

// Enabled reports whether Microsoft Entra ID authentication is enabled.
func (e *EntraAuthenticator) Enabled() bool {
	return e != nil && e.cfg.Enable
}

// StartAuth initiates an Entra ID OIDC authorization code flow, generating
// single-use state, nonce, and PKCE parameters. If cliRedirect is non-empty,
// it must be a localhost/127.0.0.1 HTTP callback URL for garm-cli.
func (e *EntraAuthenticator) StartAuth(ctx context.Context, cliRedirect string) (string, error) {
	if !e.Enabled() {
		return "", runnerErrors.NewBadRequestError("Entra ID authentication is not enabled")
	}

	if cliRedirect != "" {
		if err := validateCLIRedirect(cliRedirect); err != nil {
			return "", runnerErrors.NewBadRequestError("invalid cli_redirect: %s", err)
		}
	}

	doc, err := e.jwks.getDiscovery(ctx)
	if err != nil {
		return "", fmt.Errorf("discovering Entra ID OIDC configuration: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" {
		return "", fmt.Errorf("Entra ID discovery document missing authorization_endpoint or token_endpoint")
	}

	state, err := randomURLSafeToken(32)
	if err != nil {
		return "", fmt.Errorf("generating OIDC state: %w", err)
	}
	nonce, err := randomURLSafeToken(32)
	if err != nil {
		return "", fmt.Errorf("generating OIDC nonce: %w", err)
	}
	codeVerifier := oauth2.GenerateVerifier()

	if err := e.storeState(state, oidcStateEntry{
		nonce:        nonce,
		codeVerifier: codeVerifier,
		cliRedirect:  cliRedirect,
		expiresAt:    time.Now().Add(oidcStateTTL),
	}); err != nil {
		return "", err
	}

	oauthCfg := e.oauthConfig(doc)
	authURL := oauthCfg.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.S256ChallengeOption(codeVerifier),
	)
	return authURL, nil
}

// HandleCallback validates the single-use state and nonce, exchanges the
// authorization code for tokens, verifies the Entra ID token, enforces
// group/email authorization, provisions/updates the GARM user, and mints a
// standard GARM JWT.
func (e *EntraAuthenticator) HandleCallback(ctx context.Context, state, code string) (EntraCallbackResult, error) {
	if !e.Enabled() {
		return EntraCallbackResult{}, runnerErrors.NewBadRequestError("Entra ID authentication is not enabled")
	}
	if state == "" || code == "" {
		return EntraCallbackResult{}, runnerErrors.NewBadRequestError("missing state or code parameter")
	}

	entry, ok := e.consumeState(state)
	if !ok {
		return EntraCallbackResult{}, runnerErrors.ErrUnauthorized
	}

	doc, err := e.jwks.getDiscovery(ctx)
	if err != nil {
		return EntraCallbackResult{}, fmt.Errorf("discovering Entra ID OIDC configuration: %w", err)
	}

	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, e.httpClient)
	oauthCfg := e.oauthConfig(doc)
	token, err := oauthCfg.Exchange(oauthCtx, code, oauth2.VerifierOption(entry.codeVerifier))
	if err != nil {
		return EntraCallbackResult{}, fmt.Errorf("exchanging authorization code: %w", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return EntraCallbackResult{}, runnerErrors.ErrUnauthorized
	}

	claims, err := e.verifyIDToken(ctx, rawIDToken, doc.Issuer, entry.nonce)
	if err != nil {
		return EntraCallbackResult{}, runnerErrors.ErrUnauthorized
	}

	email := extractEntraEmail(claims)
	if email == "" {
		return EntraCallbackResult{}, runnerErrors.ErrUnauthorized
	}

	if !e.isAuthorized(email, claims.Groups) {
		return EntraCallbackResult{}, runnerErrors.ErrForbidden
	}

	isAdmin := e.isAdmin(claims.Groups)
	username := deriveEntraUsername(email, claims)
	fullName := strings.TrimSpace(claims.Name)
	if fullName == "" {
		fullName = email
	}

	user, err := e.store.UpsertExternalUser(ctx, params.NewUserParams{
		Username: username,
		Email:    email,
		FullName: fullName,
		IsAdmin:  isAdmin,
		Enabled:  true,
	})
	if err != nil {
		return EntraCallbackResult{}, fmt.Errorf("provisioning Entra ID user: %w", err)
	}
	if !user.Enabled {
		return EntraCallbackResult{}, runnerErrors.ErrUnauthorized
	}

	userCtx := PopulateContext(ctx, user, nil)
	garmToken, err := e.jwtAuth.GetJWTToken(userCtx)
	if err != nil {
		return EntraCallbackResult{}, fmt.Errorf("minting GARM JWT: %w", err)
	}

	return EntraCallbackResult{
		Token:       garmToken,
		User:        user,
		CLIRedirect: entry.cliRedirect,
	}, nil
}

func (e *EntraAuthenticator) oauthConfig(doc *oidcDiscoveryDocument) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     e.cfg.ClientID,
		ClientSecret: e.cfg.ClientSecret,
		RedirectURL:  e.cfg.RedirectURL,
		Scopes:       e.cfg.GetScopes(),
		Endpoint: oauth2.Endpoint{
			AuthURL:  doc.AuthorizationEndpoint,
			TokenURL: doc.TokenEndpoint,
		},
	}
}

func (e *EntraAuthenticator) verifyIDToken(ctx context.Context, rawIDToken, expectedIssuer, expectedNonce string) (*entraIDTokenClaims, error) {
	if expectedIssuer == "" {
		expectedIssuer = e.cfg.GetIssuerURL()
	}

	claims := &entraIDTokenClaims{}
	parser := jwt.NewParser(
		jwt.WithAudience(e.cfg.ClientID),
		jwt.WithIssuer(expectedIssuer),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)

	token, err := parser.ParseWithClaims(rawIDToken, claims, func(token *jwt.Token) (any, error) {
		alg, _ := token.Header["alg"].(string)
		if !isAsymmetricSigningMethod(alg) {
			return nil, fmt.Errorf("disallowed ID token signing algorithm: %s", alg)
		}
		kid, _ := token.Header["kid"].(string)
		return e.jwks.getKey(ctx, kid)
	})
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid ID token: %w", err)
	}

	if expectedNonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, fmt.Errorf("ID token nonce mismatch")
	}

	return claims, nil
}

func (e *EntraAuthenticator) isAuthorized(email string, groups []string) bool {
	hasAllowRules := len(e.cfg.AllowedGroups) > 0 || len(e.cfg.AllowedEmails) > 0 || len(e.cfg.AdminGroups) > 0
	if !hasAllowRules {
		return true
	}

	lowerEmail := strings.ToLower(strings.TrimSpace(email))
	for _, allowed := range e.cfg.AllowedEmails {
		if strings.ToLower(strings.TrimSpace(allowed)) == lowerEmail {
			return true
		}
	}

	if hasGroupMatch(groups, e.cfg.AllowedGroups) || hasGroupMatch(groups, e.cfg.AdminGroups) {
		return true
	}

	return false
}

func (e *EntraAuthenticator) isAdmin(groups []string) bool {
	if len(e.cfg.AdminGroups) == 0 {
		return false
	}
	return hasGroupMatch(groups, e.cfg.AdminGroups)
}

func hasGroupMatch(userGroups, targetGroups []string) bool {
	if len(userGroups) == 0 || len(targetGroups) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(targetGroups))
	for _, g := range targetGroups {
		if trimmed := strings.TrimSpace(g); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	for _, g := range userGroups {
		if _, ok := set[strings.TrimSpace(g)]; ok {
			return true
		}
	}
	return false
}

func extractEntraEmail(claims *entraIDTokenClaims) string {
	for _, candidate := range []string{claims.Email, claims.PreferredUsername, claims.UPN} {
		trimmed := strings.ToLower(strings.TrimSpace(candidate))
		if trimmed != "" && strings.Contains(trimmed, "@") {
			return trimmed
		}
	}
	return ""
}

func deriveEntraUsername(email string, claims *entraIDTokenClaims) string {
	if len(email) <= 64 {
		return email
	}
	if claims.OID != "" {
		u := "entra-" + claims.OID
		if len(u) <= 64 {
			return u
		}
	}
	return email[:64]
}

func (e *EntraAuthenticator) storeState(state string, entry oidcStateEntry) error {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	now := time.Now()
	for k, v := range e.states {
		if now.After(v.expiresAt) {
			delete(e.states, k)
		}
	}
	if len(e.states) >= maxPendingOIDCState {
		return fmt.Errorf("too many pending OIDC authentication requests")
	}
	e.states[state] = entry
	return nil
}

func (e *EntraAuthenticator) consumeState(state string) (oidcStateEntry, bool) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	entry, ok := e.states[state]
	if !ok {
		return oidcStateEntry{}, false
	}
	delete(e.states, state)
	if time.Now().After(entry.expiresAt) {
		return oidcStateEntry{}, false
	}
	return entry, true
}

func randomURLSafeToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validateCLIRedirect(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" {
		return fmt.Errorf("scheme must be http for loopback CLI callback")
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return fmt.Errorf("host must be localhost or loopback")
	}
	if u.Port() == "" {
		return fmt.Errorf("explicit port is required")
	}
	return nil
}
