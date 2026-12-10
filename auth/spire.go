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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"

	runnerErrors "github.com/cloudbase/garm-provider-common/errors"
	"github.com/cloudbase/garm/config"
	"github.com/cloudbase/garm/database/common"
	"github.com/cloudbase/garm/params"
)

// SpireAuthenticator verifies SPIRE JWT-SVIDs and X.509-SVIDs, enforces
// SPIFFE ID authorization rules, provisions/syncs GARM users, and can mint
// standard GARM JWTs via Authenticator.
type SpireAuthenticator struct {
	cfg         config.SpireAuth
	trustDomain string
	store       common.Store
	jwtAuth     *Authenticator
	jwks        *jwksCache
	trustBundle *x509.CertPool
}

// NewSpireAuthenticator constructs a SpireAuthenticator from config.
// When cfg.Enable is false, it returns a disabled authenticator with no error.
func NewSpireAuthenticator(cfg config.SpireAuth, store common.Store, jwtAuth *Authenticator) (*SpireAuthenticator, error) {
	return NewSpireAuthenticatorWithHTTPClient(cfg, store, jwtAuth, &http.Client{Timeout: 15 * time.Second})
}

// NewSpireAuthenticatorWithHTTPClient constructs a SpireAuthenticator using a custom HTTP client.
func NewSpireAuthenticatorWithHTTPClient(cfg config.SpireAuth, store common.Store, jwtAuth *Authenticator, client *http.Client) (*SpireAuthenticator, error) {
	if !cfg.Enable {
		return &SpireAuthenticator{cfg: cfg}, nil
	}

	s := &SpireAuthenticator{
		cfg:         cfg,
		trustDomain: cfg.NormalizedTrustDomain(),
		store:       store,
		jwtAuth:     jwtAuth,
	}

	if cfg.OIDCDiscoveryURL != "" || cfg.JWKSURL != "" {
		s.jwks = newJWKSCache(cfg.OIDCDiscoveryURL, cfg.JWKSURL, client)
	}

	if cfg.TrustBundlePath != "" {
		pemBytes, err := os.ReadFile(cfg.TrustBundlePath)
		if err != nil {
			return nil, fmt.Errorf("reading SPIRE trust bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("SPIRE trust bundle contains no valid PEM certificates")
		}
		s.trustBundle = pool
	}

	return s, nil
}

// Enabled reports whether SPIRE SVID authentication is enabled.
func (s *SpireAuthenticator) Enabled() bool {
	return s != nil && s.cfg.Enable
}

// HasJWTSVID reports whether JWT-SVID verification is configured.
func (s *SpireAuthenticator) HasJWTSVID() bool {
	return s.Enabled() && s.jwks != nil
}

// HasX509SVID reports whether X.509-SVID mTLS verification is configured.
func (s *SpireAuthenticator) HasX509SVID() bool {
	return s.Enabled() && s.trustBundle != nil
}

// TrustBundle returns the configured SPIFFE X.509 trust bundle pool, or nil.
func (s *SpireAuthenticator) TrustBundle() *x509.CertPool {
	if s == nil {
		return nil
	}
	return s.trustBundle
}

// AuthenticateJWTSVID verifies a SPIRE JWT-SVID, checks authorization,
// provisions/updates the corresponding external GARM user, and returns the
// populated auth context.
func (s *SpireAuthenticator) AuthenticateJWTSVID(ctx context.Context, rawToken string) (context.Context, error) {
	if !s.HasJWTSVID() {
		return ctx, runnerErrors.ErrUnauthorized
	}
	if rawToken == "" {
		return ctx, runnerErrors.ErrUnauthorized
	}

	claims := &jwt.RegisteredClaims{}
	parser := jwt.NewParser(
		jwt.WithAudience(s.cfg.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)

	token, err := parser.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (any, error) {
		alg, _ := token.Header["alg"].(string)
		if !isAsymmetricSigningMethod(alg) {
			return nil, fmt.Errorf("disallowed JWT-SVID signing algorithm: %s", alg)
		}
		kid, _ := token.Header["kid"].(string)
		return s.jwks.getKey(ctx, kid)
	})
	if err != nil || !token.Valid {
		return ctx, runnerErrors.ErrUnauthorized
	}

	spiffeID := claims.Subject
	if !s.matchesTrustDomain(spiffeID) {
		return ctx, runnerErrors.ErrUnauthorized
	}

	var expiresAt *time.Time
	if claims.ExpiresAt != nil {
		exp := claims.ExpiresAt.UTC()
		expiresAt = &exp
	}

	return s.authorizeAndProvision(ctx, spiffeID, expiresAt)
}

// AuthenticateX509SVID verifies a client's SPIRE X.509-SVID from a TLS
// connection state, checks authorization, provisions/updates the corresponding
// external GARM user, and returns the populated auth context.
func (s *SpireAuthenticator) AuthenticateX509SVID(ctx context.Context, tlsState *tls.ConnectionState) (context.Context, error) {
	if !s.HasX509SVID() || tlsState == nil || len(tlsState.PeerCertificates) == 0 {
		return ctx, runnerErrors.ErrUnauthorized
	}

	leaf := tlsState.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, cert := range tlsState.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}

	verifyOpts := x509.VerifyOptions{
		Roots:         s.trustBundle,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := leaf.Verify(verifyOpts); err != nil {
		return ctx, runnerErrors.ErrUnauthorized
	}

	spiffeID, err := extractSPIFFEIDFromCert(leaf)
	if err != nil || !s.matchesTrustDomain(spiffeID) {
		return ctx, runnerErrors.ErrUnauthorized
	}

	exp := leaf.NotAfter.UTC()
	return s.authorizeAndProvision(ctx, spiffeID, &exp)
}

// ExchangeSVIDForJWT authenticates either a JWT-SVID token or an mTLS
// X.509-SVID and mints a standard GARM JWT.
func (s *SpireAuthenticator) ExchangeSVIDForJWT(ctx context.Context, rawToken string, tlsState *tls.ConnectionState) (string, error) {
	if !s.Enabled() {
		return "", runnerErrors.NewBadRequestError("SPIRE SVID authentication is not enabled")
	}

	var (
		userCtx context.Context
		err     error
	)

	switch {
	case rawToken != "" && s.HasJWTSVID():
		userCtx, err = s.AuthenticateJWTSVID(ctx, rawToken)
	case tlsState != nil && len(tlsState.PeerCertificates) > 0 && s.HasX509SVID():
		userCtx, err = s.AuthenticateX509SVID(ctx, tlsState)
	default:
		return "", runnerErrors.ErrUnauthorized
	}
	if err != nil {
		return "", err
	}

	return s.jwtAuth.GetJWTToken(userCtx)
}

func (s *SpireAuthenticator) authorizeAndProvision(ctx context.Context, spiffeID string, expiresAt *time.Time) (context.Context, error) {
	if !s.isAuthorized(spiffeID) {
		return ctx, runnerErrors.ErrForbidden
	}

	isAdmin := s.isAdmin(spiffeID)
	username, email := deriveSPIFFEUserIdentity(spiffeID, s.trustDomain)

	user, err := s.store.UpsertExternalUser(ctx, params.NewUserParams{
		Username: username,
		Email:    email,
		FullName: spiffeID,
		IsAdmin:  isAdmin,
		Enabled:  true,
	})
	if err != nil {
		return ctx, fmt.Errorf("provisioning SPIRE user: %w", err)
	}
	if !user.Enabled {
		return ctx, runnerErrors.ErrUnauthorized
	}

	return PopulateContext(ctx, user, expiresAt), nil
}

func (s *SpireAuthenticator) matchesTrustDomain(spiffeID string) bool {
	prefix := fmt.Sprintf("spiffe://%s/", s.trustDomain)
	return strings.HasPrefix(spiffeID, prefix) && len(spiffeID) > len(prefix)
}

func (s *SpireAuthenticator) isAuthorized(spiffeID string) bool {
	hasRules := len(s.cfg.AllowedSPIFFEIDs) > 0 || len(s.cfg.AdminSPIFFEIDs) > 0
	if !hasRules {
		return true
	}
	return matchSPIFFEPatterns(spiffeID, s.cfg.AllowedSPIFFEIDs) || matchSPIFFEPatterns(spiffeID, s.cfg.AdminSPIFFEIDs)
}

func (s *SpireAuthenticator) isAdmin(spiffeID string) bool {
	if len(s.cfg.AdminSPIFFEIDs) == 0 {
		return false
	}
	return matchSPIFFEPatterns(spiffeID, s.cfg.AdminSPIFFEIDs)
}

func matchSPIFFEPatterns(spiffeID string, patterns []string) bool {
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(spiffeID, prefix) {
				return true
			}
			continue
		}
		if spiffeID == p {
			return true
		}
	}
	return false
}

func extractSPIFFEIDFromCert(cert *x509.Certificate) (string, error) {
	var spiffeID string
	for _, uri := range cert.URIs {
		if uri.Scheme == "spiffe" {
			if spiffeID != "" {
				return "", fmt.Errorf("X.509-SVID contains multiple SPIFFE ID URI SANs")
			}
			spiffeID = uri.String()
		}
	}
	if spiffeID == "" {
		return "", fmt.Errorf("X.509-SVID missing SPIFFE ID URI SAN")
	}
	return spiffeID, nil
}

func deriveSPIFFEUserIdentity(spiffeID, trustDomain string) (username, email string) {
	sum := sha256.Sum256([]byte(spiffeID))
	shortHash := hex.EncodeToString(sum[:12])
	username = "spiffe-" + shortHash
	email = fmt.Sprintf("spiffe-%s@%s", shortHash, trustDomain)
	return username, email
}
