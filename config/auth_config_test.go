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

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/require"
)

func TestEntraAuthValidate(t *testing.T) {
	t.Run("disabled skips validation", func(t *testing.T) {
		e := EntraAuth{Enable: false}
		require.NoError(t, e.Validate())
	})

	t.Run("valid minimal config", func(t *testing.T) {
		e := EntraAuth{
			Enable:       true,
			TenantID:     "11111111-2222-3333-4444-555555555555",
			ClientID:     "client-id",
			ClientSecret: "client-secret",
			RedirectURL:  "https://garm.example.com/api/v1/auth/oidc/callback",
		}
		require.NoError(t, e.Validate())
		require.Equal(t, "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0", e.GetIssuerURL())
		require.Equal(t, []string{"openid", "profile", "email"}, e.GetScopes())
	})

	t.Run("custom scopes ensures openid", func(t *testing.T) {
		e := EntraAuth{
			Scopes: []string{"profile", "email"},
		}
		require.Equal(t, []string{"openid", "profile", "email"}, e.GetScopes())
	})

	t.Run("missing required fields", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  EntraAuth
		}{
			{
				name: "missing tenant_id",
				cfg: EntraAuth{
					Enable:       true,
					ClientID:     "c",
					ClientSecret: "s",
					RedirectURL:  "https://garm.example.com/api/v1/auth/oidc/callback",
				},
			},
			{
				name: "missing client_id",
				cfg: EntraAuth{
					Enable:       true,
					TenantID:     "t",
					ClientSecret: "s",
					RedirectURL:  "https://garm.example.com/api/v1/auth/oidc/callback",
				},
			},
			{
				name: "missing client_secret",
				cfg: EntraAuth{
					Enable:      true,
					TenantID:    "t",
					ClientID:    "c",
					RedirectURL: "https://garm.example.com/api/v1/auth/oidc/callback",
				},
			},
			{
				name: "missing redirect_url",
				cfg: EntraAuth{
					Enable:       true,
					TenantID:     "t",
					ClientID:     "c",
					ClientSecret: "s",
				},
			},
			{
				name: "invalid redirect_url",
				cfg: EntraAuth{
					Enable:       true,
					TenantID:     "t",
					ClientID:     "c",
					ClientSecret: "s",
					RedirectURL:  "ftp://invalid",
				},
			},
			{
				name: "invalid issuer_url",
				cfg: EntraAuth{
					Enable:       true,
					TenantID:     "t",
					ClientID:     "c",
					ClientSecret: "s",
					RedirectURL:  "https://garm.example.com/api/v1/auth/oidc/callback",
					IssuerURL:    "not-a-url",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				require.Error(t, tc.cfg.Validate())
			})
		}
	})

	t.Run("toml decoding", func(t *testing.T) {
		raw := `
[entra_auth]
enable = true
tenant_id = "my-tenant"
client_id = "my-client"
client_secret = "my-secret"
redirect_url = "https://garm.example.com/api/v1/auth/oidc/callback"
scopes = ["openid", "profile", "email", "GroupMember.Read.All"]
allowed_groups = ["group-1"]
allowed_emails = ["alice@example.com"]
admin_groups = ["admin-group"]
`
		var cfg Config
		_, err := toml.Decode(raw, &cfg)
		require.NoError(t, err)
		require.NoError(t, cfg.EntraAuth.Validate())
		require.True(t, cfg.EntraAuth.Enable)
		require.Equal(t, "my-tenant", cfg.EntraAuth.TenantID)
		require.Equal(t, []string{"group-1"}, cfg.EntraAuth.AllowedGroups)
		require.Equal(t, []string{"alice@example.com"}, cfg.EntraAuth.AllowedEmails)
		require.Equal(t, []string{"admin-group"}, cfg.EntraAuth.AdminGroups)
	})
}

func writeTestCABundle(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-spire-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(bundlePath, pemBytes, 0o600))
	return bundlePath
}

func TestSpireAuthValidate(t *testing.T) {
	t.Run("disabled skips validation", func(t *testing.T) {
		s := SpireAuth{Enable: false}
		require.NoError(t, s.Validate())
	})

	t.Run("valid JWT-SVID config", func(t *testing.T) {
		s := SpireAuth{
			Enable:           true,
			TrustDomain:      "spiffe://example.org/",
			OIDCDiscoveryURL: "https://oidc.example.org",
			Audience:         "garm",
			AllowedSPIFFEIDs: []string{"spiffe://example.org/ns/ci/sa/builder"},
			AdminSPIFFEIDs:   []string{"spiffe://example.org/ns/ops/sa/admin"},
		}
		require.NoError(t, s.Validate())
		require.Equal(t, "example.org", s.NormalizedTrustDomain())
	})

	t.Run("valid X509-SVID config", func(t *testing.T) {
		bundle := writeTestCABundle(t)
		s := SpireAuth{
			Enable:          true,
			TrustDomain:     "example.org",
			TrustBundlePath: bundle,
			AdminSPIFFEIDs:  []string{"spiffe://example.org/workload/cli"},
		}
		require.NoError(t, s.Validate())
	})

	t.Run("invalid configs", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  SpireAuth
		}{
			{
				name: "missing trust domain",
				cfg: SpireAuth{
					Enable:   true,
					JWKSURL:  "https://oidc.example.org/keys",
					Audience: "garm",
				},
			},
			{
				name: "no verification source",
				cfg: SpireAuth{
					Enable:      true,
					TrustDomain: "example.org",
				},
			},
			{
				name: "missing audience for JWT-SVID",
				cfg: SpireAuth{
					Enable:      true,
					TrustDomain: "example.org",
					JWKSURL:     "https://oidc.example.org/keys",
				},
			},
			{
				name: "spiffe id wrong trust domain",
				cfg: SpireAuth{
					Enable:           true,
					TrustDomain:      "example.org",
					JWKSURL:          "https://oidc.example.org/keys",
					Audience:         "garm",
					AllowedSPIFFEIDs: []string{"spiffe://other.org/workload/foo"},
				},
			},
			{
				name: "nonexistent trust bundle",
				cfg: SpireAuth{
					Enable:          true,
					TrustDomain:     "example.org",
					TrustBundlePath: "/nonexistent/bundle.pem",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				require.Error(t, tc.cfg.Validate())
			})
		}
	})
}
