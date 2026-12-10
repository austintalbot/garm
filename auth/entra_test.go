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
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	runnerErrors "github.com/cloudbase/garm-provider-common/errors"
	"github.com/cloudbase/garm/config"
	dbMocks "github.com/cloudbase/garm/database/common/mocks"
	"github.com/cloudbase/garm/params"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newInMemoryHTTPClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}
}

type mockOIDCServer struct {
	baseURL    string
	client     *http.Client
	rsaKey     *rsa.PrivateKey
	kid        string
	nextClaims func(nonce string) entraIDTokenClaims
	lastNonce  string
}

func newMockEntraOIDCServer(t *testing.T) *mockOIDCServer {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	m := &mockOIDCServer{
		baseURL: "https://login.microsoftonline.test",
		rsaKey:  rsaKey,
		kid:     "test-entra-kid-1",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		base := m.baseURL
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 base + "/v2.0",
			"authorization_endpoint": base + "/oauth2/v2.0/authorize",
			"token_endpoint":         base + "/oauth2/v2.0/token",
			"jwks_uri":               base + "/discovery/v2.0/keys",
		})
	})

	mux.HandleFunc("/discovery/v2.0/keys", func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(m.rsaKey.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.rsaKey.PublicKey.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{
					"kty": "RSA",
					"kid": m.kid,
					"use": "sig",
					"alg": "RS256",
					"n":   n,
					"e":   e,
				},
			},
		})
	})

	mux.HandleFunc("/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		claims := m.nextClaims(m.lastNonce)
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = m.kid
		signed, err := tok.SignedString(m.rsaKey)
		require.NoError(t, err)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     signed,
		})
	})

	m.client = newInMemoryHTTPClient(mux)
	return m
}

func TestEntraAuthenticatorFlow(t *testing.T) {
	oidcSrv := newMockEntraOIDCServer(t)

	jwtCfg := config.JWTAuth{
		Secret: "super-strong-test-secret-for-unit-tests-123456!",
	}
	require.NoError(t, jwtCfg.TimeToLive.UnmarshalText([]byte("24h")))

	entraCfg := config.EntraAuth{
		Enable:        true,
		TenantID:      "test-tenant-id",
		ClientID:      "garm-client-id",
		ClientSecret:  "garm-client-secret",
		RedirectURL:   "https://garm.example.com/api/v1/auth/oidc/callback",
		IssuerURL:     oidcSrv.baseURL + "/v2.0",
		AllowedGroups: []string{"group-allowed"},
		AllowedEmails: []string{"explicit@example.com"},
		AdminGroups:   []string{"group-admins"},
	}

	t.Run("successful admin login, state single-use, and JWT verification", func(t *testing.T) {
		store := dbMocks.NewStore(t)
		jwtAuth := NewAuthenticator(jwtCfg, store)
		entra := NewEntraAuthenticatorWithHTTPClient(entraCfg, store, jwtAuth, oidcSrv.client)

		authURL, err := entra.StartAuth(context.Background(), "http://127.0.0.1:43210/callback")
		require.NoError(t, err)

		parsed, err := url.Parse(authURL)
		require.NoError(t, err)
		state := parsed.Query().Get("state")
		nonce := parsed.Query().Get("nonce")
		require.NotEmpty(t, state)
		require.NotEmpty(t, nonce)
		require.Equal(t, "S256", parsed.Query().Get("code_challenge_method"))
		require.NotEmpty(t, parsed.Query().Get("code_challenge"))

		oidcSrv.lastNonce = nonce
		oidcSrv.nextClaims = func(n string) entraIDTokenClaims {
			return entraIDTokenClaims{
				Nonce:  n,
				Email:  "alice@example.com",
				Name:   "Alice Admin",
				OID:    "oid-alice",
				Groups: []string{"group-admins"},
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    oidcSrv.baseURL + "/v2.0",
					Subject:   "sub-alice",
					Audience:  jwt.ClaimStrings{"garm-client-id"},
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
					IssuedAt:  jwt.NewNumericDate(time.Now()),
				},
			}
		}

		expectedUser := params.User{
			ID:       "11111111-2222-3333-4444-555555555555",
			Username: "alice@example.com",
			Email:    "alice@example.com",
			FullName: "Alice Admin",
			IsAdmin:  true,
			Enabled:  true,
		}
		store.EXPECT().UpsertExternalUser(mock.Anything, params.NewUserParams{
			Username: "alice@example.com",
			Email:    "alice@example.com",
			FullName: "Alice Admin",
			IsAdmin:  true,
			Enabled:  true,
		}).Return(expectedUser, nil).Once()

		res, err := entra.HandleCallback(context.Background(), state, "valid-code")
		require.NoError(t, err)
		require.NotEmpty(t, res.Token)
		require.Equal(t, expectedUser.ID, res.User.ID)
		require.Equal(t, "http://127.0.0.1:43210/callback", res.CLIRedirect)

		// Replay of the same state must fail (single-use).
		_, err = entra.HandleCallback(context.Background(), state, "valid-code")
		require.ErrorIs(t, err, runnerErrors.ErrUnauthorized)

		// Minted token must work with standard GARM jwtMiddleware.
		store.EXPECT().GetUserByID(mock.Anything, expectedUser.ID).Return(expectedUser, nil).Once()
		mw, err := NewjwtMiddleware(store, jwtCfg)
		require.NoError(t, err)

		called := false
		handler := mw.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			require.True(t, IsAdmin(r.Context()))
			require.Equal(t, expectedUser.ID, UserID(r.Context()))
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/controller", nil)
		req.Header.Set("Authorization", "Bearer "+res.Token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.True(t, called)
		require.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("nonce mismatch is rejected", func(t *testing.T) {
		store := dbMocks.NewStore(t)
		jwtAuth := NewAuthenticator(jwtCfg, store)
		entra := NewEntraAuthenticatorWithHTTPClient(entraCfg, store, jwtAuth, oidcSrv.client)

		authURL, err := entra.StartAuth(context.Background(), "")
		require.NoError(t, err)
		parsed, err := url.Parse(authURL)
		require.NoError(t, err)

		oidcSrv.lastNonce = "wrong-nonce"
		oidcSrv.nextClaims = func(n string) entraIDTokenClaims {
			return entraIDTokenClaims{
				Nonce:  n,
				Email:  "explicit@example.com",
				Groups: []string{"group-admins"},
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    oidcSrv.baseURL + "/v2.0",
					Audience:  jwt.ClaimStrings{"garm-client-id"},
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
			}
		}

		_, err = entra.HandleCallback(context.Background(), parsed.Query().Get("state"), "code")
		require.ErrorIs(t, err, runnerErrors.ErrUnauthorized)
	})

	t.Run("unauthorized group and email is forbidden", func(t *testing.T) {
		store := dbMocks.NewStore(t)
		jwtAuth := NewAuthenticator(jwtCfg, store)
		entra := NewEntraAuthenticatorWithHTTPClient(entraCfg, store, jwtAuth, oidcSrv.client)

		authURL, err := entra.StartAuth(context.Background(), "")
		require.NoError(t, err)
		parsed, err := url.Parse(authURL)
		require.NoError(t, err)

		oidcSrv.lastNonce = parsed.Query().Get("nonce")
		oidcSrv.nextClaims = func(n string) entraIDTokenClaims {
			return entraIDTokenClaims{
				Nonce:  n,
				Email:  "outsider@example.com",
				Groups: []string{"group-other"},
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    oidcSrv.baseURL + "/v2.0",
					Audience:  jwt.ClaimStrings{"garm-client-id"},
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
			}
		}

		_, err = entra.HandleCallback(context.Background(), parsed.Query().Get("state"), "code")
		require.ErrorIs(t, err, runnerErrors.ErrForbidden)
	})

	t.Run("rejects non-loopback cli_redirect", func(t *testing.T) {
		store := dbMocks.NewStore(t)
		jwtAuth := NewAuthenticator(jwtCfg, store)
		entra := NewEntraAuthenticatorWithHTTPClient(entraCfg, store, jwtAuth, oidcSrv.client)

		_, err := entra.StartAuth(context.Background(), "https://evil.example.com/steal")
		require.ErrorIs(t, err, runnerErrors.ErrBadRequest)
	})
}
