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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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

func createSPIRETestPKI(t *testing.T, spiffeID string) (bundlePath string, leafCert *x509.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "spire-root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	bundlePath = filepath.Join(t.TempDir(), "spire-bundle.pem")
	require.NoError(t, os.WriteFile(bundlePath, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caDER,
	}), 0o600))

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	u, err := url.Parse(spiffeID)
	require.NoError(t, err)

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "workload"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{u},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leafCert, err = x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	return bundlePath, leafCert
}

func TestSpireAuthenticatorJWTSVIDAndX509SVID(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwksClient := newInMemoryHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		x := base64.RawURLEncoding.EncodeToString(ecKey.PublicKey.X.Bytes())
		y := base64.RawURLEncoding.EncodeToString(ecKey.PublicKey.Y.Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{
					"kty": "EC",
					"kid": "spire-ec-1",
					"use": "sig",
					"alg": "ES256",
					"crv": "P-256",
					"x":   x,
					"y":   y,
				},
			},
		})
	}))

	bundlePath, adminLeaf := createSPIRETestPKI(t, "spiffe://example.org/ns/ops/sa/garm-admin")

	jwtCfg := config.JWTAuth{
		Secret: "super-strong-test-secret-for-unit-tests-123456!",
	}
	require.NoError(t, jwtCfg.TimeToLive.UnmarshalText([]byte("24h")))

	spireCfg := config.SpireAuth{
		Enable:           true,
		TrustDomain:      "example.org",
		JWKSURL:          "https://spire-oidc.test/keys",
		Audience:         "garm",
		TrustBundlePath:  bundlePath,
		AllowedSPIFFEIDs: []string{"spiffe://example.org/ns/ci/*"},
		AdminSPIFFEIDs:   []string{"spiffe://example.org/ns/ops/sa/garm-admin"},
	}

	signJWTSVID := func(sub, aud string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		})
		tok.Header["kid"] = "spire-ec-1"
		signed, err := tok.SignedString(ecKey)
		require.NoError(t, err)
		return signed
	}

	t.Run("JWT-SVID exchange and direct bearer middleware", func(t *testing.T) {
		store := dbMocks.NewStore(t)
		jwtAuth := NewAuthenticator(jwtCfg, store)
		spireAuth, err := NewSpireAuthenticatorWithHTTPClient(spireCfg, store, jwtAuth, jwksClient)
		require.NoError(t, err)

		spiffeID := "spiffe://example.org/ns/ops/sa/garm-admin"
		uname, email := deriveSPIFFEUserIdentity(spiffeID, "example.org")
		provisioned := params.User{
			ID:       "22222222-3333-4444-5555-666666666666",
			Username: uname,
			Email:    email,
			FullName: spiffeID,
			IsAdmin:  true,
			Enabled:  true,
		}

		store.EXPECT().UpsertExternalUser(mock.Anything, params.NewUserParams{
			Username: uname,
			Email:    email,
			FullName: spiffeID,
			IsAdmin:  true,
			Enabled:  true,
		}).Return(provisioned, nil).Twice()

		svid := signJWTSVID(spiffeID, "garm")
		garmJWT, err := spireAuth.ExchangeSVIDForJWT(context.Background(), svid, nil)
		require.NoError(t, err)
		require.NotEmpty(t, garmJWT)

		// Direct JWT-SVID bearer acceptance on protected middleware.
		mw, err := NewjwtMiddlewareWithSpire(store, jwtCfg, spireAuth)
		require.NoError(t, err)

		called := false
		h := mw.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			require.True(t, IsAdmin(r.Context()))
			require.Equal(t, provisioned.ID, UserID(r.Context()))
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/pools", nil)
		req.Header.Set("Authorization", "Bearer "+svid)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		require.True(t, called)
		require.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("JWT-SVID wrong audience and unauthorized SPIFFE ID rejected", func(t *testing.T) {
		store := dbMocks.NewStore(t)
		jwtAuth := NewAuthenticator(jwtCfg, store)
		spireAuth, err := NewSpireAuthenticatorWithHTTPClient(spireCfg, store, jwtAuth, jwksClient)
		require.NoError(t, err)

		badAud := signJWTSVID("spiffe://example.org/ns/ops/sa/garm-admin", "other-service")
		_, err = spireAuth.AuthenticateJWTSVID(context.Background(), badAud)
		require.ErrorIs(t, err, runnerErrors.ErrUnauthorized)

		forbiddenID := signJWTSVID("spiffe://example.org/ns/unknown/sa/foo", "garm")
		_, err = spireAuth.AuthenticateJWTSVID(context.Background(), forbiddenID)
		require.ErrorIs(t, err, runnerErrors.ErrForbidden)
	})

	t.Run("X.509-SVID mTLS exchange and direct middleware", func(t *testing.T) {
		store := dbMocks.NewStore(t)
		jwtAuth := NewAuthenticator(jwtCfg, store)
		spireAuth, err := NewSpireAuthenticatorWithHTTPClient(spireCfg, store, jwtAuth, jwksClient)
		require.NoError(t, err)

		spiffeID := "spiffe://example.org/ns/ops/sa/garm-admin"
		uname, email := deriveSPIFFEUserIdentity(spiffeID, "example.org")
		provisioned := params.User{
			ID:       "33333333-4444-5555-6666-777777777777",
			Username: uname,
			Email:    email,
			FullName: spiffeID,
			IsAdmin:  true,
			Enabled:  true,
		}

		store.EXPECT().UpsertExternalUser(mock.Anything, params.NewUserParams{
			Username: uname,
			Email:    email,
			FullName: spiffeID,
			IsAdmin:  true,
			Enabled:  true,
		}).Return(provisioned, nil).Twice()

		tlsState := &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{adminLeaf},
		}

		garmJWT, err := spireAuth.ExchangeSVIDForJWT(context.Background(), "", tlsState)
		require.NoError(t, err)
		require.NotEmpty(t, garmJWT)

		mw, err := NewjwtMiddlewareWithSpire(store, jwtCfg, spireAuth)
		require.NoError(t, err)

		called := false
		h := mw.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			require.True(t, IsAdmin(r.Context()))
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/pools", nil)
		req.TLS = tlsState
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		require.True(t, called)
		require.Equal(t, http.StatusOK, rec.Code)
	})
}
