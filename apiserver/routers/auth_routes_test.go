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

package routers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/cloudbase/garm/apiserver/controllers"
	"github.com/cloudbase/garm/auth"
	"github.com/cloudbase/garm/config"
	dbMocks "github.com/cloudbase/garm/database/common/mocks"
	"github.com/cloudbase/garm/params"
)

func TestPublicAuthRoutesAndProtectedFallback(t *testing.T) {
	store := dbMocks.NewStore(t)
	jwtCfg := config.JWTAuth{
		Secret: "super-strong-test-secret-for-router-tests-123456!",
	}
	require.NoError(t, jwtCfg.TimeToLive.UnmarshalText([]byte("24h")))

	jwtAuth := auth.NewAuthenticator(jwtCfg, store)
	entraAuth := auth.NewEntraAuthenticator(config.EntraAuth{Enable: false}, store, jwtAuth)
	spireAuth, err := auth.NewSpireAuthenticator(config.SpireAuth{Enable: false}, store, jwtAuth)
	require.NoError(t, err)

	ctrl := &controllers.APIController{}
	ctrl.SetEntraAuthenticator(entraAuth)
	ctrl.SetSpireAuthenticator(spireAuth)

	authMW, err := auth.NewjwtMiddlewareWithSpire(store, jwtCfg, spireAuth)
	require.NoError(t, err)
	initMW, err := auth.NewInitRequiredMiddleware(store)
	require.NoError(t, err)
	urlsMW, err := auth.NewUrlsRequiredMiddleware(store)
	require.NoError(t, err)
	instMW, err := auth.NewInstanceMiddleware(store, jwtCfg)
	require.NoError(t, err)

	router := NewAPIRouter(ctrl, authMW, initMW, urlsMW, instMW, false)

	t.Run("GET /api/v1/auth/providers is unauthenticated", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/providers", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)

		var resp params.AuthProvidersResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		require.True(t, resp.LocalEnabled)
		require.False(t, resp.EntraEnabled)
		require.False(t, resp.SpireEnabled)
	})

	t.Run("GET /api/v1/auth/oidc/login is unauthenticated and returns 404 when disabled", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("GET /api/v1/auth/oidc/callback is unauthenticated and returns 404 when disabled", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=s&code=c", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("POST /api/v1/auth/svid is unauthenticated and returns 404 when disabled", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/svid", bytes.NewBufferString(`{"token":"abc"}`))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("POST /api/v1/auth/login still hits initMiddleware", func(t *testing.T) {
		store.EXPECT().HasAdminUser(mock.Anything).Return(false).Once()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"a","password":"b"}`))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusConflict, rec.Code)
	})

	t.Run("GET /api/v1/controller still requires JWT auth", func(t *testing.T) {
		store.EXPECT().HasAdminUser(mock.Anything).Return(true).Once()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/controller", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})
}
