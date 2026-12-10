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

package controllers

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	gErrors "github.com/cloudbase/garm-provider-common/errors"
	runnerParams "github.com/cloudbase/garm/params"
)

// AuthProvidersHandler returns which authentication providers are enabled.
func (a *APIController) AuthProvidersHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp := runnerParams.AuthProvidersResponse{
		LocalEnabled: true,
		EntraEnabled: a.entraAuth != nil && a.entraAuth.Enabled(),
		SpireEnabled: a.spireAuth != nil && a.spireAuth.Enabled(),
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to encode auth providers response")
	}
}

// OIDCLoginHandler initiates a Microsoft Entra ID OIDC authorization code flow.
func (a *APIController) OIDCLoginHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if a.entraAuth == nil || !a.entraAuth.Enabled() {
		handleError(ctx, w, gErrors.NewNotFoundError("OIDC authentication is not enabled"))
		return
	}

	cliRedirect := r.URL.Query().Get("cli_redirect")
	authURL, err := a.entraAuth.StartAuth(ctx, cliRedirect)
	if err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to start Entra ID OIDC login")
		handleError(ctx, w, err)
		return
	}

	http.Redirect(w, r, authURL, http.StatusFound)
}

// OIDCCallbackHandler handles the Microsoft Entra ID OIDC callback, validates
// state and nonce, provisions/updates the user, mints a GARM JWT, and either
// redirects back to the CLI loopback callback, returns JSON, or sets WebUI
// auth cookies and redirects to the WebUI.
func (a *APIController) OIDCCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if a.entraAuth == nil || !a.entraAuth.Enabled() {
		handleError(ctx, w, gErrors.NewNotFoundError("OIDC authentication is not enabled"))
		return
	}

	query := r.URL.Query()
	if oidcErr := query.Get("error"); oidcErr != "" {
		desc := query.Get("error_description")
		slog.WarnContext(ctx, "OIDC provider returned error", "oidc_error", oidcErr, "description", desc)
		handleError(ctx, w, gErrors.ErrUnauthorized)
		return
	}

	state := query.Get("state")
	code := query.Get("code")
	result, err := a.entraAuth.HandleCallback(ctx, state, code)
	if err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "Entra ID OIDC callback failed")
		handleError(ctx, w, err)
		return
	}

	if result.CLIRedirect != "" {
		redirectTarget, err := url.Parse(result.CLIRedirect)
		if err != nil {
			handleError(ctx, w, gErrors.ErrBadRequest)
			return
		}
		q := redirectTarget.Query()
		q.Set("token", result.Token)
		q.Set("username", result.User.Username)
		redirectTarget.RawQuery = q.Encode()
		http.Redirect(w, r, redirectTarget.String(), http.StatusFound)
		return
	}

	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(runnerParams.JWTResponse{Token: result.Token}); err != nil {
			slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to encode OIDC JWT response")
		}
		return
	}

	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     "garm_token",
		Value:    result.Token,
		Path:     "/",
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "garm_user",
		Value:    result.User.Username,
		Path:     "/",
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})

	webappPath := a.webappPath
	if webappPath == "" {
		webappPath = "/ui/"
	}
	http.Redirect(w, r, webappPath, http.StatusFound)
}

// SVIDLoginHandler exchanges a SPIRE JWT-SVID (from JSON body or Authorization
// Bearer header) or an mTLS X.509-SVID client certificate for a standard GARM JWT.
func (a *APIController) SVIDLoginHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if a.spireAuth == nil || !a.spireAuth.Enabled() {
		handleError(ctx, w, gErrors.NewNotFoundError("SPIRE SVID authentication is not enabled"))
		return
	}

	var rawToken string
	if r.Body != nil {
		var req runnerParams.SVIDLoginParams
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			handleError(ctx, w, gErrors.ErrBadRequest)
			return
		}
		rawToken = strings.TrimSpace(req.Token)
	}

	if rawToken == "" {
		if authHeader := r.Header.Get("Authorization"); authHeader != "" {
			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
				rawToken = strings.TrimSpace(parts[1])
			}
		}
	}

	tokenString, err := a.spireAuth.ExchangeSVIDForJWT(ctx, rawToken, r.TLS)
	if err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "SPIRE SVID authentication failed")
		handleError(ctx, w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(runnerParams.JWTResponse{Token: tokenString}); err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to encode SVID JWT response")
	}
}
