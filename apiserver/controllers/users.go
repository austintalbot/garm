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
	"log/slog"
	"net/http"

	"github.com/gorilla/mux"

	gErrors "github.com/cloudbase/garm-provider-common/errors"
	runnerParams "github.com/cloudbase/garm/params"
)

// ListUsersHandler returns all users (local and externally provisioned).
func (a *APIController) ListUsersHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := a.auth.ListUsers(ctx)
	if err != nil {
		handleError(ctx, w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(users); err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to encode users response")
	}
}

// GetUserHandler returns a single user by ID.
func (a *APIController) GetUserHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID := mux.Vars(r)["userID"]
	user, err := a.auth.GetUserByID(ctx, userID)
	if err != nil {
		handleError(ctx, w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(user); err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to encode user response")
	}
}

// CreateUserHandler creates a new local user.
func (a *APIController) CreateUserHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var param runnerParams.CreateUserParams
	if err := json.NewDecoder(r.Body).Decode(&param); err != nil {
		handleError(ctx, w, gErrors.ErrBadRequest)
		return
	}
	user, err := a.auth.CreateUser(ctx, param)
	if err != nil {
		handleError(ctx, w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(user); err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to encode user response")
	}
}

// UpdateUserHandler updates a user's profile, enabled state, admin role, or password.
func (a *APIController) UpdateUserHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID := mux.Vars(r)["userID"]
	var param runnerParams.UpdateUserParams
	if err := json.NewDecoder(r.Body).Decode(&param); err != nil {
		handleError(ctx, w, gErrors.ErrBadRequest)
		return
	}
	user, err := a.auth.UpdateUser(ctx, userID, param)
	if err != nil {
		handleError(ctx, w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(user); err != nil {
		slog.With(slog.Any("error", err)).ErrorContext(ctx, "failed to encode user response")
	}
}

// DeleteUserHandler deletes a user by ID.
func (a *APIController) DeleteUserHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID := mux.Vars(r)["userID"]
	if err := a.auth.DeleteUser(ctx, userID); err != nil {
		handleError(ctx, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
