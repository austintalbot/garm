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

package auth_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cloudbase/garm/auth"
	"github.com/cloudbase/garm/config"
	"github.com/cloudbase/garm/database"
	"github.com/cloudbase/garm/database/common"
	"github.com/cloudbase/garm/database/watcher"
	"github.com/cloudbase/garm/params"
)

func newTestAuthAndStore(t *testing.T) (*auth.Authenticator, common.Store, context.Context, params.User) {
	t.Helper()
	ctx := context.Background()
	watcher.InitWatcher(ctx)
	t.Cleanup(func() { _ = watcher.CloseWatcher() })

	dbCfg := config.Database{
		DbBackend:  config.SQLiteBackend,
		Passphrase: "k9Xm2pQ7vL4nR8wZ3jF6bT1yH5cD0gNs",
		SQLite: config.SQLite{
			DBFile: filepath.Join(t.TempDir(), "garm.db"),
		},
	}
	store, err := database.NewDatabase(ctx, dbCfg)
	require.NoError(t, err)

	jwtCfg := config.JWTAuth{
		Secret:     "W4tN8qB2mV9xK5zP1rL7jC3hG6fY0sQd",
		TimeToLive: "24h",
	}
	authenticator := auth.NewAuthenticator(jwtCfg, store)

	admin, err := authenticator.InitController(ctx, params.NewUserParams{
		Username: "admin",
		Email:    "admin@example.com",
		FullName: "Admin User",
		Password: "k9Xm2pQ7vL4nR8wZ3jF6bT1yH5cD0gNs",
	})
	require.NoError(t, err)

	adminCtx := auth.PopulateContext(ctx, admin, nil)
	return authenticator, store, adminCtx, admin
}

func TestUserManagementLifecycle(t *testing.T) {
	authenticator, store, adminCtx, admin := newTestAuthAndStore(t)

	// List users contains initial admin.
	users, err := authenticator.ListUsers(adminCtx)
	require.NoError(t, err)
	require.Len(t, users, 1)
	require.Equal(t, admin.ID, users[0].ID)
	require.False(t, users[0].IsExternal)

	// Cannot delete or disable self.
	err = authenticator.DeleteUser(adminCtx, admin.ID)
	require.Error(t, err)
	falseVal := false
	_, err = authenticator.UpdateUser(adminCtx, admin.ID, params.UpdateUserParams{Enabled: &falseVal})
	require.Error(t, err)

	// Create a second local user.
	created, err := authenticator.CreateUser(adminCtx, params.CreateUserParams{
		Username: "alice",
		Email:    "alice@example.com",
		FullName: "Alice Example",
		Password: "W4tN8qB2mV9xK5zP1rL7jC3hG6fY0sQd",
		IsAdmin:  false,
	})
	require.NoError(t, err)
	require.True(t, created.Enabled)
	require.False(t, created.IsAdmin)
	require.False(t, created.IsExternal)

	// Non-admin cannot list users.
	nonAdminCtx := auth.PopulateContext(context.Background(), created, nil)
	_, err = authenticator.ListUsers(nonAdminCtx)
	require.Error(t, err)

	// Disable alice and verify generation increments.
	updated, err := authenticator.UpdateUser(adminCtx, created.ID, params.UpdateUserParams{
		FullName: "Alice Updated",
		Enabled:  &falseVal,
	})
	require.NoError(t, err)
	require.Equal(t, "Alice Updated", updated.FullName)
	require.False(t, updated.Enabled)
	require.Greater(t, updated.Generation, created.Generation)

	// Upsert external user and verify IsExternal is true and password update is rejected.
	extUser, err := store.UpsertExternalUser(adminCtx, params.NewUserParams{
		Username: "entra@example.com",
		Email:    "entra@example.com",
		FullName: "Entra User",
		IsAdmin:  true,
		Enabled:  true,
	})
	require.NoError(t, err)
	require.True(t, extUser.IsExternal)

	_, err = authenticator.UpdateUser(adminCtx, extUser.ID, params.UpdateUserParams{
		Password: "k9Xm2pQ7vL4nR8wZ3jF6bT1yH5cD0gNs",
	})
	require.Error(t, err)

	// Delete alice succeeds.
	err = authenticator.DeleteUser(adminCtx, created.ID)
	require.NoError(t, err)

	users, err = authenticator.ListUsers(adminCtx)
	require.NoError(t, err)
	require.Len(t, users, 2)
}
