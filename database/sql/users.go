// Copyright 2022 Cloudbase Solutions SRL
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

package sql

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	runnerErrors "github.com/cloudbase/garm-provider-common/errors"
	"github.com/cloudbase/garm-provider-common/util"
	"github.com/cloudbase/garm/params"
)

func (s *sqlDatabase) getUserByUsernameOrEmail(tx *gorm.DB, user string) (User, error) {
	field := "username"
	if util.IsValidEmail(user) {
		field = "email"
	}
	query := fmt.Sprintf("%s = ?", field)

	var dbUser User
	q := tx.Model(&User{}).Where(query, user).First(&dbUser)
	if q.Error != nil {
		if errors.Is(q.Error, gorm.ErrRecordNotFound) {
			return User{}, runnerErrors.ErrNotFound
		}
		return User{}, fmt.Errorf("error fetching user: %w", q.Error)
	}
	return dbUser, nil
}

func (s *sqlDatabase) getUserByID(tx *gorm.DB, userID string) (User, error) {
	// PostgreSQL's uuid column rejects malformed strings with a driver error
	// rather than returning 0 rows. Pre-validate so we return ErrNotFound
	// consistently across backends.
	if _, err := uuid.Parse(userID); err != nil {
		return User{}, runnerErrors.ErrNotFound
	}
	var dbUser User
	q := tx.Model(&User{}).Where("id = ?", userID).First(&dbUser)
	if q.Error != nil {
		if errors.Is(q.Error, gorm.ErrRecordNotFound) {
			return User{}, runnerErrors.ErrNotFound
		}
		return User{}, fmt.Errorf("error fetching user: %w", q.Error)
	}
	return dbUser, nil
}

func (s *sqlDatabase) CreateUser(ctx context.Context, user params.NewUserParams) (params.User, error) {
	if user.Username == "" || user.Email == "" || user.Password == "" {
		return params.User{}, runnerErrors.NewBadRequestError("missing username, password or email")
	}
	newUser := User{
		Username: user.Username,
		Password: user.Password,
		FullName: user.FullName,
		Enabled:  user.Enabled,
		Email:    user.Email,
		IsAdmin:  user.IsAdmin,
	}
	err := s.conn.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, err := s.getUserByUsernameOrEmail(tx, user.Username); err == nil || !errors.Is(err, runnerErrors.ErrNotFound) {
			return runnerErrors.NewConflictError("username already exists")
		}
		if _, err := s.getUserByUsernameOrEmail(tx, user.Email); err == nil || !errors.Is(err, runnerErrors.ErrNotFound) {
			return runnerErrors.NewConflictError("email already exists")
		}

		q := tx.Save(&newUser)
		if q.Error != nil {
			return fmt.Errorf("error creating user: %w", q.Error)
		}
		return nil
	})
	if err != nil {
		return params.User{}, fmt.Errorf("error creating user: %w", err)
	}
	return s.sqlToParamsUser(newUser), nil
}

// UpsertExternalUser creates or updates a user provisioned by an external
// identity provider (such as Microsoft Entra ID or SPIRE). External users are
// created with an empty password so password-based login is disabled, and
// multiple external admin users are permitted.
func (s *sqlDatabase) UpsertExternalUser(ctx context.Context, user params.NewUserParams) (params.User, error) {
	if user.Username == "" || user.Email == "" {
		return params.User{}, runnerErrors.NewBadRequestError("missing username or email")
	}

	username := user.Username
	if len(username) > 64 {
		username = username[:64]
	}

	var dbUser User
	err := s.conn.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		found := false
		if existing, err := s.getUserByUsernameOrEmail(tx.Clauses(clause.Locking{Strength: "UPDATE"}), user.Email); err == nil {
			dbUser = existing
			found = true
		} else if !errors.Is(err, runnerErrors.ErrNotFound) {
			return err
		}

		if !found {
			if existing, err := s.getUserByUsernameOrEmail(tx.Clauses(clause.Locking{Strength: "UPDATE"}), username); err == nil {
				dbUser = existing
				found = true
			} else if !errors.Is(err, runnerErrors.ErrNotFound) {
				return err
			}
		}

		if found {
			if user.FullName != "" {
				dbUser.FullName = user.FullName
			}
			dbUser.IsAdmin = user.IsAdmin
			if q := tx.Save(&dbUser); q.Error != nil {
				return fmt.Errorf("error updating external user: %w", q.Error)
			}
			return nil
		}

		dbUser = User{
			Username: username,
			Email:    user.Email,
			FullName: user.FullName,
			Password: "",
			IsAdmin:  user.IsAdmin,
			Enabled:  user.Enabled,
		}
		if q := tx.Create(&dbUser); q.Error != nil {
			return fmt.Errorf("error creating external user: %w", q.Error)
		}
		return nil
	})
	if err != nil {
		return params.User{}, fmt.Errorf("error provisioning external user: %w", err)
	}
	return s.sqlToParamsUser(dbUser), nil
}

func (s *sqlDatabase) hasAdmin(tx *gorm.DB) bool {
	var user User
	q := tx.Model(&User{}).Where("is_admin = ?", true).First(&user)
	return q.Error == nil
}

func (s *sqlDatabase) HasAdminUser(ctx context.Context) bool {
	return s.hasAdmin(s.conn.WithContext(ctx))
}

func (s *sqlDatabase) GetUser(ctx context.Context, user string) (params.User, error) {
	dbUser, err := s.getUserByUsernameOrEmail(s.conn.WithContext(ctx), user)
	if err != nil {
		return params.User{}, fmt.Errorf("error fetching user: %w", err)
	}
	return s.sqlToParamsUser(dbUser), nil
}

func (s *sqlDatabase) GetUserByID(ctx context.Context, userID string) (params.User, error) {
	dbUser, err := s.getUserByID(s.conn.WithContext(ctx), userID)
	if err != nil {
		return params.User{}, fmt.Errorf("error fetching user: %w", err)
	}
	return s.sqlToParamsUser(dbUser), nil
}

func (s *sqlDatabase) ListUsers(ctx context.Context) ([]params.User, error) {
	var users []User
	q := s.conn.WithContext(ctx).Model(&User{}).Order("created_at asc").Find(&users)
	if q.Error != nil {
		return nil, fmt.Errorf("error listing users: %w", q.Error)
	}
	ret := make([]params.User, len(users))
	for i, u := range users {
		ret[i] = s.sqlToParamsUser(u)
	}
	return ret, nil
}

func (s *sqlDatabase) countEnabledAdmins(tx *gorm.DB) (int64, error) {
	var count int64
	q := tx.Model(&User{}).Where("is_admin = ? AND enabled = ?", true, true).Count(&count)
	if q.Error != nil {
		return 0, fmt.Errorf("error counting enabled admins: %w", q.Error)
	}
	return count, nil
}

func (s *sqlDatabase) getUserByIdentifier(tx *gorm.DB, identifier string) (User, error) {
	if _, err := uuid.Parse(identifier); err == nil {
		return s.getUserByID(tx, identifier)
	}
	return s.getUserByUsernameOrEmail(tx, identifier)
}

func (s *sqlDatabase) UpdateUser(ctx context.Context, user string, param params.UpdateUserParams) (params.User, error) {
	var err error
	var dbUser User
	err = s.conn.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		dbUser, err = s.getUserByUsernameOrEmail(tx.Clauses(clause.Locking{Strength: "UPDATE"}), user)
		if err != nil {
			return fmt.Errorf("error fetching user: %w", err)
		}

		disablingAdmin := dbUser.IsAdmin && dbUser.Enabled && param.Enabled != nil && !*param.Enabled
		demotingAdmin := dbUser.IsAdmin && dbUser.Enabled && param.IsAdmin != nil && !*param.IsAdmin
		if disablingAdmin || demotingAdmin {
			count, countErr := s.countEnabledAdmins(tx)
			if countErr != nil {
				return countErr
			}
			if count <= 1 {
				return runnerErrors.NewBadRequestError("cannot disable or demote the last enabled admin user")
			}
		}

		if param.FullName != "" {
			dbUser.FullName = param.FullName
		}

		if param.Enabled != nil {
			if dbUser.Enabled && !*param.Enabled {
				dbUser.Generation++
			}
			dbUser.Enabled = *param.Enabled
		}

		if param.IsAdmin != nil {
			dbUser.IsAdmin = *param.IsAdmin
		}

		if param.Password != "" {
			dbUser.Password = param.Password
			dbUser.Generation++
		}

		if q := tx.Save(&dbUser); q.Error != nil {
			return fmt.Errorf("error saving user: %w", q.Error)
		}
		return nil
	})
	if err != nil {
		return params.User{}, fmt.Errorf("error updating user: %w", err)
	}
	return s.sqlToParamsUser(dbUser), nil
}

func (s *sqlDatabase) DeleteUser(ctx context.Context, userID string) error {
	return s.conn.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		dbUser, err := s.getUserByIdentifier(tx.Clauses(clause.Locking{Strength: "UPDATE"}), userID)
		if err != nil {
			return fmt.Errorf("error fetching user: %w", err)
		}

		if dbUser.IsAdmin && dbUser.Enabled {
			count, countErr := s.countEnabledAdmins(tx)
			if countErr != nil {
				return countErr
			}
			if count <= 1 {
				return runnerErrors.NewBadRequestError("cannot delete the last enabled admin user")
			}
		}

		if q := tx.Unscoped().Delete(&dbUser); q.Error != nil {
			return fmt.Errorf("error deleting user: %w", q.Error)
		}
		return nil
	})
}

// GetAdminUser returns the system admin user. This is only for internal use.
func (s *sqlDatabase) GetAdminUser(ctx context.Context) (params.User, error) {
	var user User
	q := s.conn.WithContext(ctx).Model(&User{}).Where("is_admin = ?", true).First(&user)
	if q.Error != nil {
		if errors.Is(q.Error, gorm.ErrRecordNotFound) {
			return params.User{}, runnerErrors.ErrNotFound
		}
		return params.User{}, fmt.Errorf("error fetching admin user: %w", q.Error)
	}
	return s.sqlToParamsUser(user), nil
}
