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

package sql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cloudbase/garm/database/watcher"
	garmTesting "github.com/cloudbase/garm/internal/testing"
	"github.com/cloudbase/garm/params"
)

func TestPoolAndScaleSetRunnerSchedulePersistence(t *testing.T) {
	ctx := context.Background()
	watcher.InitWatcher(ctx)
	t.Cleanup(func() { _ = watcher.CloseWatcher() })

	store := newTestDB(t)
	adminCtx := garmTesting.ImpersonateAdminContext(ctx, store, t)

	githubEndpoint := garmTesting.CreateDefaultGithubEndpoint(adminCtx, store, t)
	creds := garmTesting.CreateTestGithubCredentials(adminCtx, "sched-creds", store, t, githubEndpoint)
	org, err := store.CreateOrganization(adminCtx, "sched-org", creds, "webhook-secret", params.PoolBalancerTypeRoundRobin, false)
	require.NoError(t, err)
	entity, err := org.GetEntity()
	require.NoError(t, err)

	minIdle5 := uint(5)
	maxRunners20 := uint(20)
	disabled := false
	sched := &params.RunnerSchedule{
		TimeZone: "America/New_York",
		Ranges: []params.RunnerScheduleRange{
			{
				Days:           []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday"},
				Start:          "08:00",
				End:            "18:00",
				MinIdleRunners: &minIdle5,
				MaxRunners:     &maxRunners20,
			},
		},
	}

	t.Run("Pool create, update, and clear runner_schedule", func(t *testing.T) {
		pool, err := store.CreateEntityPool(adminCtx, entity, params.CreatePoolParams{
			ProviderName:   "test-provider",
			MaxRunners:     10,
			MinIdleRunners: 1,
			Image:          "ubuntu:22.04",
			Flavor:         "default",
			OSType:         "linux",
			Enabled:        true,
			Tags:           []string{"linux"},
			RunnerSchedule: sched,
		})
		require.NoError(t, err)
		require.Equal(t, sched, pool.RunnerSchedule)
		require.NotNil(t, pool.ScheduleStatus)
		require.NotNil(t, pool.ScheduleStatus.NextTransitionTime)

		updatedSched := &params.RunnerSchedule{
			TimeZone: "UTC",
			Ranges: []params.RunnerScheduleRange{
				{
					Days:    []string{"Saturday", "Sunday"},
					Start:   "00:00",
					End:     "23:59",
					Enabled: &disabled,
				},
			},
		}
		updated, err := store.UpdateEntityPool(adminCtx, entity, pool.ID, params.UpdatePoolParams{
			RunnerSchedule: updatedSched,
		})
		require.NoError(t, err)
		require.Equal(t, updatedSched, updated.RunnerSchedule)
		require.NotNil(t, updated.ScheduleStatus)
		require.Equal(t, pool.Generation, updated.Generation, "updating schedule must not increment pool generation")

		cleared, err := store.UpdateEntityPool(adminCtx, entity, pool.ID, params.UpdatePoolParams{
			ClearRunnerSchedule: true,
		})
		require.NoError(t, err)
		require.Nil(t, cleared.RunnerSchedule)
		require.Nil(t, cleared.ScheduleStatus)
	})

	t.Run("ScaleSet create, update, and clear runner_schedule", func(t *testing.T) {
		ss, err := store.CreateEntityScaleSet(adminCtx, entity, params.CreateScaleSetParams{
			Name:           "sched-ss",
			ProviderName:   "test-provider",
			MaxRunners:     10,
			MinIdleRunners: 1,
			Image:          "ubuntu:22.04",
			Flavor:         "default",
			OSType:         "linux",
			Enabled:        true,
			RunnerSchedule: sched,
		})
		require.NoError(t, err)
		require.Equal(t, sched, ss.RunnerSchedule)
		require.NotNil(t, ss.ScheduleStatus)
		require.NotNil(t, ss.ScheduleStatus.NextTransitionTime)

		updatedSched := &params.RunnerSchedule{
			TimeZone: "UTC",
			Ranges: []params.RunnerScheduleRange{
				{
					Days:    []string{"Sunday"},
					Start:   "00:00",
					End:     "23:59",
					Enabled: &disabled,
				},
			},
		}
		updated, err := store.UpdateEntityScaleSet(adminCtx, entity, ss.ID, params.UpdateScaleSetParams{
			RunnerSchedule: updatedSched,
		}, nil)
		require.NoError(t, err)
		require.Equal(t, updatedSched, updated.RunnerSchedule)
		require.NotNil(t, updated.ScheduleStatus)
		require.Equal(t, ss.Generation, updated.Generation, "updating schedule must not increment scale set generation")

		cleared, err := store.UpdateEntityScaleSet(adminCtx, entity, ss.ID, params.UpdateScaleSetParams{
			ClearRunnerSchedule: true,
		}, nil)
		require.NoError(t, err)
		require.Nil(t, cleared.RunnerSchedule)
		require.Nil(t, cleared.ScheduleStatus)
	})
}
