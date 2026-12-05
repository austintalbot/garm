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

package runner

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	runnerErrors "github.com/cloudbase/garm-provider-common/errors"
	"github.com/cloudbase/garm/params"
)

func TestValidateRunnerScheduleUpdate(t *testing.T) {
	minIdle5 := uint(5)
	validSched := &params.RunnerSchedule{
		TimeZone: "UTC",
		Ranges: []params.RunnerScheduleRange{
			{
				Days:           []string{"Monday"},
				Start:          "08:00",
				End:            "18:00",
				MinIdleRunners: &minIdle5,
			},
		},
	}

	t.Run("rejects setting both runner_schedule and clear_runner_schedule", func(t *testing.T) {
		err := validateRunnerScheduleUpdate(nil, validSched, true, 1, 10)
		require.Error(t, err)
		require.True(t, errors.Is(err, runnerErrors.ErrBadRequest))
	})

	t.Run("allows clearing existing schedule even if new baseline would conflict", func(t *testing.T) {
		err := validateRunnerScheduleUpdate(validSched, nil, true, 0, 2)
		require.NoError(t, err)
	})

	t.Run("re-validates existing schedule when baseline max_runners shrinks below range min_idle_runners", func(t *testing.T) {
		err := validateRunnerScheduleUpdate(validSched, nil, false, 0, 3)
		require.Error(t, err)
		require.True(t, errors.Is(err, runnerErrors.ErrBadRequest))
	})

	t.Run("validates incoming schedule against updated baseline", func(t *testing.T) {
		err := validateRunnerScheduleUpdate(nil, validSched, false, 1, 10)
		require.NoError(t, err)
	})
}
