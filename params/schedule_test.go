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

package params

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	runnerErrors "github.com/cloudbase/garm-provider-common/errors"
)

func uintPtr(v uint) *uint { return &v }
func boolPtr(v bool) *bool { return &v }

func TestRunnerScheduleValidate(t *testing.T) {
	tests := []struct {
		name           string
		schedule       RunnerSchedule
		baseMinIdle    uint
		baseMaxRunners uint
		wantErr        bool
	}{
		{
			name: "valid min_idle_runners override with default UTC timezone",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{
						Days:           []string{"Monday", "Tuesday"},
						Start:          "08:00",
						End:            "18:00",
						MinIdleRunners: uintPtr(5),
					},
				},
			},
			baseMinIdle:    1,
			baseMaxRunners: 10,
		},
		{
			name: "valid max_runners-only override",
			schedule: RunnerSchedule{
				TimeZone: "America/New_York",
				Ranges: []RunnerScheduleRange{
					{
						Days:       []string{"Saturday", "Sunday"},
						Start:      "00:00",
						End:        "23:59",
						MaxRunners: uintPtr(4),
					},
				},
			},
			baseMinIdle:    2,
			baseMaxRunners: 10,
		},
		{
			name: "valid enabled-only overnight override",
			schedule: RunnerSchedule{
				TimeZone: "Europe/Berlin",
				Ranges: []RunnerScheduleRange{
					{
						Days:    []string{"Sunday"},
						Start:   "22:00",
						End:     "06:00",
						Enabled: boolPtr(false),
					},
				},
			},
			baseMinIdle:    2,
			baseMaxRunners: 10,
		},
		{
			name: "valid combined override raising both minIdle and maxRunners above baseline max",
			schedule: RunnerSchedule{
				TimeZone: "UTC",
				Ranges: []RunnerScheduleRange{
					{
						Days:           []string{"Friday"},
						Start:          "09:00",
						End:            "17:00",
						MinIdleRunners: uintPtr(12),
						MaxRunners:     uintPtr(20),
						Enabled:        boolPtr(true),
					},
				},
			},
			baseMinIdle:    1,
			baseMaxRunners: 10,
		},
		{
			name: "rejects Local timezone",
			schedule: RunnerSchedule{
				TimeZone: "Local",
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "08:00", End: "18:00", MinIdleRunners: uintPtr(2)},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects unknown IANA timezone",
			schedule: RunnerSchedule{
				TimeZone: "Mars/Olympus_Mons",
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "08:00", End: "18:00", MinIdleRunners: uintPtr(2)},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name:           "rejects empty ranges",
			schedule:       RunnerSchedule{TimeZone: "UTC"},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects invalid weekday",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Funday"}, Start: "08:00", End: "18:00", MinIdleRunners: uintPtr(2)},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects duplicate weekday",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday", "Monday"}, Start: "08:00", End: "18:00", MinIdleRunners: uintPtr(2)},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects non-padded time",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "8:00", End: "18:00", MinIdleRunners: uintPtr(2)},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects equal start and end",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "08:00", End: "08:00", MinIdleRunners: uintPtr(2)},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects range with no override fields set",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "08:00", End: "18:00"},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects range max_runners of 0",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "08:00", End: "18:00", MaxRunners: uintPtr(0)},
				},
			},
			baseMinIdle:    0,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects range min_idle_runners above baseline max_runners",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "08:00", End: "18:00", MinIdleRunners: uintPtr(11)},
				},
			},
			baseMinIdle:    1,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects baseline min_idle_runners above range max_runners",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{Days: []string{"Monday"}, Start: "08:00", End: "18:00", MaxRunners: uintPtr(3)},
				},
			},
			baseMinIdle:    5,
			baseMaxRunners: 10,
			wantErr:        true,
		},
		{
			name: "rejects range min_idle_runners above range max_runners",
			schedule: RunnerSchedule{
				Ranges: []RunnerScheduleRange{
					{
						Days:           []string{"Monday"},
						Start:          "08:00",
						End:            "18:00",
						MinIdleRunners: uintPtr(8),
						MaxRunners:     uintPtr(5),
					},
				},
			},
			baseMinIdle:    1,
			baseMaxRunners: 10,
			wantErr:        true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.schedule.Validate(tc.baseMinIdle, tc.baseMaxRunners)
			if tc.wantErr {
				require.Error(t, err)
				require.True(t, errors.Is(err, runnerErrors.ErrBadRequest), "expected BadRequestError, got %T: %v", err, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
