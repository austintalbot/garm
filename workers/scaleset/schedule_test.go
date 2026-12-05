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

package scaleset

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cloudbase/garm/params"
)

func uintPtr(v uint) *uint { return &v }
func boolPtr(v bool) *bool { return &v }

func TestWorkerScheduleTargetRunnersAndEnabled(t *testing.T) {
	sched := &params.RunnerSchedule{
		TimeZone: "UTC",
		Ranges: []params.RunnerScheduleRange{
			{
				Days:           []string{"Monday"},
				Start:          "08:00",
				End:            "18:00",
				MinIdleRunners: uintPtr(5),
				MaxRunners:     uintPtr(20),
			},
			{
				Days:    []string{"Saturday", "Sunday"},
				Start:   "00:00",
				End:     "23:59",
				Enabled: boolPtr(false),
			},
		},
	}

	w := &Worker{
		ctx:     context.Background(),
		runners: map[string]params.Instance{},
		scaleSet: params.ScaleSet{
			ID:                 1,
			MinIdleRunners:     1,
			MaxRunners:         10,
			Enabled:            true,
			DesiredRunnerCount: 2,
			RunnerSchedule:     sched,
		},
	}

	// Outside any range (Monday 07:00 UTC): baseline minIdle=1 + desired=2 = 3.
	w.nowFunc = func() time.Time { return time.Date(2026, time.January, 5, 7, 0, 0, 0, time.UTC) }
	require.Equal(t, 3, w.targetRunners())
	require.True(t, w.effectiveScaleSetLocked().Enabled)

	// Inside business hours (Monday 10:00 UTC): minIdle=5 + desired=2 = 7, max=20.
	w.nowFunc = func() time.Time { return time.Date(2026, time.January, 5, 10, 0, 0, 0, time.UTC) }
	require.Equal(t, 7, w.targetRunners())
	eff := w.effectiveScaleSetLocked()
	require.Equal(t, uint(5), eff.MinIdleRunners)
	require.Equal(t, uint(20), eff.MaxRunners)
	require.True(t, eff.Enabled)

	// Inside weekend disabled range (Saturday 12:00 UTC): enabled=false.
	w.nowFunc = func() time.Time { return time.Date(2026, time.January, 10, 12, 0, 0, 0, time.UTC) }
	require.False(t, w.effectiveScaleSetLocked().Enabled)
}
