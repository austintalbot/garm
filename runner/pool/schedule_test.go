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

package pool

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cloudbase/garm/params"
)

func uintPtr(v uint) *uint { return &v }
func boolPtr(v bool) *bool { return &v }

func TestEffectivePoolAppliesSchedule(t *testing.T) {
	mgr := &basePoolManager{
		ctx: context.Background(),
	}

	pool := params.Pool{
		ID:             "pool-1",
		MinIdleRunners: 1,
		MaxRunners:     10,
		Enabled:        true,
		RunnerSchedule: &params.RunnerSchedule{
			TimeZone: "UTC",
			Ranges: []params.RunnerScheduleRange{
				{
					Days:           []string{"Monday"},
					Start:          "08:00",
					End:            "18:00",
					MinIdleRunners: uintPtr(6),
					MaxRunners:     uintPtr(25),
				},
				{
					Days:    []string{"Sunday"},
					Start:   "00:00",
					End:     "23:59",
					Enabled: boolPtr(false),
				},
			},
		},
	}

	// Outside range: baseline preserved.
	mgr.nowFunc = func() time.Time { return time.Date(2026, time.January, 5, 7, 30, 0, 0, time.UTC) }
	got := mgr.effectivePool(pool)
	require.Equal(t, uint(1), got.MinIdleRunners)
	require.Equal(t, uint(10), got.MaxRunners)
	require.True(t, got.Enabled)

	// Inside Monday range: minIdle=6, max=25, enabled=true.
	mgr.nowFunc = func() time.Time { return time.Date(2026, time.January, 5, 9, 0, 0, 0, time.UTC) }
	got = mgr.effectivePool(pool)
	require.Equal(t, uint(6), got.MinIdleRunners)
	require.Equal(t, uint(25), got.MaxRunners)
	require.True(t, got.Enabled)
	// Original pool struct must remain unmutated.
	require.Equal(t, uint(1), pool.MinIdleRunners)
	require.Equal(t, uint(10), pool.MaxRunners)

	// Inside Sunday disabled range: enabled=false.
	mgr.nowFunc = func() time.Time { return time.Date(2026, time.January, 11, 12, 0, 0, 0, time.UTC) }
	got = mgr.effectivePool(pool)
	require.False(t, got.Enabled)
}
