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

package schedule

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cloudbase/garm/params"
)

func uintPtr(v uint) *uint { return &v }
func boolPtr(v bool) *bool { return &v }

func TestEvaluate_NilScheduleReturnsBaseline(t *testing.T) {
	base := Baseline{MinIdleRunners: 2, MaxRunners: 10, Enabled: true}
	got, err := Evaluate(base, nil, time.Date(2026, time.January, 5, 10, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.Equal(t, Effective(base), got)
}

func TestEvaluate_BoundariesAndOverrides(t *testing.T) {
	base := Baseline{MinIdleRunners: 1, MaxRunners: 10, Enabled: true}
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

	tests := []struct {
		name string
		now  time.Time
		want Effective
	}{
		{
			name: "one minute before Monday range",
			now:  time.Date(2026, time.January, 5, 7, 59, 0, 0, time.UTC),
			want: Effective{MinIdleRunners: 1, MaxRunners: 10, Enabled: true},
		},
		{
			name: "at Monday start (inclusive)",
			now:  time.Date(2026, time.January, 5, 8, 0, 0, 0, time.UTC),
			want: Effective{MinIdleRunners: 5, MaxRunners: 20, Enabled: true},
		},
		{
			name: "at Monday end (exclusive)",
			now:  time.Date(2026, time.January, 5, 18, 0, 0, 0, time.UTC),
			want: Effective{MinIdleRunners: 1, MaxRunners: 10, Enabled: true},
		},
		{
			name: "weekend enabled override preserves baseline counts",
			now:  time.Date(2026, time.January, 10, 12, 0, 0, 0, time.UTC), // Saturday
			want: Effective{MinIdleRunners: 1, MaxRunners: 10, Enabled: false},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Evaluate(base, sched, tc.now)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestEvaluate_OverlappingPrecedenceAndClamp(t *testing.T) {
	base := Baseline{MinIdleRunners: 1, MaxRunners: 10, Enabled: false}
	sched := &params.RunnerSchedule{
		TimeZone: "UTC",
		Ranges: []params.RunnerScheduleRange{
			{
				Days:           []string{"Monday"},
				Start:          "08:00",
				End:            "18:00",
				MinIdleRunners: uintPtr(4),
				Enabled:        boolPtr(false),
			},
			{
				Days:           []string{"Monday"},
				Start:          "10:00",
				End:            "14:00",
				MinIdleRunners: uintPtr(8),
				MaxRunners:     uintPtr(15),
				Enabled:        boolPtr(true),
			},
		},
	}

	got, err := Evaluate(base, sched, time.Date(2026, time.January, 5, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.Equal(t, Effective{MinIdleRunners: 8, MaxRunners: 15, Enabled: true}, got)

	clampSched := &params.RunnerSchedule{
		TimeZone: "UTC",
		Ranges: []params.RunnerScheduleRange{
			{Days: []string{"Monday"}, Start: "08:00", End: "18:00", MinIdleRunners: uintPtr(8)},
			{Days: []string{"Monday"}, Start: "10:00", End: "14:00", MaxRunners: uintPtr(5)},
		},
	}
	got, err = Evaluate(base, clampSched, time.Date(2026, time.January, 5, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.Equal(t, uint(5), got.MinIdleRunners)
	require.Equal(t, uint(5), got.MaxRunners)
}

func TestEvaluate_And_NextTransition_OvernightRange(t *testing.T) {
	base := Baseline{MinIdleRunners: 0, MaxRunners: 10, Enabled: true}
	sched := &params.RunnerSchedule{
		TimeZone: "UTC",
		Ranges: []params.RunnerScheduleRange{
			{
				Days:           []string{"Monday"},
				Start:          "22:00",
				End:            "06:00",
				MinIdleRunners: uintPtr(4),
			},
		},
	}

	tue0200 := time.Date(2026, time.January, 6, 2, 0, 0, 0, time.UTC)
	got, err := Evaluate(base, sched, tue0200)
	require.NoError(t, err)
	require.Equal(t, uint(4), got.MinIdleRunners)

	next, err := NextTransitionTime(sched, tue0200)
	require.NoError(t, err)
	wantNext := time.Date(2026, time.January, 6, 6, 0, 0, 0, time.UTC)
	require.True(t, next.Equal(wantNext), "NextTransitionTime() = %v, want %v", next, wantNext)
}

func TestDSTTransitions(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	require.NoError(t, err)

	t.Run("spring-forward non-existent start time transitions at jump instant", func(t *testing.T) {
		sched := &params.RunnerSchedule{
			TimeZone: "America/New_York",
			Ranges: []params.RunnerScheduleRange{
				{Days: []string{"Sunday"}, Start: "02:30", End: "04:00", MinIdleRunners: uintPtr(5)},
			},
		}
		beforeJump := time.Date(2026, time.March, 8, 1, 30, 0, 0, ny)
		next, err := NextTransitionTime(sched, beforeJump)
		require.NoError(t, err)
		wantJump := time.Date(2026, time.March, 8, 3, 0, 0, 0, ny)
		require.True(t, next.Equal(wantJump), "NextTransitionTime() = %v, want %v", next, wantJump)

		got, err := Evaluate(Baseline{MinIdleRunners: 0, MaxRunners: 10, Enabled: true}, sched, wantJump)
		require.NoError(t, err)
		require.Equal(t, uint(5), got.MinIdleRunners)
	})

	t.Run("fall-back repeated hour handles both occurrences", func(t *testing.T) {
		sched := &params.RunnerSchedule{
			TimeZone: "America/New_York",
			Ranges: []params.RunnerScheduleRange{
				{Days: []string{"Sunday"}, Start: "01:00", End: "01:30", MinIdleRunners: uintPtr(5)},
			},
		}

		first0115 := time.Date(2026, time.November, 1, 5, 15, 0, 0, time.UTC).In(ny)
		next1, err := NextTransitionTime(sched, first0115)
		require.NoError(t, err)
		wantFirst0130 := time.Date(2026, time.November, 1, 5, 30, 0, 0, time.UTC).In(ny)
		require.True(t, next1.Equal(wantFirst0130), "first occurrence NextTransitionTime() = %v, want %v", next1, wantFirst0130)

		second0115 := time.Date(2026, time.November, 1, 6, 15, 0, 0, time.UTC).In(ny)
		next2, err := NextTransitionTime(sched, second0115)
		require.NoError(t, err)
		wantSecond0130 := time.Date(2026, time.November, 1, 6, 30, 0, 0, time.UTC).In(ny)
		require.True(t, next2.Equal(wantSecond0130), "second occurrence NextTransitionTime() = %v, want %v", next2, wantSecond0130)
	})
}

func TestStatusAndRequeueDelay(t *testing.T) {
	now := time.Date(2026, time.January, 5, 10, 0, 0, 0, time.UTC)
	require.Nil(t, Status(nil, Effective{}, time.Time{}))
	require.Equal(t, time.Duration(0), RequeueDelay(time.Time{}, now))
	require.Equal(t, time.Second, RequeueDelay(now.Add(200*time.Millisecond), now))

	next := now.Add(2 * time.Hour)
	require.Equal(t, 2*time.Hour, RequeueDelay(next, now))

	sched := &params.RunnerSchedule{
		Ranges: []params.RunnerScheduleRange{
			{Days: []string{"Monday"}, Start: "08:00", End: "12:00", MinIdleRunners: uintPtr(3)},
		},
	}
	st := Status(sched, Effective{MinIdleRunners: 3, MaxRunners: 10, Enabled: true}, next)
	require.NotNil(t, st)
	require.Equal(t, uint(3), st.EffectiveMinIdleRunners)
	require.Equal(t, uint(10), st.EffectiveMaxRunners)
	require.True(t, st.EffectiveEnabled)
	require.NotNil(t, st.NextTransitionTime)
	require.True(t, st.NextTransitionTime.Equal(next))
}
