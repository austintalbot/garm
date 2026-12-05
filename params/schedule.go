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
	"time"
	_ "time/tzdata" // Keep IANA zones available in minimal/static binaries.

	runnerErrors "github.com/cloudbase/garm-provider-common/errors"
)

// DefaultRunnerScheduleTimeZone is used when RunnerSchedule.TimeZone is omitted.
const DefaultRunnerScheduleTimeZone = "UTC"

// RunnerSchedule defines weekly runner scaling overrides in a single IANA wall-clock timezone.
//
// swagger:model RunnerSchedule
type RunnerSchedule struct {
	// TimeZone is an IANA timezone (e.g., "UTC", "America/New_York", "Europe/Berlin").
	// When omitted, UTC is used. "Local" is rejected.
	TimeZone string `json:"time_zone,omitempty"`

	// Ranges override baseline scaling settings; overlapping ranges resolve deterministically.
	Ranges []RunnerScheduleRange `json:"ranges"`
}

// RunnerScheduleRange is a start-inclusive, end-exclusive local wall-clock time range.
// When Start > End (overnight range), Days identifies the starting weekday and the range
// extends into the next calendar day until End.
// At least one override field (MinIdleRunners, MaxRunners, or Enabled) must be set.
//
// swagger:model RunnerScheduleRange
type RunnerScheduleRange struct {
	// Days lists 1 to 7 unique weekdays ("Monday" through "Sunday").
	Days []string `json:"days"`

	// Start is the 24-hour HH:MM start time (inclusive).
	Start string `json:"start"`

	// End is the 24-hour HH:MM end time (exclusive).
	End string `json:"end"`

	// MinIdleRunners optionally overrides min_idle_runners during this range.
	MinIdleRunners *uint `json:"min_idle_runners,omitempty"`

	// MaxRunners optionally overrides max_runners during this range.
	MaxRunners *uint `json:"max_runners,omitempty"`

	// Enabled optionally overrides enabled during this range.
	Enabled *bool `json:"enabled,omitempty"`
}

// RunnerScheduleStatus reports the effective scaling configuration currently
// in effect when a RunnerSchedule is configured on a pool or scale set.
//
// swagger:model RunnerScheduleStatus
type RunnerScheduleStatus struct {
	EffectiveMinIdleRunners uint       `json:"effective_min_idle_runners"`
	EffectiveMaxRunners     uint       `json:"effective_max_runners"`
	EffectiveEnabled        bool       `json:"effective_enabled"`
	NextTransitionTime      *time.Time `json:"next_transition_time,omitempty"`
}

// Validate checks that the schedule is well-formed and compatible with the
// baseline min_idle_runners and max_runners limits.
func (s RunnerSchedule) Validate(baseMinIdle, baseMaxRunners uint) error {
	zone := s.TimeZone
	if zone == "" {
		zone = DefaultRunnerScheduleTimeZone
	}
	if zone == "Local" {
		return runnerErrors.NewBadRequestError("time_zone must not be Local")
	}
	if _, err := time.LoadLocation(zone); err != nil {
		return runnerErrors.NewBadRequestError("invalid time_zone %q: %v", zone, err)
	}
	if len(s.Ranges) == 0 || len(s.Ranges) > 100 {
		return runnerErrors.NewBadRequestError("ranges must contain between 1 and 100 entries")
	}
	for i, r := range s.Ranges {
		if len(r.Days) == 0 || len(r.Days) > 7 {
			return runnerErrors.NewBadRequestError("ranges[%d].days must contain between 1 and 7 weekdays", i)
		}
		seen := make(map[string]bool, len(r.Days))
		for _, day := range r.Days {
			switch day {
			case "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday":
			default:
				return runnerErrors.NewBadRequestError("ranges[%d]: invalid weekday %q", i, day)
			}
			if seen[day] {
				return runnerErrors.NewBadRequestError("ranges[%d]: duplicate weekday %q", i, day)
			}
			seen[day] = true
		}
		for _, value := range []string{r.Start, r.End} {
			parsed, err := time.Parse("15:04", value)
			if err != nil || parsed.Format("15:04") != value {
				return runnerErrors.NewBadRequestError("ranges[%d]: time %q must use 24-hour HH:MM", i, value)
			}
		}
		if r.Start == r.End {
			return runnerErrors.NewBadRequestError("ranges[%d]: start and end must differ", i)
		}
		if r.MinIdleRunners == nil && r.MaxRunners == nil && r.Enabled == nil {
			return runnerErrors.NewBadRequestError("ranges[%d]: at least one of min_idle_runners, max_runners, or enabled must be set", i)
		}
		if r.MaxRunners != nil && *r.MaxRunners == 0 {
			return runnerErrors.NewBadRequestError("ranges[%d]: max_runners must be at least 1", i)
		}
		effectiveMin := baseMinIdle
		if r.MinIdleRunners != nil {
			effectiveMin = *r.MinIdleRunners
		}
		effectiveMax := baseMaxRunners
		if r.MaxRunners != nil {
			effectiveMax = *r.MaxRunners
		}
		if effectiveMin > effectiveMax {
			return runnerErrors.NewBadRequestError("ranges[%d]: min_idle_runners (%d) must be less than or equal to max_runners (%d)", i, effectiveMin, effectiveMax)
		}
	}
	return nil
}
