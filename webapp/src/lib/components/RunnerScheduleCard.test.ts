import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/svelte';
import RunnerScheduleCard from './RunnerScheduleCard.svelte';
import type { RunnerSchedule, RunnerScheduleStatus } from '$lib/api/generated/api.js';

describe('RunnerScheduleCard', () => {
	const sampleSchedule: RunnerSchedule = {
		time_zone: 'America/New_York',
		ranges: [
			{
				days: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'],
				start: '08:00',
				end: '18:00',
				min_idle_runners: 5,
				max_runners: 20
			},
			{
				days: ['Saturday', 'Sunday'],
				start: '22:00',
				end: '06:00',
				enabled: false
			}
		]
	};

	const sampleStatus: RunnerScheduleStatus = {
		effective_min_idle_runners: 5,
		effective_max_runners: 20,
		effective_enabled: true,
		next_transition_time: '2026-01-05T23:00:00Z'
	};

	it('renders timezone, effective status with baseline diff, and ranges', () => {
		render(RunnerScheduleCard, {
			props: {
				schedule: sampleSchedule,
				scheduleStatus: sampleStatus,
				baselineMinIdle: 1,
				baselineMaxRunners: 10,
				baselineEnabled: true
			}
		});

		expect(screen.getByText('Runner Schedule')).toBeTruthy();
		expect(screen.getByText('America/New_York')).toBeTruthy();
		expect(screen.getByText('Weekdays')).toBeTruthy();
		expect(screen.getByText('Weekends')).toBeTruthy();
		expect(screen.getByText('overnight')).toBeTruthy();
		expect(screen.getByText('(baseline: 1)')).toBeTruthy();
		expect(screen.getByText('(baseline: 10)')).toBeTruthy();
	});

	it('defaults timezone display to UTC when omitted', () => {
		render(RunnerScheduleCard, {
			props: {
				schedule: {
					ranges: [
						{
							days: ['Monday'],
							start: '09:00',
							end: '17:00',
							min_idle_runners: 3
						}
					]
				}
			}
		});

		expect(screen.getByText('UTC')).toBeTruthy();
		expect(screen.getByText('Mon')).toBeTruthy();
	});
});
