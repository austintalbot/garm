import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte';
import RunnerScheduleEditor from './RunnerScheduleEditor.svelte';
import type { RunnerSchedule } from '$lib/api/generated/api.js';

describe('RunnerScheduleEditor', () => {
	it('starts disabled when no schedule is provided and enables with a default range', async () => {
		render(RunnerScheduleEditor, {
			props: {
				schedule: undefined,
				baselineMinIdle: 1,
				baselineMaxRunners: 10
			}
		});

		const toggle = screen.getByLabelText('Enable runner schedule') as HTMLInputElement;
		expect(toggle.checked).toBe(false);
		expect(screen.queryByTestId('schedule-range-0')).toBeNull();

		await fireEvent.click(toggle);
		expect(toggle.checked).toBe(true);
		expect(screen.getByTestId('schedule-range-0')).toBeTruthy();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('renders existing schedule and allows adding and removing ranges', async () => {
		const initial: RunnerSchedule = {
			time_zone: 'America/New_York',
			ranges: [
				{
					days: ['Monday', 'Friday'],
					start: '08:00',
					end: '18:00',
					min_idle_runners: 4,
					max_runners: 15
				}
			]
		};

		render(RunnerScheduleEditor, {
			props: {
				schedule: initial,
				baselineMinIdle: 1,
				baselineMaxRunners: 10
			}
		});

		expect(screen.getByTestId('schedule-range-0')).toBeTruthy();
		await fireEvent.click(screen.getByText('+ Add Range'));
		expect(screen.getByTestId('schedule-range-1')).toBeTruthy();

		const removeButtons = screen.getAllByText('Remove');
		await fireEvent.click(removeButtons[1]);
		expect(screen.queryByTestId('schedule-range-1')).toBeNull();
	});

	it('shows validation error when start and end times are equal', async () => {
		const initial: RunnerSchedule = {
			time_zone: 'UTC',
			ranges: [
				{
					days: ['Monday'],
					start: '08:00',
					end: '18:00',
					min_idle_runners: 2
				}
			]
		};

		render(RunnerScheduleEditor, {
			props: {
				schedule: initial,
				baselineMinIdle: 0,
				baselineMaxRunners: 10
			}
		});

		const endInput = screen.getByLabelText('End (24h)') as HTMLInputElement;
		await fireEvent.input(endInput, { target: { value: '08:00' } });

		const alert = screen.getByRole('alert');
		expect(alert.textContent).toContain('start and end times must differ');
	});

	it('shows overnight badge when start > end', () => {
		render(RunnerScheduleEditor, {
			props: {
				schedule: {
					time_zone: 'UTC',
					ranges: [
						{
							days: ['Monday'],
							start: '22:00',
							end: '06:00',
							enabled: false
						}
					]
				},
				baselineMinIdle: 0,
				baselineMaxRunners: 10
			}
		});

		expect(screen.getByText('overnight')).toBeTruthy();
	});
});
