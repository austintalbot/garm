<script lang="ts">
	import type { RunnerSchedule, RunnerScheduleRange } from '$lib/api/generated/api.js';

	export let schedule: RunnerSchedule | undefined = undefined;
	export let baselineMinIdle: number | undefined = 0;
	export let baselineMaxRunners: number | undefined = 10;
	export let validationError: string = '';
	export let idPrefix: string = 'schedule';

	const ALL_DAYS = [
		{ full: 'Monday', short: 'Mon' },
		{ full: 'Tuesday', short: 'Tue' },
		{ full: 'Wednesday', short: 'Wed' },
		{ full: 'Thursday', short: 'Thu' },
		{ full: 'Friday', short: 'Fri' },
		{ full: 'Saturday', short: 'Sat' },
		{ full: 'Sunday', short: 'Sun' }
	];

	const FALLBACK_TIMEZONES = [
		'UTC',
		'America/New_York',
		'America/Chicago',
		'America/Denver',
		'America/Los_Angeles',
		'Europe/London',
		'Europe/Berlin',
		'Europe/Paris',
		'Asia/Tokyo',
		'Asia/Singapore',
		'Australia/Sydney'
	];

	function getTimeZones(): string[] {
		try {
			const intlAny = Intl as any;
			if (typeof intlAny.supportedValuesOf === 'function') {
				const zones: string[] = intlAny.supportedValuesOf('timeZone');
				return ['UTC', ...zones.filter((z) => z !== 'UTC')];
			}
		} catch {
			// Fallback below
		}
		return FALLBACK_TIMEZONES;
	}

	const timeZones = getTimeZones();

	interface EditableRange {
		days: string[];
		start: string;
		end: string;
		minIdleStr: string;
		maxRunnersStr: string;
		enabledMode: 'inherit' | 'true' | 'false';
	}

	function toEditableRange(r: RunnerScheduleRange): EditableRange {
		return {
			days: [...(r.days || [])],
			start: r.start || '08:00',
			end: r.end || '18:00',
			minIdleStr: r.min_idle_runners !== undefined ? String(r.min_idle_runners) : '',
			maxRunnersStr: r.max_runners !== undefined ? String(r.max_runners) : '',
			enabledMode: r.enabled === undefined ? 'inherit' : r.enabled ? 'true' : 'false'
		};
	}

	function defaultRange(): EditableRange {
		return {
			days: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'],
			start: '08:00',
			end: '18:00',
			minIdleStr: String(Math.min((baselineMinIdle ?? 0) + 1, baselineMaxRunners ?? 10)),
			maxRunnersStr: '',
			enabledMode: 'inherit'
		};
	}

	let isEnabled = !!schedule;
	let timeZone = schedule?.time_zone || 'UTC';
	let ranges: EditableRange[] = schedule?.ranges?.length
		? schedule.ranges.map(toEditableRange)
		: [];

	function toggleSchedule() {
		if (isEnabled && ranges.length === 0) {
			ranges = [defaultRange()];
		}
		syncSchedule();
	}

	function addRange() {
		if (ranges.length >= 100) return;
		ranges = [...ranges, defaultRange()];
		syncSchedule();
	}

	function removeRange(index: number) {
		ranges = ranges.filter((_, i) => i !== index);
		syncSchedule();
	}

	function toggleDay(rangeIndex: number, day: string) {
		ranges = ranges.map((r, i) => {
			if (i !== rangeIndex) return r;
			const exists = r.days.includes(day);
			const nextDays = exists ? r.days.filter((d) => d !== day) : [...r.days, day];
			return { ...r, days: nextDays };
		});
		syncSchedule();
	}

	function applyDayPreset(rangeIndex: number, preset: 'weekdays' | 'weekends' | 'everyday') {
		const days =
			preset === 'weekdays'
				? ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']
				: preset === 'weekends'
					? ['Saturday', 'Sunday']
					: ALL_DAYS.map((d) => d.full);
		ranges = ranges.map((r, i) => (i === rangeIndex ? { ...r, days } : r));
		syncSchedule();
	}

	function parseOptionalNonNegInt(val: string): { valid: boolean; value?: number } {
		const trimmed = val.trim();
		if (trimmed === '') return { valid: true, value: undefined };
		if (!/^\d+$/.test(trimmed)) return { valid: false };
		const num = Number(trimmed);
		if (!Number.isSafeInteger(num) || num < 0) return { valid: false };
		return { valid: true, value: num };
	}

	const TIME_RE = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;

	function validateAndBuild(): { error: string; built: RunnerSchedule | undefined } {
		if (!isEnabled) {
			return { error: '', built: undefined };
		}
		const tz = timeZone.trim() || 'UTC';
		if (tz === 'Local') {
			return { error: 'Schedule timezone must not be "Local".', built: undefined };
		}
		if (ranges.length === 0 || ranges.length > 100) {
			return { error: 'Schedule must contain between 1 and 100 time ranges.', built: undefined };
		}

		const baseMin = baselineMinIdle ?? 0;
		const baseMax = baselineMaxRunners ?? 10;
		const builtRanges: RunnerScheduleRange[] = [];

		for (let i = 0; i < ranges.length; i++) {
			const r = ranges[i];
			const label = `Range ${i + 1}`;
			if (!r.days || r.days.length === 0) {
				return { error: `${label}: select at least one day.`, built: undefined };
			}
			if (!TIME_RE.test(r.start) || !TIME_RE.test(r.end)) {
				return { error: `${label}: start and end must use 24-hour HH:MM format.`, built: undefined };
			}
			if (r.start === r.end) {
				return { error: `${label}: start and end times must differ.`, built: undefined };
			}

			const minParsed = parseOptionalNonNegInt(r.minIdleStr);
			if (!minParsed.valid) {
				return { error: `${label}: min idle runners must be a non-negative integer.`, built: undefined };
			}
			const maxParsed = parseOptionalNonNegInt(r.maxRunnersStr);
			if (!maxParsed.valid) {
				return { error: `${label}: max runners must be a positive integer.`, built: undefined };
			}
			if (maxParsed.value !== undefined && maxParsed.value < 1) {
				return { error: `${label}: max runners must be at least 1.`, built: undefined };
			}

			const enabledVal = r.enabledMode === 'inherit' ? undefined : r.enabledMode === 'true';
			if (minParsed.value === undefined && maxParsed.value === undefined && enabledVal === undefined) {
				return {
					error: `${label}: set at least one override (min idle, max runners, or enabled).`,
					built: undefined
				};
			}

			const effMin = minParsed.value !== undefined ? minParsed.value : baseMin;
			const effMax = maxParsed.value !== undefined ? maxParsed.value : baseMax;
			if (effMin > effMax) {
				return {
					error: `${label}: effective min idle (${effMin}) cannot exceed effective max runners (${effMax}).`,
					built: undefined
				};
			}

			const builtRange: RunnerScheduleRange = {
				days: r.days,
				start: r.start,
				end: r.end
			};
			if (minParsed.value !== undefined) builtRange.min_idle_runners = minParsed.value;
			if (maxParsed.value !== undefined) builtRange.max_runners = maxParsed.value;
			if (enabledVal !== undefined) builtRange.enabled = enabledVal;
			builtRanges.push(builtRange);
		}

		return {
			error: '',
			built: {
				time_zone: tz,
				ranges: builtRanges
			}
		};
	}

	function syncSchedule() {
		const res = validateAndBuild();
		validationError = res.error;
		schedule = res.built;
	}

	// Re-validate whenever inputs or baseline limits change
	$: {
		isEnabled;
		timeZone;
		ranges;
		baselineMinIdle;
		baselineMaxRunners;
		syncSchedule();
	}
</script>

<div class="border-t border-gray-200 dark:border-gray-700 pt-4 space-y-4" data-testid="runner-schedule-editor">
	<div class="flex items-center justify-between">
		<div class="flex items-center">
			<input
				id="{idPrefix}-enable-schedule"
				type="checkbox"
				bind:checked={isEnabled}
				on:change={toggleSchedule}
				class="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 dark:border-gray-600 rounded"
			/>
			<label for="{idPrefix}-enable-schedule" class="ml-2 block text-sm font-medium text-gray-900 dark:text-white">
				Enable runner schedule
			</label>
		</div>
		<span class="text-xs text-gray-500 dark:text-gray-400">
			Override min idle, max runners, or enabled status on a weekly schedule
		</span>
	</div>

	{#if isEnabled}
		<div class="space-y-4 pl-1">
			<!-- Timezone selector -->
			<div class="max-w-sm">
				<label for="{idPrefix}-timezone" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
					Time Zone (IANA)
				</label>
				<select
					id="{idPrefix}-timezone"
					bind:value={timeZone}
					class="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-md shadow-sm text-sm focus:outline-none focus:ring-blue-500 focus:border-blue-500 bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
				>
					{#each timeZones as tz}
						<option value={tz}>{tz}</option>
					{/each}
				</select>
			</div>

			<!-- Ranges -->
			<div class="space-y-3">
				<div class="flex items-center justify-between">
					<span class="text-sm font-medium text-gray-700 dark:text-gray-300">
						Schedule Ranges ({ranges.length})
					</span>
					<button
						type="button"
						on:click={addRange}
						disabled={ranges.length >= 100}
						class="px-2.5 py-1 text-xs font-medium rounded-md text-blue-700 dark:text-blue-200 bg-blue-100 dark:bg-blue-900/60 hover:bg-blue-200 dark:hover:bg-blue-900 disabled:opacity-50 cursor-pointer"
					>
						+ Add Range
					</button>
				</div>

				{#each ranges as range, idx}
					<div class="p-4 rounded-md border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/60 space-y-3" data-testid="schedule-range-{idx}">
						<div class="flex items-center justify-between">
							<span class="text-xs font-semibold uppercase tracking-wider text-gray-500 dark:text-gray-400">
								Range {idx + 1}
								{#if range.start && range.end && range.start > range.end}
									<span class="ml-1.5 inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium bg-purple-100 dark:bg-purple-900 text-purple-800 dark:text-purple-200 normal-case">
										overnight
									</span>
								{/if}
							</span>
							<button
								type="button"
								on:click={() => removeRange(idx)}
								class="text-xs text-red-600 dark:text-red-400 hover:underline cursor-pointer"
							>
								Remove
							</button>
						</div>

						<!-- Days -->
						<div class="space-y-1.5">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<span class="text-xs font-medium text-gray-600 dark:text-gray-400">Days</span>
								<div class="flex items-center gap-2 text-xs">
									<button type="button" on:click={() => applyDayPreset(idx, 'weekdays')} class="text-blue-600 dark:text-blue-400 hover:underline cursor-pointer">Weekdays</button>
									<button type="button" on:click={() => applyDayPreset(idx, 'weekends')} class="text-blue-600 dark:text-blue-400 hover:underline cursor-pointer">Weekends</button>
									<button type="button" on:click={() => applyDayPreset(idx, 'everyday')} class="text-blue-600 dark:text-blue-400 hover:underline cursor-pointer">Every day</button>
								</div>
							</div>
							<div class="flex flex-wrap gap-1.5">
								{#each ALL_DAYS as day}
									{@const selected = range.days.includes(day.full)}
									<button
										type="button"
										aria-pressed={selected}
										on:click={() => toggleDay(idx, day.full)}
										class="px-2.5 py-1 text-xs font-medium rounded-md border transition-colors cursor-pointer {selected
											? 'bg-blue-600 text-white border-blue-600'
											: 'bg-white dark:bg-gray-700 text-gray-700 dark:text-gray-300 border-gray-300 dark:border-gray-600 hover:bg-gray-100 dark:hover:bg-gray-600'}"
									>
										{day.short}
									</button>
								{/each}
							</div>
						</div>

						<!-- Time & Overrides -->
						<div class="grid grid-cols-2 sm:grid-cols-5 gap-3">
							<div>
								<label for="{idPrefix}-start-{idx}" class="block text-xs font-medium text-gray-600 dark:text-gray-400 mb-1">
									Start (24h)
								</label>
								<input
									id="{idPrefix}-start-{idx}"
									type="time"
									bind:value={range.start}
									class="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
								/>
							</div>
							<div>
								<label for="{idPrefix}-end-{idx}" class="block text-xs font-medium text-gray-600 dark:text-gray-400 mb-1">
									End (24h)
								</label>
								<input
									id="{idPrefix}-end-{idx}"
									type="time"
									bind:value={range.end}
									class="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
								/>
							</div>
							<div>
								<label for="{idPrefix}-min-idle-{idx}" class="block text-xs font-medium text-gray-600 dark:text-gray-400 mb-1">
									Min Idle
								</label>
								<input
									id="{idPrefix}-min-idle-{idx}"
									type="number"
									min="0"
									placeholder="Inherit ({baselineMinIdle ?? 0})"
									bind:value={range.minIdleStr}
									class="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
								/>
							</div>
							<div>
								<label for="{idPrefix}-max-runners-{idx}" class="block text-xs font-medium text-gray-600 dark:text-gray-400 mb-1">
									Max Runners
								</label>
								<input
									id="{idPrefix}-max-runners-{idx}"
									type="number"
									min="1"
									placeholder="Inherit ({baselineMaxRunners ?? 10})"
									bind:value={range.maxRunnersStr}
									class="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
								/>
							</div>
							<div>
								<label for="{idPrefix}-enabled-{idx}" class="block text-xs font-medium text-gray-600 dark:text-gray-400 mb-1">
									Enabled
								</label>
								<select
									id="{idPrefix}-enabled-{idx}"
									bind:value={range.enabledMode}
									class="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
								>
									<option value="inherit">Inherit</option>
									<option value="true">Enabled</option>
									<option value="false">Disabled</option>
								</select>
							</div>
						</div>
					</div>
				{/each}
			</div>

			{#if validationError}
				<p class="text-xs text-red-600 dark:text-red-400" role="alert">
					{validationError}
				</p>
			{/if}
		</div>
	{/if}
</div>
