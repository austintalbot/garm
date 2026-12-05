<script lang="ts">
	import type { RunnerSchedule, RunnerScheduleStatus } from '$lib/api/generated/api.js';
	import { formatDate } from '$lib/utils/common.js';

	export let schedule: RunnerSchedule;
	export let scheduleStatus: RunnerScheduleStatus | undefined = undefined;
	export let baselineMinIdle: number = 0;
	export let baselineMaxRunners: number = 0;
	export let baselineEnabled: boolean = false;

	const DAY_ORDER = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
	const DAY_SHORT: Record<string, string> = {
		Monday: 'Mon',
		Tuesday: 'Tue',
		Wednesday: 'Wed',
		Thursday: 'Thu',
		Friday: 'Fri',
		Saturday: 'Sat',
		Sunday: 'Sun'
	};

	function formatDays(days: string[] | undefined): string {
		if (!days || days.length === 0) return '—';
		const ordered = [...days].sort((a, b) => DAY_ORDER.indexOf(a) - DAY_ORDER.indexOf(b));
		const key = ordered.join(',');
		if (key === 'Monday,Tuesday,Wednesday,Thursday,Friday,Saturday,Sunday') return 'Every day';
		if (key === 'Monday,Tuesday,Wednesday,Thursday,Friday') return 'Weekdays';
		if (key === 'Saturday,Sunday') return 'Weekends';
		return ordered.map((d) => DAY_SHORT[d] || d).join(', ');
	}

	function isOvernight(start: string, end: string): boolean {
		return start > end;
	}
</script>

<div class="bg-white dark:bg-gray-800 shadow rounded-lg" data-testid="runner-schedule-card">
	<div class="px-4 py-5 sm:p-6">
		<div class="flex flex-wrap items-center justify-between gap-2 mb-4">
			<div class="flex items-center gap-2">
				<h2 class="text-lg font-medium text-gray-900 dark:text-white">Runner Schedule</h2>
				<span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200">
					{schedule.time_zone || 'UTC'}
				</span>
			</div>
			{#if scheduleStatus?.next_transition_time}
				<div class="text-xs text-gray-500 dark:text-gray-400">
					Next transition: <span class="font-medium text-gray-900 dark:text-white">{formatDate(scheduleStatus.next_transition_time)}</span>
				</div>
			{/if}
		</div>

		{#if scheduleStatus}
			<div class="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-5 p-3 rounded-md bg-gray-50 dark:bg-gray-700/50 border border-gray-200 dark:border-gray-700">
				<div>
					<dt class="text-xs font-medium text-gray-500 dark:text-gray-400">Effective Status</dt>
					<dd class="mt-1 flex items-center gap-2">
						<span class="inline-flex px-2 py-0.5 text-xs font-medium rounded-full {scheduleStatus.effective_enabled ? 'bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200' : 'bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200'}">
							{scheduleStatus.effective_enabled ? 'Enabled' : 'Disabled'}
						</span>
						{#if scheduleStatus.effective_enabled !== baselineEnabled}
							<span class="text-xs text-gray-500 dark:text-gray-400">
								(baseline: {baselineEnabled ? 'Enabled' : 'Disabled'})
							</span>
						{/if}
					</dd>
				</div>
				<div>
					<dt class="text-xs font-medium text-gray-500 dark:text-gray-400">Effective Min Idle Runners</dt>
					<dd class="mt-1 text-sm font-medium text-gray-900 dark:text-white">
						{scheduleStatus.effective_min_idle_runners}
						{#if scheduleStatus.effective_min_idle_runners !== baselineMinIdle}
							<span class="text-xs font-normal text-gray-500 dark:text-gray-400 ml-1">
								(baseline: {baselineMinIdle})
							</span>
						{/if}
					</dd>
				</div>
				<div>
					<dt class="text-xs font-medium text-gray-500 dark:text-gray-400">Effective Max Runners</dt>
					<dd class="mt-1 text-sm font-medium text-gray-900 dark:text-white">
						{scheduleStatus.effective_max_runners}
						{#if scheduleStatus.effective_max_runners !== baselineMaxRunners}
							<span class="text-xs font-normal text-gray-500 dark:text-gray-400 ml-1">
								(baseline: {baselineMaxRunners})
							</span>
						{/if}
					</dd>
				</div>
			</div>
		{/if}

		{#if schedule.ranges && schedule.ranges.length > 0}
			<div class="overflow-x-auto">
				<table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700 text-sm">
					<thead>
						<tr class="text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">
							<th class="py-2 pr-4">Days</th>
							<th class="py-2 pr-4">Time Window</th>
							<th class="py-2 pr-4">Min Idle</th>
							<th class="py-2 pr-4">Max Runners</th>
							<th class="py-2">Enabled</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-gray-200 dark:divide-gray-700">
						{#each schedule.ranges as range}
							<tr>
								<td class="py-2.5 pr-4 text-gray-900 dark:text-white font-medium whitespace-nowrap">
									{formatDays(range.days)}
								</td>
								<td class="py-2.5 pr-4 text-gray-900 dark:text-white whitespace-nowrap font-mono text-xs">
									{range.start} – {range.end}
									{#if isOvernight(range.start, range.end)}
										<span class="ml-1.5 inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-sans font-medium bg-purple-100 dark:bg-purple-900 text-purple-800 dark:text-purple-200">
											overnight
										</span>
									{/if}
								</td>
								<td class="py-2.5 pr-4 text-gray-900 dark:text-white">
									{range.min_idle_runners !== undefined ? range.min_idle_runners : '—'}
								</td>
								<td class="py-2.5 pr-4 text-gray-900 dark:text-white">
									{range.max_runners !== undefined ? range.max_runners : '—'}
								</td>
								<td class="py-2.5">
									{#if range.enabled !== undefined}
										<span class="inline-flex px-2 py-0.5 text-xs font-medium rounded-full {range.enabled ? 'bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200' : 'bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200'}">
											{range.enabled ? 'Enabled' : 'Disabled'}
										</span>
									{:else}
										<span class="text-gray-400 dark:text-gray-500">—</span>
									{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</div>
</div>
