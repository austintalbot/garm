<script lang="ts">
	import { onMount } from 'svelte';
	import { garmApi, type UserRecord, type CreateUserRequest, type UpdateUserRequest } from '$lib/api/client.js';
	import { authStore } from '$lib/stores/auth.js';
	import PageHeader from '$lib/components/PageHeader.svelte';
	import Modal from '$lib/components/Modal.svelte';
	import DeleteModal from '$lib/components/DeleteModal.svelte';
	import Badge from '$lib/components/Badge.svelte';
	import Button from '$lib/components/Button.svelte';
	import { toastStore } from '$lib/stores/toast.js';
	import { extractAPIError } from '$lib/utils/apiError';

	let users: UserRecord[] = [];
	let loading = true;
	let error = '';
	let searchTerm = '';

	// Modals
	let showCreateModal = false;
	let showEditModal = false;
	let showDeleteModal = false;
	let selectedUser: UserRecord | null = null;
	let submitting = false;

	// Create form
	let createForm = {
		username: '',
		email: '',
		full_name: '',
		password: '',
		is_admin: false,
		enabled: true
	};

	// Edit form
	let editForm = {
		full_name: '',
		is_admin: false,
		enabled: true,
		password: ''
	};

	$: currentUsername = $authStore.user || '';

	$: filteredUsers = searchTerm.trim()
		? users.filter((u) => {
				const q = searchTerm.toLowerCase();
				return (
					u.username?.toLowerCase().includes(q) ||
					u.email?.toLowerCase().includes(q) ||
					u.full_name?.toLowerCase().includes(q)
				);
			})
		: users;

	function isCurrentUser(user: UserRecord): boolean {
		return currentUsername !== '' && (user.username === currentUsername || user.email === currentUsername);
	}

	async function loadUsers() {
		loading = true;
		error = '';
		try {
			users = await garmApi.listUsers();
		} catch (err) {
			error = extractAPIError(err);
		} finally {
			loading = false;
		}
	}

	function openCreateModal() {
		createForm = {
			username: '',
			email: '',
			full_name: '',
			password: '',
			is_admin: false,
			enabled: true
		};
		showCreateModal = true;
	}

	function openEditModal(user: UserRecord) {
		selectedUser = user;
		editForm = {
			full_name: user.full_name || '',
			is_admin: user.is_admin,
			enabled: user.enabled,
			password: ''
		};
		showEditModal = true;
	}

	function openDeleteModal(user: UserRecord) {
		selectedUser = user;
		showDeleteModal = true;
	}

	async function handleCreate() {
		if (!createForm.username.trim() || !createForm.email.trim() || !createForm.password) {
			toastStore.add({
				type: 'error',
				title: 'Missing fields',
				message: 'Username, email, and password are required.'
			});
			return;
		}
		submitting = true;
		try {
			const payload: CreateUserRequest = {
				username: createForm.username.trim(),
				email: createForm.email.trim(),
				full_name: createForm.full_name.trim(),
				password: createForm.password,
				is_admin: createForm.is_admin,
				enabled: createForm.enabled
			};
			await garmApi.createUser(payload);
			toastStore.add({
				type: 'success',
				title: 'User created',
				message: `Created user ${payload.username}.`
			});
			showCreateModal = false;
			await loadUsers();
		} catch (err) {
			toastStore.add({
				type: 'error',
				title: 'Failed to create user',
				message: extractAPIError(err)
			});
		} finally {
			submitting = false;
		}
	}

	async function handleEdit() {
		if (!selectedUser) return;
		submitting = true;
		try {
			const payload: UpdateUserRequest = {
				full_name: editForm.full_name.trim(),
				enabled: editForm.enabled,
				is_admin: editForm.is_admin
			};
			if (!selectedUser.is_external && editForm.password) {
				payload.password = editForm.password;
			}
			await garmApi.updateUser(selectedUser.id, payload);
			toastStore.add({
				type: 'success',
				title: 'User updated',
				message: `Updated ${selectedUser.username}.`
			});
			showEditModal = false;
			selectedUser = null;
			await loadUsers();
		} catch (err) {
			toastStore.add({
				type: 'error',
				title: 'Failed to update user',
				message: extractAPIError(err)
			});
		} finally {
			submitting = false;
		}
	}

	async function handleToggleEnabled(user: UserRecord) {
		try {
			await garmApi.updateUser(user.id, { enabled: !user.enabled });
			toastStore.add({
				type: 'success',
				title: user.enabled ? 'User disabled' : 'User enabled',
				message: `${user.username} has been ${user.enabled ? 'disabled' : 'enabled'}.`
			});
			await loadUsers();
		} catch (err) {
			toastStore.add({
				type: 'error',
				title: 'Failed to update user',
				message: extractAPIError(err)
			});
		}
	}

	async function handleDelete() {
		if (!selectedUser) return;
		try {
			await garmApi.deleteUser(selectedUser.id);
			toastStore.add({
				type: 'success',
				title: 'User deleted',
				message: `Deleted ${selectedUser.username}.`
			});
			showDeleteModal = false;
			selectedUser = null;
			await loadUsers();
		} catch (err) {
			toastStore.add({
				type: 'error',
				title: 'Failed to delete user',
				message: extractAPIError(err)
			});
		}
	}

	function formatDate(dateStr?: string): string {
		if (!dateStr) return '—';
		const d = new Date(dateStr);
		return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString();
	}

	onMount(() => {
		loadUsers();
	});
</script>

<svelte:head>
	<title>Users - GARM</title>
</svelte:head>

<PageHeader
	title="Users"
	description="Manage local accounts and view users provisioned via external identity providers (Microsoft Entra ID / SPIRE)."
	actionLabel="Create User"
	showAction={true}
	on:action={openCreateModal}
/>

<div class="bg-white dark:bg-gray-800 shadow rounded-lg overflow-hidden">
	<div class="p-4 border-b border-gray-200 dark:border-gray-700 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
		<div class="relative flex-1 max-w-md">
			<input
				type="text"
				bind:value={searchTerm}
				placeholder="Search users by username, email, or name..."
				class="block w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 px-3 py-2 text-sm text-gray-900 dark:text-white placeholder-gray-500 dark:placeholder-gray-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
			/>
		</div>
		<div class="text-sm text-gray-500 dark:text-gray-400">
			{filteredUsers.length} {filteredUsers.length === 1 ? 'user' : 'users'}
		</div>
	</div>

	{#if loading}
		<div class="p-8 text-center text-gray-500 dark:text-gray-400">Loading users...</div>
	{:else if error}
		<div class="p-6 text-center">
			<p class="text-red-600 dark:text-red-400 mb-3">{error}</p>
			<Button variant="secondary" size="sm" on:click={loadUsers}>Retry</Button>
		</div>
	{:else if filteredUsers.length === 0}
		<div class="p-8 text-center text-gray-500 dark:text-gray-400">No users found.</div>
	{:else}
		<div class="overflow-x-auto">
			<table class="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
				<thead class="bg-gray-50 dark:bg-gray-900/50">
					<tr>
						<th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">User</th>
						<th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Email</th>
						<th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Source</th>
						<th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Role</th>
						<th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Status</th>
						<th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Created</th>
						<th class="px-6 py-3 text-right text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Actions</th>
					</tr>
				</thead>
				<tbody class="bg-white dark:bg-gray-800 divide-y divide-gray-200 dark:divide-gray-700">
					{#each filteredUsers as user (user.id)}
						<tr class="hover:bg-gray-50 dark:hover:bg-gray-700/50">
							<td class="px-6 py-4 whitespace-nowrap">
								<div class="text-sm font-medium text-gray-900 dark:text-white flex items-center gap-2">
									<span>{user.username}</span>
									{#if isCurrentUser(user)}
										<Badge variant="info" text="You" />
									{/if}
								</div>
								{#if user.full_name}
									<div class="text-xs text-gray-500 dark:text-gray-400">{user.full_name}</div>
								{/if}
							</td>
							<td class="px-6 py-4 whitespace-nowrap text-sm text-gray-700 dark:text-gray-300">
								{user.email}
							</td>
							<td class="px-6 py-4 whitespace-nowrap">
								{#if user.is_external}
									<Badge variant="info" text="External (OIDC / SPIRE)" />
								{:else}
									<Badge variant="gray" text="Local" />
								{/if}
							</td>
							<td class="px-6 py-4 whitespace-nowrap">
								{#if user.is_admin}
									<Badge variant="success" text="Admin" />
								{:else}
									<Badge variant="gray" text="User" />
								{/if}
							</td>
							<td class="px-6 py-4 whitespace-nowrap">
								{#if user.enabled}
									<Badge variant="success" text="Enabled" />
								{:else}
									<Badge variant="error" text="Disabled" />
								{/if}
							</td>
							<td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500 dark:text-gray-400">
								{formatDate(user.created_at)}
							</td>
							<td class="px-6 py-4 whitespace-nowrap text-right text-sm font-medium space-x-2">
								<button
									type="button"
									on:click={() => openEditModal(user)}
									class="text-blue-600 hover:text-blue-900 dark:text-blue-400 dark:hover:text-blue-300"
								>
									Edit
								</button>
								{#if !isCurrentUser(user)}
									<button
										type="button"
										on:click={() => handleToggleEnabled(user)}
										class="text-amber-600 hover:text-amber-900 dark:text-amber-400 dark:hover:text-amber-300"
									>
										{user.enabled ? 'Disable' : 'Enable'}
									</button>
									<button
										type="button"
										on:click={() => openDeleteModal(user)}
										class="text-red-600 hover:text-red-900 dark:text-red-400 dark:hover:text-red-300"
									>
										Delete
									</button>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>

{#if showCreateModal}
	<Modal on:close={() => (showCreateModal = false)}>
		<div class="max-w-lg w-full p-6 space-y-4">
			<h3 class="text-lg font-medium text-gray-900 dark:text-white">Create Local User</h3>
			<form on:submit|preventDefault={handleCreate} class="space-y-4">
				<div>
					<label for="create-username" class="block text-sm font-medium text-gray-700 dark:text-gray-300">Username</label>
					<input
						id="create-username"
						type="text"
						required
						bind:value={createForm.username}
						placeholder="jdoe"
						class="mt-1 block w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 px-3 py-2 text-sm text-gray-900 dark:text-white"
					/>
					<p class="mt-1 text-xs text-gray-500 dark:text-gray-400">Alphanumeric characters only (max 64).</p>
				</div>
				<div>
					<label for="create-email" class="block text-sm font-medium text-gray-700 dark:text-gray-300">Email</label>
					<input
						id="create-email"
						type="email"
						required
						bind:value={createForm.email}
						placeholder="jdoe@example.com"
						class="mt-1 block w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 px-3 py-2 text-sm text-gray-900 dark:text-white"
					/>
				</div>
				<div>
					<label for="create-fullname" class="block text-sm font-medium text-gray-700 dark:text-gray-300">Full Name</label>
					<input
						id="create-fullname"
						type="text"
						bind:value={createForm.full_name}
						placeholder="Jane Doe"
						class="mt-1 block w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 px-3 py-2 text-sm text-gray-900 dark:text-white"
					/>
				</div>
				<div>
					<label for="create-password" class="block text-sm font-medium text-gray-700 dark:text-gray-300">Password</label>
					<input
						id="create-password"
						type="password"
						required
						bind:value={createForm.password}
						placeholder="Strong password"
						class="mt-1 block w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 px-3 py-2 text-sm text-gray-900 dark:text-white"
					/>
				</div>
				<div class="flex items-center gap-6">
					<label class="inline-flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
						<input type="checkbox" bind:checked={createForm.is_admin} class="rounded border-gray-300 dark:border-gray-600" />
						Admin privileges
					</label>
					<label class="inline-flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
						<input type="checkbox" bind:checked={createForm.enabled} class="rounded border-gray-300 dark:border-gray-600" />
						Enabled
					</label>
				</div>
				<div class="flex justify-end gap-2 pt-2">
					<Button type="button" variant="secondary" on:click={() => (showCreateModal = false)} disabled={submitting}>Cancel</Button>
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>Create User</Button>
				</div>
			</form>
		</div>
	</Modal>
{/if}

{#if showEditModal && selectedUser}
	<Modal on:close={() => (showEditModal = false)}>
		<div class="max-w-lg w-full p-6 space-y-4">
			<h3 class="text-lg font-medium text-gray-900 dark:text-white">Edit User: {selectedUser.username}</h3>
			{#if selectedUser.is_external}
				<p class="text-xs text-blue-700 dark:text-blue-300 bg-blue-50 dark:bg-blue-900/30 rounded p-2.5">
					This account is provisioned by an external identity provider. Admin status and display name will be re-synced from Entra/SPIRE claims on their next login. Disabling the user blocks login immediately.
				</p>
			{/if}
			<form on:submit|preventDefault={handleEdit} class="space-y-4">
				<div>
					<label for="edit-fullname" class="block text-sm font-medium text-gray-700 dark:text-gray-300">Full Name</label>
					<input
						id="edit-fullname"
						type="text"
						bind:value={editForm.full_name}
						class="mt-1 block w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 px-3 py-2 text-sm text-gray-900 dark:text-white"
					/>
				</div>
				{#if !selectedUser.is_external}
					<div>
						<label for="edit-password" class="block text-sm font-medium text-gray-700 dark:text-gray-300">New Password (optional)</label>
						<input
							id="edit-password"
							type="password"
							bind:value={editForm.password}
							placeholder="Leave blank to keep current password"
							class="mt-1 block w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 px-3 py-2 text-sm text-gray-900 dark:text-white"
						/>
					</div>
				{/if}
				<div class="flex items-center gap-6">
					<label class="inline-flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
						<input
							type="checkbox"
							bind:checked={editForm.is_admin}
							disabled={isCurrentUser(selectedUser)}
							class="rounded border-gray-300 dark:border-gray-600"
						/>
						Admin privileges
					</label>
					<label class="inline-flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
						<input
							type="checkbox"
							bind:checked={editForm.enabled}
							disabled={isCurrentUser(selectedUser)}
							class="rounded border-gray-300 dark:border-gray-600"
						/>
						Enabled
					</label>
				</div>
				<div class="flex justify-end gap-2 pt-2">
					<Button type="button" variant="secondary" on:click={() => (showEditModal = false)} disabled={submitting}>Cancel</Button>
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>Save Changes</Button>
				</div>
			</form>
		</div>
	</Modal>
{/if}

{#if showDeleteModal && selectedUser}
	<DeleteModal
		title="Delete User"
		message={`Are you sure you want to delete user "${selectedUser.username}" (${selectedUser.email})? This action cannot be undone.`}
		itemName={selectedUser.username}
		on:confirm={handleDelete}
		on:close={() => (showDeleteModal = false)}
	/>
{/if}
