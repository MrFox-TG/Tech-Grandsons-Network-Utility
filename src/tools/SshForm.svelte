<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import type { HostPrefill } from '../lib/navigation.svelte';
  import type { AuthMethod, Endpoint, Profile, SshRequest } from './terminal';

  let { onOpen, prefill }: { onOpen: (request: SshRequest) => void; prefill: HostPrefill | null } = $props();
  let host = $state('');
  let port = $state<number | undefined>(22);
  let user = $state('');
  let method = $state<AuthMethod>('password');
  let keyPath = $state('');
  let secret = $state('');
  let logPath = $state('');
  let profiles = $state<Profile[]>([]);
  let name = $state('');
  let remember = $state(false);
  let failure = $state('');
  let status = $state('');
  let busy = $state(false);

  const matchingProfile = $derived(profiles.find((p) => p.name === name && p.host === host.trim()
    && p.user === user.trim() && p.port === port && p.authMethod === method
    && p.keyPath === (method === 'key' ? keyPath.trim() : null)));
  const useRemembered = $derived(remember && matchingProfile?.remember === true && !secret);

  $effect(() => {
    if (prefill?.action !== 'ssh') return;
    host = prefill.host;
    port = 22;
    name = '';
    remember = false;
    secret = '';
    failure = '';
    status = '';
  });

  onMount(() => {
    if (isTauri()) {
      busy = true;
      invoke<Profile[]>('ssh_profiles_list').then((result) => { profiles = result; })
        .catch((error) => { failure = String(error); }).finally(() => { busy = false; });
    }
  });

  function endpoint(): Endpoint {
    return { host: host.trim(), port: port ?? 0, user: user.trim(), authMethod: method,
      keyPath: method === 'key' ? keyPath.trim() : null };
  }

  function loadProfile(key: string) {
    const profile = profiles.find((p) => p.name === key);
    if (!profile) return;
    ({ name, host, port, user } = profile);
    method = profile.authMethod;
    keyPath = profile.keyPath ?? '';
    remember = profile.remember ?? false;
    secret = '';
    failure = '';
    status = '';
  }

  function connect(event: SubmitEvent) {
    event.preventDefault();
    failure = '';
    onOpen({ endpoint: endpoint(), secret: method === 'agent' ? null : (secret || null),
      savedProfile: useRemembered ? name : null, logPath: logPath.trim() || null });
    secret = '';
  }

  async function save() {
    if (!isTauri()) { failure = 'Open the desktop app to save SSH profiles.'; return; }
    if (busy) return;
    busy = true;
    failure = '';
    status = '';
    const profile = { ...endpoint(), name, remember: method !== 'agent' && remember };
    try {
      profiles = await invoke<Profile[]>('ssh_profile_save', { request: { profile, secret: profile.remember ? secret || null : null } });
      if (profile.remember) secret = '';
      status = 'SSH profile saved.';
    } catch (error) { failure = String(error); }
    finally { busy = false; }
  }

  async function remove() {
    if (!isTauri() || busy || !profiles.some((p) => p.name === name)) return;
    if (!window.confirm(`Delete SSH profile “${name}” and its remembered credential?`)) return;
    busy = true;
    failure = '';
    status = '';
    try {
      profiles = await invoke<Profile[]>('ssh_profile_remove', { name });
      name = '';
      remember = false;
      status = 'SSH profile deleted.';
    } catch (error) { failure = String(error); }
    finally { busy = false; }
  }
</script>

<form class="panel query" onsubmit={connect}>
  <fieldset class="query-fields" disabled={busy}>
    <label class="wide">Saved SSH profile
      <select value={profiles.some((p) => p.name === name) ? name : ''} onchange={(event) => loadProfile(event.currentTarget.value)}>
        <option value="" disabled>Choose a saved profile</option>
        {#each profiles as profile (profile.name)}<option value={profile.name}>{profile.name}</option>{/each}
      </select>
    </label>
    <label>Host <input bind:value={host} autocomplete="off" spellcheck="false" placeholder="router.example or 2001:db8::1" required maxlength="253" /></label>
    <label>Port <input type="number" bind:value={port} required min="1" max="65535" /></label>
    <label>User <input bind:value={user} autocomplete="username" spellcheck="false" required /></label>
    <label>Authentication
      <select bind:value={method} onchange={() => { secret = ''; remember = false; }}>
        <option value="password">Password</option><option value="key">Private key</option><option value="agent">SSH agent</option>
      </select>
    </label>
    {#if method === 'key'}
      <label>OpenSSH private key <input bind:value={keyPath} placeholder="~/.ssh/id_ed25519" required autocomplete="off" spellcheck="false" /></label>
    {/if}
    {#if method !== 'agent'}
      <label>{method === 'key' ? 'Passphrase (if encrypted)' : 'Password'}
        <input type="password" bind:value={secret} autocomplete="off" required={method === 'password' && !useRemembered}
          placeholder={useRemembered ? 'Using remembered credential' : undefined} />
      </label>
    {:else}
      <p class="hint wide">Uses the desktop app’s <code>SSH_AUTH_SOCK</code>. Agent forwarding is not enabled.</p>
    {/if}
    <label class="wide">Log received bytes to a new file (optional)
      <input bind:value={logPath} placeholder="/home/me/ssh-session.log" autocomplete="off" spellcheck="false" />
    </label>
    <label>Profile name <input bind:value={name} maxlength="120" autocomplete="off" /></label>
    {#if method !== 'agent'}
      <label class="choice remember"><input type="checkbox" bind:checked={remember} /> Remember credential in Secret Service when saving</label>
    {/if}
  </fieldset>
  <div class="query-actions actions">
    <button type="button" class="secondary" onclick={save} disabled={busy || !name}>Save profile</button>
    <button type="button" class="secondary" onclick={remove} disabled={busy || !profiles.some((p) => p.name === name)}>Delete profile</button>
    <button type="submit" class="primary" disabled={busy}>Open SSH tab</button>
  </div>
  {#if failure}<p class="error" role="alert">{failure}</p>{/if}
  {#if status}<p class="hint" role="status">{status}</p>{/if}
</form>

<style>
  .remember { align-self: end; min-height: 40px; }
  .actions { gap: 8px; flex-wrap: wrap; }
</style>
