<script lang="ts">
  import { onMount } from 'svelte';
  import { getVersion } from '@tauri-apps/api/app';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { openUrl } from '@tauri-apps/plugin-opener';
  import { relaunch } from '@tauri-apps/plugin-process';
  import { check, type Update } from '@tauri-apps/plugin-updater';

  const releasesUrl = 'https://github.com/MrFox-TG/Tech-Grandsons-Network-Toolkit/releases';
  const preferenceKey = 'updates.startup-enabled';
  const lastCheckKey = 'updates.last-check';
  const day = 24 * 60 * 60 * 1000;
  const bytes = new Intl.NumberFormat();

  let version = $state('');
  let appImage = $state<boolean | undefined>(undefined);
  let autoCheck = $state(true);
  let pending = $state.raw<Update | null>(null);
  let phase = $state<'idle' | 'checking' | 'downloading' | 'installing' | 'restarting' | 'restart-needed'>('idle');
  let downloaded = $state(0);
  let total = $state<number | undefined>(undefined);
  let message = $state('');

  onMount(() => {
    if (!isTauri()) return;
    getVersion().then((value) => { version = value; }).catch(() => {});
    invoke<boolean>('is_appimage').then((value) => {
      appImage = value;
      if (!value) return;
      try {
        autoCheck = localStorage.getItem(preferenceKey) !== 'false';
        const lastCheck = Number(localStorage.getItem(lastCheckKey));
        if (autoCheck && Date.now() - lastCheck >= day) void checkForUpdates(true);
      } catch {
        // If storage is unavailable, manual checks still work.
      }
    }).catch(() => { message = 'Could not determine whether in-app updates are supported.'; });
  });

  function setAutoCheck(event: Event & { currentTarget: HTMLInputElement }) {
    autoCheck = event.currentTarget.checked;
    try {
      localStorage.setItem(preferenceKey, String(autoCheck));
    } catch {
      message = 'Could not save the startup update preference.';
    }
  }

  async function checkForUpdates(quiet: boolean) {
    if (!appImage || phase !== 'idle') return;
    try {
      localStorage.setItem(lastCheckKey, String(Date.now()));
    } catch {
      if (quiet) return;
    }
    phase = 'checking';
    message = '';
    try {
      const previous = pending;
      pending = null;
      await previous?.close().catch(() => {});
      pending = await check({ timeout: 15_000 });
      if (!pending && !quiet) message = 'You’re up to date.';
    } catch {
      if (!quiet) message = 'Could not check for updates. Check your connection and try again.';
    } finally {
      phase = 'idle';
    }
  }

  async function restart() {
    phase = 'restarting';
    message = 'Update installed. Restarting…';
    try {
      await relaunch();
    } catch {
      phase = 'restart-needed';
      message = 'Update installed. Close and reopen TG Network Toolkit to finish.';
    }
  }

  async function install() {
    if (!appImage || phase !== 'idle' || !pending) return;
    phase = 'downloading';
    message = '';
    downloaded = 0;
    total = undefined;
    try {
      await pending.downloadAndInstall((event) => {
        // Native invocation may resolve before the last channel events arrive.
        if (phase !== 'downloading') return;
        if (event.event === 'Started') total = event.data.contentLength;
        if (event.event === 'Progress') downloaded += event.data.chunkLength;
        if (event.event === 'Finished') phase = 'installing';
      });
    } catch {
      phase = 'idle';
      message = 'Could not install the update. Check your connection and make sure the AppImage is writable.';
      return;
    }
    void restart();
  }

  function openReleases(event: MouseEvent) {
    event.preventDefault();
    openUrl(releasesUrl).catch(() => { message = 'Could not open the releases page in your browser.'; });
  }
</script>

<footer>
  <span>Linux / Beta</span>{#if version}<code>v{version}</code>{/if}
  {#if appImage !== undefined || message}
    <section class="updates" aria-label="Software updates">
      {#if appImage}
        <button class="secondary" type="button" onclick={() => checkForUpdates(false)} disabled={phase !== 'idle'}>
          {phase === 'checking' ? 'Checking for updates…' : 'Check for updates'}
        </button>
        <label><input type="checkbox" checked={autoCheck} onchange={setAutoCheck} /> Check on startup</label>
        {#if pending}
          <div class="update-banner">
            <p role="status"><strong>Update available: v{pending.version}</strong></p>
            {#if pending.body}
              <details><summary>Release notes</summary><p class="notes">{pending.body}</p></details>
            {/if}
            {#if phase === 'idle'}
              <button class="primary" type="button" onclick={install}>Download and install</button>
            {:else if phase === 'downloading' || phase === 'installing'}
              <progress aria-label="Update download" value={total ? downloaded : undefined} max={total || 1}></progress>
              <p>{bytes.format(downloaded)}{total ? ` / ${bytes.format(total)}` : ''} bytes{phase === 'installing' ? ' · Installing…' : ''}</p>
            {:else if phase === 'restart-needed'}
              <button class="secondary" type="button" onclick={restart}>Restart to finish</button>
            {/if}
          </div>
        {/if}
      {:else if appImage === false}
        <p>Installed from a package — update with your package manager or <a href={releasesUrl} onclick={openReleases}>download the AppImage</a>.</p>
      {/if}
      <p role="status">{message}</p>
    </section>
  {/if}
</footer>

<style>
  .updates { width: 100%; display: grid; gap: 8px; }
  .updates button { width: 100%; padding-inline: 6px; }
  .updates a { color: var(--accent); }
  label { display: flex; align-items: center; gap: 4px; }
  input, progress { accent-color: var(--accent); }
  progress { width: 100%; }
  .update-banner { display: grid; gap: 6px; padding: 8px; border: 1px solid var(--accent); border-radius: 6px; }
  .notes { max-height: 10rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
  summary { cursor: pointer; }
  p:empty { display: none; }
</style>
