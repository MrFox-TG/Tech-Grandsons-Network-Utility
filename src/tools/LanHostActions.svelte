<script lang="ts">
  import { tick } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { writeText } from '@tauri-apps/plugin-clipboard-manager';
  import { navigation } from '../lib/navigation.svelte';
  import type { LanResult } from './scans';

  let { row, sending, scanBusy, onWake, onRescan, onMessage }: {
    row: LanResult; sending: boolean; scanBusy: boolean;
    onWake: (mac: string) => void; onRescan: (ip: string) => void;
    onMessage: (text: string, failed?: boolean) => void;
  } = $props();

  type Destination = 'http' | 'https' | 'web8006' | 'web8080' | 'web8443' | 'smb';
  let trigger: HTMLButtonElement;
  let popup = $state<HTMLDivElement>();
  let open = $state(false);
  let left = $state(0);
  let top = $state(0);
  let maxHeight = $state(0);
  const menuId = $derived(`host-actions-${row.ip}`);
  const webExtras = [[8006, 'web8006', 'HTTPS'], [8080, 'web8080', 'HTTP'], [8443, 'web8443', 'HTTPS']] as const;
  const hasPort = (port: number) => row.openPorts?.includes(port) ?? false;

  function close(restoreFocus = false) {
    if (!open) return;
    open = false;
    if (restoreFocus) trigger.focus({ preventScroll: true });
  }

  function items() {
    return Array.from(popup?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? []);
  }

  async function toggle(last = false) {
    if (open) { close(true); return; }
    const rect = trigger.getBoundingClientRect();
    const above = rect.top - 12;
    const below = innerHeight - rect.bottom - 12;
    const opensAbove = below < 440 && above > below;
    maxHeight = Math.max(80, opensAbove ? above : below);
    left = Math.max(8, Math.min(rect.right - 224, innerWidth - 232));
    open = true;
    await tick();
    if (!open || !popup) return;
    top = opensAbove ? Math.max(8, rect.top - popup.offsetHeight - 4) : rect.bottom + 4;
    const choices = items();
    (last ? choices.at(-1) : choices[0])?.focus();
  }

  function triggerKey(event: KeyboardEvent) {
    if (!open && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
      event.preventDefault();
      void toggle(event.key === 'ArrowUp');
    }
  }

  function run(action: () => void) {
    close(true);
    action();
  }

  async function copy(label: string, value: string | null) {
    if (value === null) return;
    try { await writeText(value); onMessage(`${label} copied.`); }
    catch (error) { onMessage(`Could not copy ${label}: ${String(error)}`, true); }
  }

  async function openService(destination: Destination) {
    try { await invoke('open_lan_service', { ip: row.ip, destination }); }
    catch (error) { onMessage(`Could not open ${row.ip}: ${String(error)}`, true); }
  }

  function handleKey(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      close(true);
    } else if (event.key === 'Tab') {
      // Start normal tab traversal at the trigger, not inside the closing menu.
      close(true);
    } else if (popup?.contains(event.target as Node) && ['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
      event.preventDefault();
      const choices = items();
      const index = choices.indexOf(document.activeElement as HTMLButtonElement);
      const next = event.key === 'Home' ? 0 : event.key === 'End' ? choices.length - 1
        : (index + (event.key === 'ArrowDown' ? 1 : -1) + choices.length) % choices.length;
      choices[next]?.focus();
    }
  }

  $effect(() => {
    if (!open) return;
    const outside = (event: Event) => {
      if (event.target instanceof Node && !popup?.contains(event.target) && !trigger.contains(event.target)) close();
    };
    const resize = () => close(popup?.contains(document.activeElement) ?? false);
    const scroll = (event: Event) => { if (event.target !== popup) resize(); };
    window.addEventListener('pointerdown', outside);
    window.addEventListener('focusin', outside);
    window.addEventListener('scroll', scroll, true);
    window.addEventListener('resize', resize);
    window.addEventListener('keydown', handleKey);
    return () => {
      window.removeEventListener('pointerdown', outside);
      window.removeEventListener('focusin', outside);
      window.removeEventListener('scroll', scroll, true);
      window.removeEventListener('resize', resize);
      window.removeEventListener('keydown', handleKey);
    };
  });
</script>

<button type="button" class="secondary" aria-label={`Actions for ${row.ip}`} aria-expanded={open}
  aria-haspopup="menu" aria-controls={open ? menuId : undefined} bind:this={trigger}
  onclick={() => void toggle()} onkeydown={triggerKey}>Actions <span aria-hidden="true">⋯</span></button>
{#if open}
  <div class="host-actions" id={menuId} role="menu" aria-label={`Actions for ${row.ip}`} bind:this={popup}
    style:left={`${left}px`} style:top={`${top}px`} style:max-height={`${maxHeight}px`}>
    <button role="menuitem" tabindex="-1" type="button" onclick={() => run(() => void copy('IP', row.ip))}>Copy IP</button>
    <button role="menuitem" tabindex="-1" type="button" disabled={!row.mac} onclick={() => run(() => void copy('MAC', row.mac))}>Copy MAC</button>
    <button role="menuitem" tabindex="-1" type="button" disabled={!row.hostname} onclick={() => run(() => void copy('Hostname', row.hostname))}>Copy hostname</button>
    <button role="menuitem" tabindex="-1" type="button" onclick={() => run(() => navigation.openHost('ping', row.ip))}>Ping</button>
    <button role="menuitem" tabindex="-1" type="button" onclick={() => run(() => navigation.openHost('trace', row.ip))}>Traceroute</button>
    <button role="menuitem" tabindex="-1" type="button" onclick={() => run(() => navigation.openHost('ports', row.ip))}>Port scan</button>
    <button role="menuitem" tabindex="-1" type="button" onclick={() => run(() => navigation.openHost('reverseDns', row.ip))}>DNS reverse lookup</button>
    <button role="menuitem" tabindex="-1" type="button" onclick={() => run(() => navigation.openHost('ssh', row.ip))}>
      SSH to host{#if !hasPort(22)} <small>Port 22 not confirmed</small>{/if}
    </button>
    <button role="menuitem" tabindex="-1" type="button" disabled={!hasPort(80)} onclick={() => run(() => void openService('http'))}>Open HTTP in browser</button>
    <button role="menuitem" tabindex="-1" type="button" disabled={!hasPort(443)} onclick={() => run(() => void openService('https'))}>Open HTTPS in browser</button>
    {#each webExtras as [port, destination, scheme] (port)}
      {#if hasPort(port)}<button role="menuitem" tabindex="-1" type="button" onclick={() => run(() => void openService(destination))}>Open {scheme} :{port}</button>{/if}
    {/each}
    <button role="menuitem" tabindex="-1" type="button" disabled={!hasPort(445) && !hasPort(139)} onclick={() => run(() => void openService('smb'))}>Open SMB shares</button>
    <button role="menuitem" tabindex="-1" type="button" disabled={!row.mac || sending} onclick={() => run(() => { if (row.mac) onWake(row.mac); })}>Wake-on-LAN</button>
    <button role="menuitem" tabindex="-1" type="button" disabled={scanBusy} onclick={() => run(() => onRescan(row.ip))}>Rescan this host</button>
  </div>
{/if}

<style>
  .host-actions { position: fixed; z-index: 5; display: grid; width: min(224px, calc(100vw - 16px));
    overflow-y: auto; padding: 4px; border: 1px solid var(--line); border-radius: 8px;
    background: var(--panel); box-shadow: 0 8px 24px #0006; }
  .host-actions button { display: grid; gap: 2px; text-align: left; padding: 6px 10px; color: inherit;
    border: 0; background: transparent; border-radius: 4px; white-space: normal; }
  .host-actions button:enabled:hover, .host-actions button:focus-visible { background: var(--field); color: var(--accent); }
  small { color: var(--muted); }
</style>
