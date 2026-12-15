<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { baudRates, type PortInfo, type SerialRequest } from './terminal';

  let { onOpen }: { onOpen: (request: SerialRequest) => void } = $props();
  let ports = $state<PortInfo[]>([]);
  let port = $state('');
  let rate = $state<number | 'custom'>(115200);
  let custom = $state<number | undefined>(115200);
  let dataBits = $state(8);
  let stopBits = $state(1);
  let parity = $state<'none' | 'odd' | 'even'>('none');
  let flowControl = $state<'none' | 'software' | 'hardware'>('none');
  let logPath = $state('');
  let hex = $state(false);
  let busy = $state(false);
  let failure = $state('');

  async function refresh() {
    if (!isTauri()) { failure = 'Open the desktop app to list serial ports.'; return; }
    busy = true;
    failure = '';
    try {
      ports = await invoke<PortInfo[]>('serial_ports');
      if (!port && ports.length) port = ports[0].path;
    } catch (error) { failure = String(error); }
    finally { busy = false; }
  }

  onMount(() => { if (isTauri()) void refresh(); });

  function connect(event: SubmitEvent) {
    event.preventDefault();
    onOpen({ settings: { port: port.trim(), baud: rate === 'custom' ? custom ?? 0 : rate,
      dataBits, parity, stopBits, flowControl }, logPath: logPath.trim() || null, hex });
  }
</script>

<form class="panel query" onsubmit={connect}>
  <fieldset class="query-fields">
    <label>Detected ports
      <select value={ports.some((p) => p.path === port) ? port : ''} onchange={(event) => { port = event.currentTarget.value; }}>
        <option value="" disabled>{ports.length ? 'Choose a detected port' : 'No ports detected'}</option>
        {#each ports as p (p.path)}
          <option value={p.path}>{p.path}{p.product ? ` · ${p.product}` : ''}{p.vid && p.pid ? ` (${p.vid}:${p.pid})` : ''}</option>
        {/each}
      </select>
    </label>
    <label>Device path <input bind:value={port} placeholder="/dev/ttyUSB0" spellcheck="false" autocomplete="off" required /></label>
    <p class="hint wide">Your user needs access to the device, usually through <code>uucp</code> (Arch) or <code>dialout</code> (Debian). Re-login after changing groups.</p>
    <label>Baud
      <select bind:value={rate}>
        {#each baudRates as baud}<option value={baud}>{baud}</option>{/each}
        <option value="custom">Custom</option>
      </select>
    </label>
    {#if rate === 'custom'}<label>Custom baud <input type="number" bind:value={custom} min="1" max="4294967295" required /></label>{/if}
    <label>Data bits
      <select bind:value={dataBits}>{#each [5, 6, 7, 8] as bits}<option value={bits}>{bits}</option>{/each}</select>
    </label>
    <label>Parity
      <select bind:value={parity}><option value="none">None</option><option value="odd">Odd</option><option value="even">Even</option></select>
    </label>
    <label>Stop bits
      <select bind:value={stopBits}><option value={1}>1</option><option value={2}>2</option></select>
    </label>
    <label>Flow control
      <select bind:value={flowControl}><option value="none">None</option><option value="software">Software (XON/XOFF)</option><option value="hardware">Hardware (RTS/CTS)</option></select>
    </label>
    <label class="wide">Log received bytes to a new file (optional)
      <input bind:value={logPath} placeholder="/home/me/serial-session.log" autocomplete="off" spellcheck="false" />
    </label>
    <label class="choice"><input type="checkbox" bind:checked={hex} /> Start in hex view</label>
  </fieldset>
  <div class="query-actions actions">
    <button type="button" class="secondary" disabled={busy} onclick={refresh}>{busy ? 'Refreshing…' : 'Refresh ports'}</button>
    <button type="submit" class="primary">Open serial tab</button>
  </div>
  {#if failure}<p class="error" role="alert">{failure}</p>{/if}
</form>

<style>.actions { gap: 8px; flex-wrap: wrap; }</style>
