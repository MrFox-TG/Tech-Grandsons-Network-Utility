<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { navigation } from '../lib/navigation.svelte';
  import ScanProgress from './ScanProgress.svelte';
  import { Scan } from './scan.svelte';
  import type { PortPreset, PortResult, PortStatus } from './scans';
  import './scans.css';

  const scan = new Scan<PortResult>();
  onDestroy(() => scan.dispose());
  const statusLabels: Record<PortStatus, string> = {
    open: 'Open', closed: 'Closed', timedOut: 'Timed out', error: 'Error',
  };
  const pageSize = 100;
  let host = $state('');
  let preset = $state<PortPreset>('common');
  let ports = $state('22,80,443,8000-8100');
  let concurrency = $state(64);
  let timeoutMs = $state(500);
  let grabBanner = $state(false);
  let openOnly = $state(false);
  let page = $state(0);
  let results = $derived(scan.rows.filter((row) => !openOnly || row.status === 'open').sort((a, b) => a.port - b.port));
  let visible = $derived(results.slice(page * pageSize, (page + 1) * pageSize));

  onMount(() => {
    const prefill = navigation.prefill;
    if (prefill?.action === 'ports') host = prefill.host;
  });

  function start(event: SubmitEvent) {
    event.preventDefault();
    if (scan.busy) return;
    page = 0;
    void scan.start('scan_tcp_ports', {
      host, ports: preset === 'custom' ? { kind: preset, text: ports } : { kind: preset },
      concurrency, timeoutMs, grabBanner,
    });
  }
</script>

<header class="page-heading">
  <p class="eyebrow">NETWORK TOOLS</p><h1>Port scanner</h1>
  <p>Check TCP ports on a host you own or are authorized to test.</p>
</header>

<form class="panel query" onsubmit={start}>
  <fieldset class="query-fields" disabled={scan.busy}>
    <label class="wide" for="port-host">Hostname or IP address
      <input id="port-host" bind:value={host} placeholder="127.0.0.1 or host.example" required maxlength="253"
        spellcheck="false" autocomplete="off" aria-describedby="port-host-help" />
    </label>
    <p id="port-host-help" class="hint wide">A hostname scans the first address returned by the system resolver. Enter an IP to select a different address.</p>
    <label for="port-preset">Ports
      <select id="port-preset" bind:value={preset}>
        <option value="common">Common TCP ports</option>
        <option value="wellKnown">Well-known (1–1023)</option>
        <option value="custom">Custom list or ranges</option>
      </select>
    </label>
    {#if preset === 'custom'}
      <label for="port-list">Comma-separated list or ranges
        <input id="port-list" bind:value={ports} placeholder="22,80,443,8000-8100" required maxlength="16384" spellcheck="false" />
      </label>
    {/if}
    <label for="port-concurrency">Concurrent connections
      <input id="port-concurrency" type="number" bind:value={concurrency} min="1" max="128" required />
    </label>
    <label for="port-timeout">Connect timeout (ms)
      <input id="port-timeout" type="number" bind:value={timeoutMs} min="50" max="10000" required />
    </label>
    <div class="wide choices">
      <label class="choice"><input type="checkbox" bind:checked={grabBanner} /> Read passive banners</label>
    </div>
    <p class="hint wide">Banner capture reads up to 256 bytes for up to 250 ms. It does not send application data.</p>
  </fieldset>
  <div class="query-actions scan-actions">
    {#if scan.busy}<button class="secondary" type="button" onclick={() => scan.cancel()} disabled={scan.cancelling}>Cancel</button>{/if}
    <button class="primary" type="submit" disabled={scan.busy}>{scan.busy ? 'Scanning…' : 'Scan ports'}</button>
  </div>
</form>

<section class="panel results scan-results" aria-labelledby="port-results">
  <div class="results-heading">
    <div><h2 id="port-results">Results</h2>{#if scan.target}<p class="hint">Target: <code>{scan.target}</code></p>{/if}</div>
    <label class="choice"><input type="checkbox" bind:checked={openOnly} onchange={() => { page = 0; }} /> Open ports only</label>
  </div>
  <ScanProgress busy={scan.busy} cancelling={scan.cancelling} cancelled={scan.cancelled} done={scan.rows.length} total={scan.total} items="ports" />
  {#if scan.failure}<p class="notice error" role="alert">{scan.failure}</p>{/if}
  {#if visible.length}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex (keyboard users must be able to scroll wide results) -->
    <div class="table-scroll" role="region" aria-label="TCP port results" tabindex="0">
      <table>
        <thead><tr><th scope="col">Port</th><th scope="col">Status</th><th scope="col">Service hint</th><th scope="col">Time (ms)</th><th scope="col">Banner / error</th></tr></thead>
        <tbody>{#each visible as row (row.port)}
          <tr><td>{row.port}</td><td>{statusLabels[row.status]}</td><td>{row.service ?? '—'}</td><td>{row.latencyMs}</td><td>{row.banner ?? row.error ?? '—'}</td></tr>
        {/each}</tbody>
      </table>
    </div>
    {#if results.length > pageSize}
      <div class="scan-pagination">
        <span class="hint">Showing {page * pageSize + 1}–{Math.min((page + 1) * pageSize, results.length)} of {results.length}</span>
        <div class="scan-actions">
          <button type="button" class="secondary" disabled={page === 0} onclick={() => { page--; }}>Previous</button>
          <button type="button" class="secondary" disabled={(page + 1) * pageSize >= results.length} onclick={() => { page++; }}>Next</button>
        </div>
      </div>
    {/if}
  {:else if scan.rows.length}
    <p class="notice">No open ports {scan.busy ? 'yet.' : 'found.'}</p>
  {:else if !scan.busy && !scan.cancelled && !scan.failure && !scan.total}
    <p class="notice">Run a scan to see TCP results here.</p>
  {/if}
</section>
