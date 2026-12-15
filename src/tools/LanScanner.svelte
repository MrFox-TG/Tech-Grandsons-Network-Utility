<script lang="ts">
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { onDestroy } from 'svelte';
  import ScanProgress from './ScanProgress.svelte';
  import { Scan } from './scan.svelte';
  import { ipSortKey, lanCsv, type LanResult } from './scans';
  import './scans.css';

  const scan = new Scan<LanResult>();
  onDestroy(() => scan.dispose());
  const columns = [
    ['ip', 'IP'], ['status', 'Status'], ['latencyMs', 'Time (ms)'], ['hostname', 'Hostname'],
    ['mac', 'MAC'], ['vendor', 'Vendor'], ['openPorts', 'Open ports'],
  ] as const;
  type Column = typeof columns[number][0];
  const pageSize = 100;
  let target = $state('');
  let concurrency = $state(32);
  let timeoutMs = $state(500);
  let reverseDns = $state(true);
  let showOpenPorts = $state(true);
  let sort = $state<Column>('ip');
  let descending = $state(false);
  let page = $state(0);
  let mac = $state('');
  let sending = $state(false);
  let wakeStatus = $state('');
  let wakeFailure = $state('');
  let saving = $state(false);
  let exportStatus = $state('');
  let exportFailure = $state('');
  let results = $derived(scan.rows.map((row) => ({ row, ipKey: ipSortKey(row.ip) })).sort((a, b) => {
    function value(item: typeof a): number | string | null {
      if (sort === 'ip') return item.ipKey;
      if (sort === 'openPorts') return item.row.openPorts?.length ?? null;
      return item.row[sort];
    }
    const left = value(a);
    const right = value(b);
    if (left === null && right !== null) return 1;
    if (right === null && left !== null) return -1;
    const cmp = left === null || right === null ? 0 : left < right ? -1 : left > right ? 1 : 0;
    return (descending ? -cmp : cmp) || a.ipKey.localeCompare(b.ipKey);
  }).map(({ row }) => row));
  let visible = $derived(results.slice(page * pageSize, (page + 1) * pageSize));

  function start(event: SubmitEvent) {
    event.preventDefault();
    if (scan.busy) return;
    page = 0;
    exportFailure = '';
    exportStatus = '';
    void scan.start('scan_lan', { target, concurrency, timeoutMs, reverseDns, showOpenPorts });
  }

  function sortBy(column: Column) {
    descending = sort === column ? !descending : false;
    sort = column;
    page = 0;
  }

  async function wake(address: string) {
    if (sending) return;
    wakeFailure = '';
    wakeStatus = '';
    if (!isTauri()) { wakeFailure = 'Open the desktop app to send a magic packet.'; return; }
    sending = true;
    try {
      await invoke('wake_on_lan', { mac: address });
      wakeStatus = `Sent one magic packet for ${address.trim()}. Delivery is not confirmed.`;
    } catch (error) {
      wakeFailure = String(error);
    } finally { sending = false; }
  }

  function submitWake(event: SubmitEvent) {
    event.preventDefault();
    void wake(mac);
  }

  async function save(format: 'csv' | 'json') {
    if (saving || scan.busy || !results.length) return;
    saving = true;
    exportFailure = '';
    exportStatus = '';
    try {
      const contents = format === 'json' ? JSON.stringify(results, null, 2) + '\n' : lanCsv(results);
      const saved = await invoke<boolean>('export_lan_scan', { format, contents });
      if (saved) exportStatus = `Saved ${format.toUpperCase()} export.`;
    } catch (error) {
      exportFailure = `Could not export results: ${String(error)}`;
    } finally { saving = false; }
  }
</script>

<header class="page-heading">
  <p class="eyebrow">NETWORK TOOLS</p><h1>LAN scanner</h1>
  <p>Discover devices on a network you own or are authorized to test.</p>
</header>

<form class="panel query" onsubmit={start}>
  <fieldset class="query-fields" disabled={scan.busy || saving}>
    <label class="wide" for="lan-target">CIDR, inclusive range, or single IP address
      <input id="lan-target" bind:value={target} placeholder="192.168.1.0/24 or 192.168.1.2-192.168.1.30"
        required maxlength="128" spellcheck="false" autocomplete="off" aria-describedby="lan-target-help" />
    </label>
    <p id="lan-target-help" class="hint wide">Up to 4,096 addresses. IPv4 and IPv6 are supported; MAC and vendor data come from the local IPv4 ARP cache.</p>
    <label for="lan-concurrency">Concurrent hosts
      <input id="lan-concurrency" type="number" bind:value={concurrency} min="1" max="64" required />
    </label>
    <label for="lan-timeout">Timeout per probe (ms)
      <input id="lan-timeout" type="number" bind:value={timeoutMs} min="50" max="10000" required />
    </label>
    <div class="wide choices">
      <label class="choice"><input type="checkbox" bind:checked={reverseDns} /> Reverse DNS</label>
      <label class="choice"><input type="checkbox" bind:checked={showOpenPorts} /> Report open probe ports</label>
    </div>
    <p class="hint wide">Probes TCP ports 22, 80, 139, 443, 445 and 3389, plus ICMP where Linux permits. No response does not mean the host is offline.</p>
  </fieldset>
  <div class="query-actions scan-actions">
    {#if scan.busy}<button class="secondary" type="button" onclick={() => scan.cancel()} disabled={scan.cancelling}>Cancel</button>{/if}
    <button class="primary" type="submit" disabled={scan.busy || saving}>{scan.busy ? 'Scanning…' : 'Scan network'}</button>
  </div>
</form>

<form class="panel query" onsubmit={submitWake} aria-labelledby="wake-heading">
  <h2 id="wake-heading">Wake-on-LAN</h2>
  <p class="hint">Sends a magic packet over IPv4 broadcast on UDP port 9.</p>
  <fieldset class="query-fields" disabled={sending}>
    <label class="wide" for="wake-mac">MAC address
      <input id="wake-mac" bind:value={mac} placeholder="00:11:22:33:44:55" required maxlength="17" spellcheck="false" autocomplete="off" />
    </label>
  </fieldset>
  <div class="query-actions"><button class="secondary" type="submit" disabled={sending}>Send magic packet</button></div>
  {#if wakeFailure}<p class="error" role="alert">{wakeFailure}</p>{/if}
  {#if wakeStatus}<p class="hint" role="status">{wakeStatus}</p>{/if}
</form>

<section class="panel results scan-results" aria-labelledby="lan-results">
  <div class="results-heading">
    <h2 id="lan-results">Results</h2>
    <div class="scan-actions">
      <button class="secondary" type="button" disabled={scan.busy || saving || !results.length} onclick={() => save('csv')}>Export CSV</button>
      <button class="secondary" type="button" disabled={scan.busy || saving || !results.length} onclick={() => save('json')}>Export JSON</button>
    </div>
  </div>
  <ScanProgress busy={scan.busy} cancelling={scan.cancelling} cancelled={scan.cancelled} done={scan.rows.length} total={scan.total} items="hosts" />
  {#if scan.failure}<p class="notice error" role="alert">{scan.failure}</p>{/if}
  {#if exportFailure}<p class="notice error" role="alert">{exportFailure}</p>{/if}
  {#if exportStatus}<p class="notice" role="status">{exportStatus}</p>{/if}
  {#if visible.length}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex (keyboard users must be able to scroll wide results) -->
    <div class="table-scroll" role="region" aria-label="LAN discovery results" tabindex="0">
      <table>
        <thead><tr>
          {#each columns as [key, label] (key)}
            <th scope="col" aria-sort={sort === key ? descending ? 'descending' : 'ascending' : undefined}>
              <button class="sort-button" type="button" onclick={() => sortBy(key)} title={key === 'openPorts' ? 'Sort by number of open ports' : undefined}>
                {label}{#if sort === key}<span aria-hidden="true"> {descending ? '↓' : '↑'}</span>{/if}
              </button>
            </th>
          {/each}
          <th scope="col">Action</th>
        </tr></thead>
        <tbody>{#each visible as row (row.ip)}
          <tr><td><code>{row.ip}</code></td><td>{row.status === 'up' ? 'Up' : 'No response'}</td><td>{row.latencyMs ?? '—'}</td>
            <td>{row.hostname ?? '—'}</td><td>{#if row.mac}<code>{row.mac}</code>{:else}—{/if}</td><td>{row.vendor ?? '—'}</td>
            <td>{row.openPorts === null ? '—' : row.openPorts.join(', ') || 'None'}</td>
            <td>{#if row.mac}<button class="secondary" type="button" disabled={sending} aria-label={`Wake ${row.ip}`}
                onclick={() => { if (row.mac) { mac = row.mac; void wake(row.mac); } }}>Wake</button>{:else}—{/if}</td>
          </tr>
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
  {:else if !scan.busy && !scan.cancelled && !scan.failure && !scan.total}
    <p class="notice">Run a scan to see devices here.</p>
  {/if}
</section>
