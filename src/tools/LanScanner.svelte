<script lang="ts">
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { onDestroy } from 'svelte';
  import { SvelteMap } from 'svelte/reactivity';
  import LanHostActions from './LanHostActions.svelte';
  import ScanProgress from './ScanProgress.svelte';
  import { Scan } from './scan.svelte';
  import { defaultDeepScan, ipSortKey, lanCsv, type LanObservation, type LanResult } from './scans';
  import './scans.css';

  const observations = new SvelteMap<string, LanObservation>();
  const rescanned = new SvelteMap<string, LanResult>();
  const scan = new Scan<LanResult>(observe);
  const rescan = new Scan<LanResult>((rows) => {
    observe(rows);
    for (const row of rows) rescanned.set(row.ip, row);
  });
  onDestroy(() => { scan.dispose(); rescan.dispose(); });

  function observe(rows: LanResult[]) {
    const now = Date.now();
    for (const row of rows) {
      if (row.status === 'up') observations.set(row.ip, { firstSeen: observations.get(row.ip)?.firstSeen ?? now, lastSeen: now });
    }
  }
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
  let deepPreference = $state<boolean | null>(null);
  const deepScan = $derived(deepPreference ?? defaultDeepScan(target));
  const busy = $derived(scan.busy || rescan.busy);
  let expanded = $state<string | null>(null);
  let rescanIp = $state('');
  let actionMessage = $state('');
  let actionFailed = $state(false);
  const timestamp = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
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
  let results = $derived(scan.rows.map((original) => {
    const row = rescanned.get(original.ip) ?? original;
    return { row, ipKey: ipSortKey(row.ip) };
  }).sort((a, b) => {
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
    if (busy) return;
    page = 0;
    expanded = null;
    rescanned.clear();
    rescanIp = '';
    exportFailure = '';
    exportStatus = '';
    actionMessage = '';
    void scan.start('scan_lan', { target, concurrency, timeoutMs, reverseDns, showOpenPorts, deepScan });
  }

  function rescanHost(ip: string) {
    if (busy || saving) return;
    expanded = ip;
    rescanIp = ip;
    void rescan.start('scan_lan', { target: ip, concurrency: 1, timeoutMs, reverseDns, showOpenPorts: true, deepScan: true });
  }

  function toggleDetails(ip: string) {
    expanded = expanded === ip ? null : ip;
  }

  function reportAction(text: string, failed = false) {
    actionMessage = text;
    actionFailed = failed;
  }

  function displayDate(value: number | undefined) {
    return value === undefined ? '—' : timestamp.format(value);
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
    if (saving || busy || !results.length) return;
    saving = true;
    exportFailure = '';
    exportStatus = '';
    try {
      const contents = format === 'json' ? JSON.stringify(results.map((row) => ({ ...row, ...observations.get(row.ip) })), null, 2) + '\n' : lanCsv(results);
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
  <fieldset class="query-fields" disabled={busy || saving}>
    <label class="wide" for="lan-target">CIDR, inclusive range, or single IP address
      <input id="lan-target" bind:value={target} placeholder="192.168.1.0/24 or 192.168.1.2-192.168.1.30"
        required maxlength="128" spellcheck="false" autocomplete="off" aria-describedby="lan-target-help" />
    </label>
    <p id="lan-target-help" class="hint wide">Up to 4,096 IPv4 or IPv6 addresses. MAC and vendor data are best-effort.</p>
    <label for="lan-concurrency">Concurrent hosts
      <input id="lan-concurrency" type="number" bind:value={concurrency} min="1" max="64" required />
    </label>
    <label for="lan-timeout">Timeout per probe (ms)
      <input id="lan-timeout" type="number" bind:value={timeoutMs} min="50" max="10000" required />
    </label>
    <div class="wide choices">
      <label class="choice"><input type="checkbox" bind:checked={reverseDns} /> Reverse DNS</label>
      <label class="choice"><input type="checkbox" checked={deepScan} onchange={(event) => { deepPreference = event.currentTarget.checked; }} /> Deep scan</label>
      <label class="choice"><input type="checkbox" bind:checked={showOpenPorts} disabled={deepScan} /> Report open probe ports (always on in deep scans)</label>
    </div>
    <p class="hint wide">Deep scans default on for up to 256 addresses and use at most 32 concurrent hosts. They check more TCP ports, IPv4 mDNS/NetBIOS, and HTTP/SSH metadata. No response does not mean the host is offline.</p>
  </fieldset>
  <div class="query-actions scan-actions">
    {#if busy}<button class="secondary" type="button" onclick={() => (scan.busy ? scan : rescan).cancel()}
      disabled={scan.cancelling || rescan.cancelling}>Cancel</button>{/if}
    <button class="primary" type="submit" disabled={busy || saving}>{scan.busy ? 'Scanning…' : 'Scan network'}</button>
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
      <button class="secondary" type="button" disabled={busy || saving || !results.length} onclick={() => save('csv')}>Export CSV</button>
      <button class="secondary" type="button" disabled={busy || saving || !results.length} onclick={() => save('json')}>Export JSON</button>
    </div>
  </div>
  <ScanProgress busy={scan.busy} cancelling={scan.cancelling} cancelled={scan.cancelled} done={scan.rows.length} total={scan.total} items="hosts" />
  {#if scan.failure}<p class="notice error" role="alert">{scan.failure}</p>{/if}
  {#if rescan.failure && rescanIp}<p class="notice error" role="alert">Rescan of {rescanIp} failed: {rescan.failure}</p>
  {:else if rescan.busy}<p class="notice" role="status">Rescanning {rescanIp}…</p>
  {:else if rescan.cancelled && rescanIp}<p class="notice" role="status">Rescan of {rescanIp} cancelled.</p>
  {:else if rescanIp && rescanned.has(rescanIp)}<p class="notice" role="status">Rescanned {rescanIp}.</p>{/if}
  {#if actionMessage}<p class:error={actionFailed} class="notice" role={actionFailed ? 'alert' : 'status'}>{actionMessage}</p>{/if}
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
          <th scope="col">Device hint</th><th scope="col">Actions</th>
        </tr></thead>
        <tbody>{#each visible as row (row.ip)}
          <!-- svelte-ignore a11y_click_events_have_key_events a11y_no_noninteractive_element_interactions (the IP button provides the same action by keyboard) -->
          <tr class="host-row" onclick={(event) => { if (!(event.target instanceof Element && event.target.closest('button'))) toggleDetails(row.ip); }}>
            <td><button class="sort-button" type="button" aria-expanded={expanded === row.ip}
              aria-controls={expanded === row.ip ? `host-details-${row.ip}` : undefined}
              aria-label={`Details for ${row.ip}`} onclick={() => toggleDetails(row.ip)}><code>{row.ip}</code></button></td>
            <td>{row.status === 'up' ? 'Up' : 'No response'}
              {#if row.details.isLocal}<span class="host-flag">This device</span>{/if}
              {#if row.details.isGateway}<span class="host-flag">Gateway</span>{/if}
            </td>
            <td>{row.latencyMs ?? '—'}</td><td>{row.hostname ?? '—'}</td>
            <td>{#if row.mac}<code>{row.mac}</code>{:else}—{/if}</td><td>{row.vendor ?? '—'}</td>
            <td>{row.openPorts === null ? '—' : row.openPorts.join(', ') || 'None'}</td><td>{row.details.deviceHint ?? '—'}</td>
            <td><LanHostActions {row} {sending} scanBusy={busy || saving}
              onWake={(address) => { mac = address; void wake(address); }} onRescan={rescanHost} onMessage={reportAction} /></td>
          </tr>
          {#if expanded === row.ip}
            {@const seen = observations.get(row.ip)}
            <tr><td colspan={columns.length + 2}>
              <section id={`host-details-${row.ip}`} aria-label={`Details for ${row.ip}`} class="host-details">
                <dl>
                  <div><dt>Response time</dt><dd>{row.latencyMs === null ? '—' : `${row.latencyMs} ms`}</dd></div>
                  <div><dt>Hostname source</dt><dd>{row.details.hostnameSource ?? '—'}</dd></div>
                  <div><dt>DNS PTR</dt><dd>{row.details.ptr ?? '—'}</dd></div>
                  <div><dt>mDNS name</dt><dd>{row.details.mdnsName ?? '—'}</dd></div>
                  <div><dt>mDNS service types</dt><dd>{row.details.mdnsServices.join(', ') || '—'}</dd></div>
                  <div><dt>NetBIOS computer</dt><dd>{row.details.netbiosName ?? '—'}</dd></div>
                  <div><dt>NetBIOS workgroup / domain</dt><dd>{row.details.netbiosWorkgroup ?? '—'}</dd></div>
                  <div><dt>NetBIOS MAC</dt><dd>{row.details.netbiosMac ?? '—'}</dd></div>
                  <div><dt>Locally administered MAC</dt><dd>{row.mac ? (row.details.locallyAdministeredMac ? 'Yes (may be randomized)' : 'No') : '—'}</dd></div>
                  <div><dt>ICMP reply TTL / hop limit</dt><dd>{row.details.icmpTtl ?? '—'}</dd></div>
                  <div><dt>OS family guess (TTL)</dt><dd>{row.details.osGuess ?? '—'}</dd></div>
                  <div><dt>First seen (this app session)</dt><dd>{displayDate(seen?.firstSeen)}</dd></div>
                  <div><dt>Last seen (this app session)</dt><dd>{displayDate(seen?.lastSeen)}</dd></div>
                </dl>
                {#if row.details.services.length}
                  <h3>TCP services (port-based hints)</h3>
                  <ul>
                    {#each row.details.services as service (service.port)}
                      <li><code>{service.port}/tcp</code> · {service.service}
                        {#if service.httpTitle} · Title: {service.httpTitle}{/if}
                        {#if service.httpServer} · Server: {service.httpServer}{/if}
                        {#if service.sshBanner} · <code>{service.sshBanner}</code>{/if}
                      </li>
                    {/each}
                  </ul>
                {/if}
              </section>
            </td></tr>
          {/if}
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
<style>
  .host-row { cursor: pointer; }
  .host-row:hover { background: var(--field); }
  .host-flag { display: block; color: var(--accent); font-size: .82rem; }
  .host-details { padding-block: 6px; overflow-wrap: anywhere; white-space: normal; }
  .host-details dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px 16px; margin-top: 0; }
  .host-details dt { color: var(--muted); }
  .host-details dd { margin: 2px 0 0; }
</style>
