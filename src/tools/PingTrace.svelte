<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { navigation } from '../lib/navigation.svelte';
  import { Channel, invoke, isTauri } from '@tauri-apps/api/core';
  import { latency, nextRunId, type Family, type PingUpdate, type RunEvent, type TraceHop } from './probes';

  const historyLimit = 120;
  let mode = $state<'ping' | 'trace'>('ping');
  let host = $state('');
  let family = $state<Family>('auto');
  let count = $state(4);
  let continuous = $state(false);
  let size = $state(56);
  let interval = $state(1000);
  let timeout = $state(1000);
  let traceTimeout = $state(1000);
  let maxHops = $state(30);
  let cycles = $state(1);
  let probes = $state(3);
  let reverseDns = $state(true);

  let runId = $state<number | null>(null);
  let started = $state(false);
  let stopping = $state(false);
  let destroyed = false;
  let failure = $state('');
  let status = $state('');
  let samples = $state<PingUpdate[]>([]);
  let hops = $state<TraceHop[]>([]);
  let recent = $derived(samples.at(-1));
  let top = $derived(Math.max(1, ...samples.map(sample => sample.rttMs ?? 0)));
  let graph = $derived(samples.map((sample, i) => sample.rttMs === null ? null : {
    x: 10 + i * 620 / Math.max(1, samples.length - 1), y: 114 - sample.rttMs / top * 104,
  }));

  async function stop(id: number) {
    stopping = true;
    try {
      await invoke('probe_cancel', { runId: id });
    } catch (error) {
      if (!destroyed && runId === id) failure = String(error);
      stopping = false;
    }
  }

  onDestroy(() => {
    destroyed = true;
    if (runId !== null && started && !stopping) void stop(runId);
  });

  function clearResults() {
    samples = [];
    hops = [];
    status = '';
    failure = '';
  }

  onMount(() => {
    const prefill = navigation.prefill;
    if (prefill?.action === 'ping' || prefill?.action === 'trace') {
      host = prefill.host;
      mode = prefill.action;
    }
  });

  async function run(event: SubmitEvent) {
    event.preventDefault();
    if (runId !== null) return;
    clearResults();
    if (!isTauri()) {
      failure = 'Open the desktop app to send network probes.';
      return;
    }
    const id = nextRunId();
    runId = id;
    started = false;
    stopping = false;
    const updates = new Channel<RunEvent>(message => {
      if (runId !== id) return;
      if (message.kind === 'started') {
        started = true;
        if (destroyed) void stop(id);
      } else if (!destroyed && message.kind === 'update') {
        const update = message.data;
        if ('sequence' in update) samples = [...samples.slice(1 - historyLimit), update];
        else {
          const index = hops.findIndex(hop => hop.ttl === update.ttl);
          if (index === -1) hops = [...hops, update];
          else hops[index] = update;
        }
      } else if (!destroyed && message.kind === 'finished') {
        const { cancelled, error, reached } = message.data;
        failure = error ?? '';
        status = cancelled ? 'Stopped.' : reached === false ? 'Destination did not respond.' :
          reached === true ? 'Destination reached.' : 'Ping complete.';
        runId = null;
      }
    });
    try {
      if (mode === 'ping') {
        await invoke('ping_run', { runId: id, updates,
          request: { host, family, count: continuous ? null : count, intervalMs: interval, size, timeoutMs: timeout } });
      } else {
        await invoke('traceroute_run', { runId: id, updates,
          request: { host, family, maxHops, cycles, probesPerHop: probes, timeoutMs: traceTimeout, reverseDns } });
      }
    } catch (error) {
      if (!destroyed && runId === id) {
        failure = String(error);
        runId = null;
      }
    }
  }
</script>

<header class="page-heading">
  <p class="eyebrow">NETWORK TOOLS</p><h1>Ping / traceroute</h1>
  <p>Measure ICMP response times or follow the route of native UDP probes.</p>
</header>

<form class="panel query" onsubmit={run}>
  <fieldset class="query-fields" disabled={runId !== null}>
    <label class="wide">Host or IP address
      <input bind:value={host} placeholder="example.com or 2001:db8::1" required maxlength="253" spellcheck="false" autocomplete="off" />
    </label>
    <label>Tool
      <select bind:value={mode} onchange={clearResults}><option value="ping">Ping</option><option value="trace">Traceroute</option></select>
    </label>
    <label>Address family
      <select bind:value={family}><option value="auto">Automatic (system order)</option><option value="v4">IPv4</option><option value="v6">IPv6</option></select>
    </label>
    {#if mode === 'ping'}
      <label>Count (1 for single ping)
        <input type="number" min="1" max="10000" bind:value={count} disabled={continuous} required />
      </label>
      <label>Minimum interval (ms)
        <input type="number" min="100" max="60000" bind:value={interval} required />
      </label>
      <label>Payload bytes
        <input type="number" min="0" max="65000" bind:value={size} required />
      </label>
      <label>Timeout (ms)
        <input type="number" min="10" max="30000" bind:value={timeout} required />
      </label>
      <div class="choices wide"><label class="choice"><input type="checkbox" bind:checked={continuous} /> Continuous</label></div>
    {:else}
      <label>Maximum hops
        <input type="number" min="1" max="64" bind:value={maxHops} required />
      </label>
      <label>Probes per hop
        <input type="number" min="1" max="3" bind:value={probes} required />
      </label>
      <label>Cycles (more than 1 repeats the trace)
        <input type="number" min="1" max="50" bind:value={cycles} required />
      </label>
      <label>Timeout per probe (ms)
        <input type="number" min="100" max="5000" bind:value={traceTimeout} required />
      </label>
      <div class="choices wide"><label class="choice"><input type="checkbox" bind:checked={reverseDns} /> Resolve hop names with system DNS</label></div>
    {/if}
  </fieldset>
  <div class="query-actions">
    {#if runId !== null}
      <button class="secondary" type="button" disabled={!started || stopping} onclick={() => { if (runId !== null) void stop(runId); }}>{stopping ? 'Stopping…' : 'Stop'}</button>
    {:else}
      <button class="primary" type="submit">{mode === 'ping' ? 'Run ping' : 'Run traceroute'}</button>
    {/if}
  </div>
</form>

<section class="panel results" aria-labelledby="probe-results">
  <div class="results-heading"><h2 id="probe-results">{mode === 'ping' ? 'Latency' : 'Hops'}</h2></div>
  {#if failure}<p class="notice error" role="alert">{failure}</p>{/if}
  {#if runId !== null}<p class="notice" role="status">{stopping ? 'Stopping probes…' : 'Sending probes…'}</p>
  {:else if status && !failure}<p class="notice" role="status">{status}</p>{/if}
  {#if mode === 'ping' && recent}
    <div class="answer">
      <p><code>{recent.address}</code> · {recent.rawSocket ? 'Raw ICMP (CAP_NET_RAW)' : 'ICMP datagram'}</p>
      <p>{recent.stats.received}/{recent.stats.sent} replies · {recent.stats.lossPercent.toFixed(1)}% loss</p>
      <p>Min {latency(recent.stats.minMs)} · Avg {latency(recent.stats.avgMs)} · Max {latency(recent.stats.maxMs)} · Jitter {latency(recent.stats.jitterMs)}</p>
      <p class="hint">Jitter is the mean difference in RTT between successive replies.</p>
      <svg viewBox="0 0 640 126" role="img" aria-label={`Latency graph; scale 0 to ${latency(top)}. Missing replies are shown as gaps.`}>
        <line x1="10" y1="114" x2="630" y2="114" stroke="var(--line)" />
        {#each graph as point, i}
          {@const prior = graph[i - 1]}
          {#if point}
            {#if prior}<line x1={prior.x} y1={prior.y} x2={point.x} y2={point.y} stroke="currentColor" stroke-width="2" />{/if}
            <circle cx={point.x} cy={point.y} r="2" fill="currentColor" />
          {/if}
        {/each}
      </svg>
      <p class="hint">Last {samples.length} of {recent.stats.sent} probes · 0 to {latency(top)} · gaps indicate no reply</p>
      <div class="table-scroll">
        <table aria-label="Most recent ping probes">
          <thead><tr><th scope="col">Probe</th><th scope="col">Round trip</th></tr></thead>
          <tbody>{#each samples.slice(-8).reverse() as sample (sample.sequence)}
            <tr><td>{sample.sequence}</td><td>{sample.error ?? (sample.rttMs === null ? 'Timed out' : latency(sample.rttMs))}</td></tr>
          {/each}</tbody>
        </table>
      </div>
    </div>
  {:else if mode === 'trace' && hops.length}
    <div class="answer">
      <p>Destination: <code>{hops[0].address}</code> · UDP</p>
      <p class="hint">Each row shows its latest cycle, with stats across all cycles at that TTL. A hop that doesn't answer may still forward traffic.</p>
      <div class="table-scroll">
        <table aria-label="Traceroute hops">
          <thead><tr><th scope="col">TTL</th><th scope="col">Cycle</th><th scope="col">Responses</th><th scope="col">Average</th><th scope="col">Loss</th></tr></thead>
          <tbody>{#each hops as hop (hop.ttl)}
            <tr><td>{hop.ttl}</td><td>{hop.cycle}</td><td>
              {#each hop.probes as probe}
                <div>{probe.ip ?? ''} {probe.hostname ?? ''} {probe.rttMs === null ? '' : `· ${latency(probe.rttMs)}`}
                  {#if probe.outcome !== 'hop'}<span>({probe.detail ?? probe.outcome})</span>{/if}
                </div>
              {/each}
            </td><td>{latency(hop.stats.avgMs)}</td><td>{hop.stats.lossPercent.toFixed(1)}% ({hop.stats.received}/{hop.stats.sent})</td></tr>
          {/each}</tbody>
        </table>
      </div>
    </div>
  {:else if runId === null && !failure && !status}
    <p class="notice">Run a probe to see results here.</p>
  {/if}
</section>

<style>
  svg { display: block; width: 100%; max-height: 160px; color: var(--accent); margin-top: 10px; }
</style>
