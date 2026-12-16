<script lang="ts">
  import { onMount } from 'svelte';
  import { navigation } from '../lib/navigation.svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { writeText } from '@tauri-apps/plugin-clipboard-manager';
  import { recordTypes, type DnsResult, type Protocol, type RecordType, type ResolverChoice } from './dns';

  let name = $state('');
  let types = $state<RecordType[]>(['A', 'AAAA']);
  let resolver = $state<ResolverChoice>('system');
  let custom = $state('');
  let protocol = $state<Protocol>('udp');
  let busy = $state(false);
  let failure = $state('');
  let clipboardStatus = $state('');
  let result = $state<DnsResult | null>(null);

  onMount(() => {
    const prefill = navigation.prefill;
    if (prefill?.action === 'reverseDns') { name = prefill.host; types = ['PTR']; }
  });

  async function lookup(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    failure = '';
    clipboardStatus = '';
    result = null;
    if (!isTauri()) {
      failure = 'Open the desktop app to send DNS queries.';
      return;
    }
    busy = true;
    try {
      result = await invoke<DnsResult>('dns_lookup', {
        request: {
          name,
          recordTypes: [...types],
          resolver: resolver === 'custom' ? { kind: resolver, ips: custom.split(/[\s,]+/).filter(Boolean) } : { kind: resolver },
          protocol,
        },
      });
    } catch (error) {
      failure = String(error);
    } finally {
      busy = false;
    }
  }

  async function copyJson() {
    if (!result) return;
    try {
      await writeText(JSON.stringify(result, null, 2));
      clipboardStatus = 'JSON copied.';
    } catch (error) {
      clipboardStatus = `Could not copy JSON: ${String(error)}`;
    }
  }
</script>

<header class="page-heading">
  <p class="eyebrow">NETWORK TOOLS</p>
  <h1>DNS lookup</h1>
  <p>Inspect DNS answers, TTLs, and resolver response times.</p>
</header>

<form class="panel query" onsubmit={lookup}>
  <fieldset class="query-fields" disabled={busy}>
    <label class="wide" for="target">Domain or IP address
      <input id="target" bind:value={name} placeholder="example.com or 1.1.1.1" required maxlength="253"
        spellcheck="false" autocomplete="off" aria-describedby="target-help" />
    </label>
    <p id="target-help" class="hint wide">An IPv4 or IPv6 address triggers a reverse (PTR) lookup.</p>
    <label for="resolver">Resolver
      <select id="resolver" bind:value={resolver}>
        <option value="system">System DNS</option><option value="cloudflare">Cloudflare</option>
        <option value="google">Google Public DNS</option><option value="quad9">Quad9</option>
        <option value="custom">Custom IP addresses</option>
      </select>
    </label>
    <label for="protocol">Transport
      <select id="protocol" bind:value={protocol}>
        <option value="udp">UDP (TCP on truncation)</option><option value="tcp">TCP only</option>
      </select>
    </label>
    {#if resolver === 'custom'}
      <label class="wide" for="custom-resolver">Resolver IPs (comma or space separated)
        <input id="custom-resolver" bind:value={custom} placeholder="192.0.2.53, 2001:db8::53" required maxlength="800"
          spellcheck="false" autocomplete="off" />
      </label>
    {/if}
    <fieldset class="wide record-types">
      <legend>Record types</legend>
      <div class="choices">
        {#each recordTypes as type}
          <label class="choice"><input type="checkbox" value={type} bind:group={types} /><span>{type}</span></label>
        {/each}
      </div>
    </fieldset>
  </fieldset>
  <div class="query-actions"><button class="primary" type="submit" disabled={busy}>{busy ? 'Looking up…' : 'Run lookup'}</button></div>
</form>

<section class="panel results" aria-labelledby="answers-heading" aria-busy={busy}>
  <div class="results-heading">
    <div><h2 id="answers-heading">Answers</h2>
      {#if result}<p class="hint"><code>{result.queryName}</code> · {result.elapsedMs} ms total</p>{/if}
    </div>
    <button type="button" class="secondary" disabled={!result} onclick={copyJson}>Copy as JSON</button>
  </div>
  {#if failure}<p class="notice error" role="alert">{failure}</p>
  {:else if busy}<p class="notice" role="status">Waiting for DNS responses…</p>
  {:else if !result}<p class="notice">Run a lookup to see DNS records here.</p>
  {:else}
    {#each result.answers as answer (answer.recordType)}
      <div class="answer">
        <h3><code>{answer.recordType}</code> <span>{answer.status}</span></h3>
        <p class="hint">{#if answer.resolverIp}<code>{answer.resolverIp}</code> · {/if}{answer.protocol.toUpperCase()} · {answer.elapsedMs} ms</p>
        {#if answer.error}<p class="error">{answer.error}</p>{/if}
        {#if answer.records.length}
          <!-- svelte-ignore a11y_no_noninteractive_tabindex (keyboard users must be able to scroll wide answers) -->
          <div class="table-scroll" role="region" aria-label={`${answer.recordType} answers`} tabindex="0">
            <table aria-label={`${answer.recordType} records`}>
              <thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col" class="ttl">TTL (s)</th><th scope="col">Value</th></tr></thead>
              <tbody>{#each answer.records as record}
                <tr><td>{record.name}</td><td>{record.recordType}</td><td class="ttl">{record.ttl}</td><td>{record.value}</td></tr>
              {/each}</tbody>
            </table>
          </div>
        {:else if !answer.error}<p class="hint">No records in the answer section.</p>{/if}
      </div>
    {/each}
  {/if}
  <p class="copy-status" aria-live="polite">{clipboardStatus}</p>
</section>
