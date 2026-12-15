<script lang="ts">
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import type { CidrSummary, SubnetResult } from './subnet';

  let mode = $state<'calculate' | 'split' | 'summarize'>('calculate');
  let input = $state('');
  let cidrs = $state('');
  let splitBy = $state<'count' | 'prefix'>('count');
  let count = $state(4);
  let prefix = $state(26);
  let busy = $state(false);
  let failure = $state('');
  let result = $state<SubnetResult | null>(null);
  let children = $state<string[] | null>(null);
  let summary = $state<CidrSummary | null>(null);

  function clear() {
    failure = '';
    result = null;
    children = null;
    summary = null;
  }

  async function run(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    clear();
    if (!isTauri()) {
      failure = 'Open the desktop app to use the subnet calculator.';
      return;
    }
    busy = true;
    try {
      if (mode === 'calculate') result = await invoke<SubnetResult>('subnet_calculate', { input });
      if (mode === 'split') children = await invoke<string[]>('subnet_split', {
        input, count: splitBy === 'count' ? count : null, prefix: splitBy === 'prefix' ? prefix : null,
      });
      if (mode === 'summarize') summary = await invoke<CidrSummary>('subnet_summarize', { input: cidrs });
    } catch (error) {
      failure = String(error);
    } finally {
      busy = false;
    }
  }
</script>

<header class="page-heading">
  <p class="eyebrow">NETWORK TOOLS</p><h1>Subnet calculator</h1>
  <p>Calculate IPv4 and IPv6 networks, split a subnet, or combine CIDR ranges.</p>
</header>

<form class="panel query" onsubmit={run}>
  <fieldset class="query-fields" disabled={busy}>
    <label class="wide">Operation
      <select bind:value={mode} onchange={clear}>
        <option value="calculate">Calculate subnet</option><option value="split">Split subnet</option><option value="summarize">Summarize / supernet</option>
      </select>
    </label>
    {#if mode === 'summarize'}
      <label class="wide">CIDRs (comma or whitespace separated)
        <textarea rows="5" bind:value={cidrs} placeholder={'192.0.2.0/25\n192.0.2.128/25\n2001:db8::/64'} required maxlength="205000" spellcheck="false"></textarea>
      </label>
    {:else}
      <label class="wide">CIDR or IP and netmask
        <input bind:value={input} placeholder="192.0.2.49/26 or 192.0.2.49 255.255.255.192" maxlength="127" required spellcheck="false" autocomplete="off" />
      </label>
    {/if}
    {#if mode === 'split'}
      <label>Split by
        <select bind:value={splitBy}><option value="count">Number of subnets</option><option value="prefix">New prefix length</option></select>
      </label>
      {#if splitBy === 'count'}
        <label>Subnet count <input type="number" min="1" max="4096" bind:value={count} required /></label>
      {:else}
        <label>New prefix length <input type="number" min="0" max="128" bind:value={prefix} required /></label>
      {/if}
      <p class="hint wide">Equal subnets cover the whole parent. Use a power-of-two count, up to 4096 subnets.</p>
    {/if}
  </fieldset>
  <div class="query-actions"><button class="primary" type="submit" disabled={busy}>
    {mode === 'calculate' ? 'Calculate' : mode === 'split' ? 'Split subnet' : 'Summarize'}
  </button></div>
</form>

<section class="panel results" aria-labelledby="subnet-results" aria-busy={busy}>
  <div class="results-heading"><h2 id="subnet-results">Results</h2></div>
  {#if failure}<p class="notice error" role="alert">{failure}</p>
  {:else if result}
    <div class="answer"><div class="table-scroll"><table aria-label="Subnet details">
      <tbody>
        <tr><th scope="row">Network</th><td>{result.network}</td></tr>
        <tr><th scope="row">Broadcast</th><td>{result.broadcast ?? 'Not applicable'}</td></tr>
        <tr><th scope="row">First host</th><td>{result.firstHost}</td></tr>
        <tr><th scope="row">Last host</th><td>{result.lastHost}</td></tr>
        <tr><th scope="row">Host count</th><td>{result.hostCount}</td></tr>
        <tr><th scope="row">Mask</th><td>{result.mask}</td></tr>
        <tr><th scope="row">Wildcard</th><td>{result.wildcard}</td></tr>
      </tbody>
    </table></div>
    <p class="hint">IPv4 /31 uses both endpoints; /32 is a single host. IPv6 counts all addresses in the range.</p></div>
    <div class="answer"><h3>Binary view</h3><div class="table-scroll"><table aria-label="Binary address, network, and mask">
      <tbody>
        <tr><th scope="row">Address</th><td>{result.binaryAddress}</td></tr>
        <tr><th scope="row">Network</th><td>{result.binaryNetwork}</td></tr>
        <tr><th scope="row">Mask</th><td>{result.binaryMask}</td></tr>
      </tbody>
    </table></div></div>
  {:else if children}
    <div class="answer"><h3>{children.length} subnet{children.length === 1 ? '' : 's'}</h3>
      <ol>{#each children as child (child)}<li><code>{child}</code></li>{/each}</ol>
    </div>
  {:else if summary}
    <div class="answer"><h3>Exact summary</h3><p class="hint">Minimal list that covers only the supplied ranges.</p>
      <ul>{#each summary.exact as block (block)}<li><code>{block}</code></li>{/each}</ul>
    </div>
    <div class="answer"><h3>Covering supernet</h3><p class="hint">One network per IP family; may include gaps not present in your list.</p>
      <ul>{#each summary.covering as block (block)}<li><code>{block}</code></li>{/each}</ul>
    </div>
  {:else if !busy}<p class="notice">Choose an operation to calculate a result.</p>{/if}
</section>

<style>
  textarea { display: block; width: 100%; margin-top: 5px; background: var(--field); color: inherit; border: 1px solid var(--line); border-radius: 6px; padding: 7px 9px; font: 13px var(--mono); resize: vertical; }
  ol, ul { max-height: 24rem; overflow: auto; padding-inline-start: 3.5rem; }
  td { word-break: break-all; }
</style>
