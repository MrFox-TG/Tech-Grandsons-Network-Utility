<script lang="ts">
  import { onMount } from 'svelte';
  import { getVersion } from '@tauri-apps/api/app';
  import { isTauri } from '@tauri-apps/api/core';
  import DnsLookup from './tools/DnsLookup.svelte';
  import PingTrace from './tools/PingTrace.svelte';
  import PortScanner from './tools/PortScanner.svelte';
  import LanScanner from './tools/LanScanner.svelte';
  import LocalNetwork from './tools/LocalNetwork.svelte';
  import SubnetCalculator from './tools/SubnetCalculator.svelte';

  const tools = ['DNS lookup', 'Ping / traceroute', 'Port scanner', 'LAN scanner',
    'SSH / serial', 'Local network', 'Subnet calculator'];
  const available = new Set(tools.filter((tool) => tool !== 'SSH / serial'));
  let page = $state(tools[0]);
  let version = $state('');

  onMount(() => {
    if (isTauri()) getVersion().then((value) => { version = value; }).catch(() => {});
  });
</script>

<div class="shell">
  <aside class="sidebar">
    <div class="brand"><span class="mark" aria-hidden="true">TG</span><div>Network Utility<small>Tech Grandsons</small></div></div>
    <nav aria-label="Network tools">
      <p class="eyebrow">TOOLS</p>
      {#each tools as tool}
        <button type="button" class:active={page === tool} aria-current={page === tool ? 'page' : undefined}
          onclick={() => { page = tool; }}>
          {tool}{#if !available.has(tool)}<span class="planned">Planned</span>{/if}
        </button>
      {/each}
    </nav>
    <footer><span>Linux / Beta</span>{#if version}<code>v{version}</code>{/if}</footer>
  </aside>
  <main>
    {#if page === tools[0]}
      <DnsLookup />
    {:else if page === 'Ping / traceroute'}
      <PingTrace />
    {:else if page === 'Port scanner'}
      <PortScanner />
    {:else if page === 'LAN scanner'}
      <LanScanner />
    {:else if page === 'Local network'}
      <LocalNetwork />
    {:else if page === 'Subnet calculator'}
      <SubnetCalculator />
    {:else}
      <header class="page-heading"><p class="eyebrow">NETWORK TOOLS</p><h1>{page}</h1>
        <p>Planned for the 0.1 beta series. Not available in this build.</p>
      </header>
    {/if}
  </main>
</div>
