<script lang="ts">
  import { onDestroy } from 'svelte';
  import Updates from './Updates.svelte';
  import DnsLookup from './tools/DnsLookup.svelte';
  import PingTrace from './tools/PingTrace.svelte';
  import PortScanner from './tools/PortScanner.svelte';
  import LanScanner from './tools/LanScanner.svelte';
  import SshSerial from './tools/SshSerial.svelte';
  import LocalNetwork from './tools/LocalNetwork.svelte';
  import SubnetCalculator from './tools/SubnetCalculator.svelte';

  const tools = ['DNS lookup', 'Ping / traceroute', 'Port scanner', 'LAN scanner',
    'SSH / serial', 'Local network', 'Subnet calculator'];
  let page = $state(tools[0]);
  let sshVisited = $state(false);
  let toast = $state('');
  let toastTimer: ReturnType<typeof setTimeout> | undefined;

  function showToast(message: string) {
    clearTimeout(toastTimer);
    toast = message;
    toastTimer = setTimeout(() => { toast = ''; }, 8000);
  }

  onDestroy(() => clearTimeout(toastTimer));
</script>

<div class="shell">
  <aside class="sidebar">
    <div class="brand"><span class="mark" aria-hidden="true">TG</span><div>Network Utility<small>Tech Grandsons</small></div></div>
    <nav aria-label="Network tools">
      <p class="eyebrow">TOOLS</p>
      {#each tools as tool}
        <button type="button" class:active={page === tool} aria-current={page === tool ? 'page' : undefined}
          onclick={() => { page = tool; if (tool === 'SSH / serial') sshVisited = true; }}>
          {tool}
        </button>
      {/each}
    </nav>
    <Updates />
  </aside>
  <main>
    {#if sshVisited}
      <div hidden={page !== 'SSH / serial'}><SshSerial visible={page === 'SSH / serial'} onClosed={showToast} /></div>
    {/if}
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
    {/if}
  </main>
</div>

<div class="terminal-toast" role="status">{toast}</div>

<style>
  .terminal-toast:empty { padding: 0; border: 0; box-shadow: none; }
  .terminal-toast { position: fixed; right: 16px; bottom: 16px; z-index: 10;
    max-width: min(36rem, calc(100vw - 32px)); padding: 10px 14px; overflow-wrap: anywhere;
    color: var(--text); background: var(--panel); border: 1px solid var(--line); border-radius: 8px;
    box-shadow: 0 8px 24px #0006; pointer-events: none; }
</style>
