<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import type { LocalDetails, PublicIps, Route } from './local-network';

  let details = $state<LocalDetails | null>(null);
  let external = $state<PublicIps | null>(null);
  let busy = $state(false);
  let publicBusy = $state(false);
  let failure = $state('');
  let publicFailure = $state('');

  async function refresh() {
    if (busy) return;
    failure = '';
    if (!isTauri()) {
      failure = 'Open the desktop app to read local network details.';
      return;
    }
    busy = true;
    try {
      details = await invoke<LocalDetails>('network_details');
    } catch (error) {
      failure = String(error);
    } finally {
      busy = false;
    }
  }

  async function fetchPublicIps() {
    if (publicBusy) return;
    publicFailure = '';
    external = null;
    if (!isTauri()) {
      publicFailure = 'Open the desktop app to look up public IP addresses.';
      return;
    }
    publicBusy = true;
    try {
      external = await invoke<PublicIps>('network_public_ips');
    } catch (error) {
      publicFailure = String(error);
    } finally {
      publicBusy = false;
    }
  }

  onMount(() => { void refresh(); });
</script>

<header class="page-heading">
  <p class="eyebrow">NETWORK TOOLS</p><h1>Local network</h1>
  <p>Inspect hostname, interfaces, routes, gateways, and DNS configuration.</p>
</header>

{#snippet routesTable(routes: Route[], label: string)}
  <div class="table-scroll"><table aria-label={label}>
    <thead><tr><th scope="col">Destination</th><th scope="col">Source prefix</th><th scope="col">Gateway</th><th scope="col">Interface</th><th scope="col">Metric</th></tr></thead>
    <tbody>{#each routes as route}
      <tr><td>{route.destination}</td><td>{route.source ?? 'Any'}</td><td>{route.gateway ?? 'On-link'}</td><td>{route.interface}</td><td>{route.metric}</td></tr>
    {/each}</tbody>
  </table></div>
{/snippet}

<section class="panel results" aria-labelledby="network-details" aria-busy={busy}>
  <div class="results-heading">
    <div><h2 id="network-details">Local details</h2>{#if details}<p class="hint">Hostname: <code>{details.hostname}</code></p>{/if}</div>
    <button class="secondary" type="button" disabled={busy} onclick={refresh}>{busy ? 'Refreshing…' : 'Refresh'}</button>
  </div>
  {#if failure}<p class="notice error" role="alert">{failure}</p>{/if}
  {#if details}
    {#each details.warnings as warning}<p class="notice" role="status">{warning}</p>{/each}
    <div class="answer">
      <h3>Interfaces</h3>
      {#if details.interfaces.length}<div class="table-scroll"><table aria-label="Local interfaces">
        <thead><tr><th scope="col">Name</th><th scope="col">State</th><th scope="col">MAC</th><th scope="col">MTU</th><th scope="col">Addresses</th></tr></thead>
        <tbody>{#each details.interfaces as iface (iface.name)}
          <tr><td>{iface.name}</td><td>{iface.state}</td><td>{iface.mac ?? '—'}</td><td>{iface.mtu ?? '—'}</td>
            <td>{#each iface.addresses as addr}<div>{addr}</div>{:else}—{/each}</td></tr>
        {/each}</tbody>
      </table></div>{:else}<p class="hint">No interfaces found.</p>{/if}
    </div>
    <div class="answer">
      <h3>Default routes and gateways</h3>
      {#if details.defaultRoutes.length}{@render routesTable(details.defaultRoutes, 'Default routes')}
      {:else}<p class="hint">No default routes found.</p>{/if}
    </div>
    <div class="answer">
      <h3>Routes</h3>
      <p class="hint">Active entries from Linux <code>/proc/net/route</code> and <code>/proc/net/ipv6_route</code>; not a policy routing lookup.</p>
      {#if details.routes.length}{@render routesTable(details.routes, 'Active routes')}
      {:else}<p class="hint">No routes found.</p>{/if}
    </div>
    <div class="answer">
      <h3>DNS servers</h3>
      <p><code>{details.dnsServers.join(', ') || 'No servers listed'}</code></p>
      <p class="hint">From <code>/etc/resolv.conf</code>.</p>
      {#if details.resolvedStub}
        <p class="hint"><code>127.0.0.53</code> is the systemd-resolved stub, not an upstream server.</p>
        <p>Upstreams: <code>{details.resolvedUpstream.join(', ') || 'Not available'}</code></p>
        <p class="hint">From <code>/run/systemd/resolve/resolv.conf</code>. Per-link DNS routing may differ.</p>
      {/if}
    </div>
  {/if}
</section>

<section class="panel results" aria-labelledby="public-ips" aria-busy={publicBusy}>
  <div class="results-heading"><div><h2 id="public-ips">Public IP addresses</h2>
    <p class="hint">This sends an HTTPS request to ipify for each IP family. ipify sees the request's source IP.</p>
  </div><button class="secondary" type="button" disabled={publicBusy} onclick={fetchPublicIps}>{publicBusy ? 'Fetching…' : 'Fetch public IPs'}</button></div>
  {#if publicFailure}<p class="notice error" role="alert">{publicFailure}</p>{/if}
  {#if external}
    <div class="answer">
      <p>IPv4: <code>{external.ipv4.address ?? '—'}</code> {#if external.ipv4.error}<span class="error">{external.ipv4.error}</span>{/if}</p>
      <p>IPv6: <code>{external.ipv6.address ?? '—'}</code> {#if external.ipv6.error}<span class="error">{external.ipv6.error}</span>{/if}</p>
    </div>
  {/if}
</section>
