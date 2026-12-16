<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { Channel, invoke, isTauri } from '@tauri-apps/api/core';
  import { navigation } from '../lib/navigation.svelte';
  import Terminal from './Terminal.svelte';
  import SshForm from './SshForm.svelte';
  import SerialForm from './SerialForm.svelte';
  import { endings, type Decision, type LineEnding, type Size, type TerminalControl, type TerminalEvent,
    type SshRequest, type SerialRequest } from './terminal';

  let { visible, onClosed }: { visible: boolean; onClosed: (message: string) => void } = $props();
  type Kind = 'ssh' | 'serial';
  type Tab = {
    id: string; kind: Kind; title: string; state: 'connecting' | 'ready' | 'closed';
    failure: string; notice: string; prompt: Extract<TerminalEvent, { kind: 'hostKey' }> | null;
    deciding: boolean; localEcho: boolean; hex: boolean; lineEnding: LineEnding;
  };
  type Runtime = { size?: Size; started: boolean; ended: boolean; deviceRemoved: boolean; write?: (data: Uint8Array | string) => void;
    control: Promise<void>; pending: number };

  let tabs = $state<Tab[]>([]);
  const runtimes = new Map<string, Runtime>();
  const encoder = new TextEncoder();
  let mode = $state<Kind>('ssh');
  let active = $state('');
  let failure = $state('');
  let destroyed = false;
  const prefill = $derived(navigation.prefill);
  $effect(() => { if (prefill?.action === 'ssh') mode = 'ssh'; });

  async function open(kind: 'ssh', request: SshRequest): Promise<void>;
  async function open(kind: 'serial', request: SerialRequest): Promise<void>;
  async function open(kind: Kind, request: SshRequest | SerialRequest) {
    failure = '';
    if (!isTauri()) { failure = 'Open the desktop app to start a terminal session.'; return; }
    if (tabs.length >= 16) { failure = 'Close a terminal tab before opening another (16-tab limit).'; return; }
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
    const runtime: Runtime = { started: false, ended: false, deviceRemoved: false, control: Promise.resolve(), pending: 0 };
    const title = 'endpoint' in request ? `${request.endpoint.user}@${request.endpoint.host}:${request.endpoint.port}` : request.settings.port;
    runtimes.set(id, runtime);
    tabs.push({ id, kind, title, state: 'connecting', failure: '', notice: '', prompt: null, deciding: false,
      localEcho: false, hex: 'hex' in request && request.hex, lineEnding: 'cr' });
    active = id;
    await tick();
    if (destroyed || !runtimes.has(id)) return;
    const tab = tabs.find((entry) => entry.id === id);
    if (!tab || tab.state !== 'connecting') return;
    const events = new Channel<TerminalEvent>((event) => {
      if (destroyed || !runtimes.has(id)) return;
      switch (event.kind) {
        case 'ready': tab.state = 'ready'; break;
        case 'output': runtime.write?.(Uint8Array.from(event.bytes)); break;
        case 'hostKey': if (tab.state === 'connecting') tab.prompt = event; break;
        case 'notice': tab.notice = event.message; break;
        case 'deviceRemoved': runtime.deviceRemoved = true; break;
        case 'closed':
          runtime.ended = true;
          tab.prompt = null;
          if (tab.kind === 'ssh' || runtime.deviceRemoved) {
            removeTab(tab);
            onClosed(`${tab.title}: ${event.error ?? (runtime.deviceRemoved
              ? 'Serial device removed.' : 'Remote shell ended.')}`);
          } else {
            tab.state = 'closed';
            tab.failure = event.error ?? 'Serial session ended.';
          }
          break;
      }
    });
    try {
      await invoke(kind === 'ssh' ? 'ssh_open' : 'serial_open', { id, request, events });
      runtime.started = true;
      if (runtime.ended) return;
      if (destroyed || !runtimes.has(id)) {
        await invoke('terminal_close', { id });
      } else if (runtime.size) {
        resize(tab, runtime.size, true);
      }
    } catch (error) {
      if (!destroyed && !runtime.ended && runtimes.has(id)) {
        if (tab.kind === 'ssh') {
          removeTab(tab);
          onClosed(`Could not open ${tab.title}: ${String(error)}`);
        } else {
          tab.prompt = null;
          tab.state = 'closed';
          tab.failure = String(error);
        }
      }
    } finally {
      if ('secret' in request) request.secret = null;
    }
  }

  function resize(tab: Tab, size: Size, force = false) {
    const runtime = runtimes.get(tab.id);
    if (tab.kind !== 'ssh' || !runtime) return;
    const previous = runtime.size;
    if (!force && previous && previous.cols === size.cols && previous.rows === size.rows
      && previous.pixelWidth === size.pixelWidth && previous.pixelHeight === size.pixelHeight) return;
    runtime.size = size;
    if (runtime.started && (tab.state === 'ready' || tab.state === 'connecting')) {
      void invoke('terminal_resize', { id: tab.id, size }).catch((error) => {
        if (tab.state === 'ready') tab.failure = String(error);
      });
    }
  }

  function control(tab: Tab, value: TerminalControl): Promise<boolean> {
    const runtime = runtimes.get(tab.id);
    if (!runtime || tab.state !== 'ready') return Promise.resolve(false);
    if (runtime.pending >= 32) {
      tab.failure = 'Terminal input queue is full. Wait before sending more input.';
      return Promise.resolve(false);
    }
    runtime.pending++;
    const run = runtime.control.then(async () => {
      if (tab.state !== 'ready') return false;
      try {
        await invoke('terminal_control', { id: tab.id, control: value });
        return true;
      } catch (error) {
        if (tab.state === 'ready') tab.failure = String(error);
        return false;
      }
    }).finally(() => { runtime.pending--; });
    runtime.control = run.then(() => {});
    return run;
  }

  async function input(tab: Tab, text: string, binary: boolean) {
    const serial = tab.kind === 'serial';
    const data = !binary && serial ? text.replace(/\r\n|\r|\n/g, endings[tab.lineEnding]) : text;
    if (data.length > 65536) { tab.failure = 'Paste at most 64 KiB of terminal input at a time.'; return; }
    const bytes = binary ? Uint8Array.from(data, (char) => char.charCodeAt(0)) : encoder.encode(data);
    if (bytes.length > 65536) { tab.failure = 'Paste at most 64 KiB of terminal input at a time.'; return; }
    if (!await control(tab, { kind: 'write', bytes: Array.from(bytes) })) return;
    if (serial && tab.localEcho && !binary) {
      // Do not execute ANSI control strings from the clipboard while echoing.
      const echo = text.replace(/[\x00-\x07\x0b\x0c\x0e-\x1e\x80-\x9f]/g, '')
        .replace(/[\x08\x7f]/g, '\b \b').replace(/\r\n|\r|\n/g, '\r\n');
      runtimes.get(tab.id)?.write?.(echo);
    }
  }

  async function decide(tab: Tab, decision: Decision) {
    if (!tab.prompt || tab.deciding) return;
    const fingerprint = tab.prompt.fingerprint;
    tab.deciding = true;
    try {
      await invoke('terminal_trust', { id: tab.id, fingerprint, decision });
      tab.prompt = null;
    } catch (error) { tab.failure = String(error); }
    finally { tab.deciding = false; }
  }

  function removeTab(tab: Tab) {
    tab.state = 'closed';
    runtimes.delete(tab.id);
    const index = tabs.findIndex((item) => item.id === tab.id);
    if (index === -1) return;
    tabs.splice(index, 1);
    if (active === tab.id) active = (tabs[index] ?? tabs[index - 1])?.id ?? '';
  }

  async function disconnect(tab: Tab) {
    const runtime = runtimes.get(tab.id);
    removeTab(tab);
    if (!destroyed && tab.kind === 'ssh') onClosed(`${tab.title}: Disconnected by you.`);
    // If the start invoke is still pending, its acknowledgement handles close.
    if (!runtime?.started || runtime.ended) return;
    try { await invoke('terminal_close', { id: tab.id }); }
    catch (error) { if (!destroyed) failure = `Could not disconnect ${tab.title}: ${String(error)}`; }
  }

  onDestroy(() => {
    destroyed = true;
    for (const tab of [...tabs]) void disconnect(tab);
  });
</script>

<header class="page-heading">
  <p class="eyebrow">NETWORK TOOLS</p>
  <h1>SSH / serial</h1>
  <p>Open interactive SSH and Linux serial connections in separate terminal tabs.</p>
</header>

<div class="controls" role="group" aria-label="New session type">
  <button type="button" class="secondary" aria-pressed={mode === 'ssh'} onclick={() => { mode = 'ssh'; }}>New SSH</button>
  <button type="button" class="secondary" aria-pressed={mode === 'serial'} onclick={() => { mode = 'serial'; }}>New serial</button>
</div>
{#if mode === 'ssh'}<SshForm {prefill} onOpen={(request) => void open('ssh', request)} />
{:else}<SerialForm onOpen={(request) => void open('serial', request)} />{/if}
{#if failure}<p class="notice error" role="alert">{failure}</p>{/if}

{#if tabs.length}
  <section class="panel" aria-label="Terminal sessions">
    <div class="controls tabbar" role="group" aria-label="Sessions">
      {#each tabs as tab (tab.id)}
        <div class="tab">
          <button class="secondary" type="button" aria-pressed={active === tab.id} onclick={() => { active = tab.id; }}>
            <span>{tab.title}</span>{#if tab.prompt} · Verify key{:else if tab.state === 'closed'} · Closed{/if}
          </button>
          <button class="secondary" type="button" aria-label={`Close ${tab.title}`} onclick={() => void disconnect(tab)}>×</button>
        </div>
      {/each}
    </div>
    {#each tabs as tab (tab.id)}
      <section aria-label={tab.title} hidden={active !== tab.id}>
        <div class="results-heading">
          <h2>{tab.kind === 'ssh' ? 'SSH' : 'Serial'} terminal</h2>
          <p class="hint" role="status">{tab.state === 'ready' ? 'Connected' : tab.state === 'closed' ? 'Disconnected' : 'Connecting…'}</p>
          <button type="button" class="secondary" onclick={() => void disconnect(tab)}>Disconnect</button>
        </div>
        {#if tab.prompt}
          <div class="notice" role="group" aria-label="Verify unknown SSH host key">
            <p role="alert">Unknown SSH host key for <strong>{tab.prompt.host}</strong>. Verify the fingerprint with the server administrator before trusting it.</p>
            <p><code>{tab.prompt.algorithm} · {tab.prompt.fingerprint}</code></p>
            <div class="controls">
              <button type="button" class="secondary" disabled={tab.deciding} onclick={() => void decide(tab, 'reject')}>Reject</button>
              <button type="button" class="secondary" disabled={tab.deciding} onclick={() => void decide(tab, 'once')}>Trust once</button>
              <button type="button" class="secondary" disabled={tab.deciding} onclick={() => void decide(tab, 'save')}>Trust and save</button>
            </div>
          </div>
        {/if}
        {#if tab.failure}<p class="notice error" role="alert">{tab.failure}</p>{/if}
        {#if tab.notice}<p class="notice" role="status">{tab.notice}</p>{/if}
        {#if tab.kind === 'serial'}
          <fieldset class="controls serial-controls" disabled={tab.state !== 'ready'}>
            <label class="choice"><input type="checkbox" bind:checked={tab.localEcho} /> Local echo</label>
            <label class="choice"><input type="checkbox" checked={tab.hex} onchange={async (event) => {
              const enabled = event.currentTarget.checked;
              if (await control(tab, { kind: 'hex', enabled })) tab.hex = enabled;
              else if (event.target instanceof HTMLInputElement) event.target.checked = tab.hex;
            }} /> Hex view</label>
            <label class="line-ending">Line ending
              <select bind:value={tab.lineEnding}><option value="cr">CR</option><option value="lf">LF</option><option value="crlf">CRLF</option></select>
            </label>
            <button type="button" class="secondary" onclick={() => void control(tab, { kind: 'break' })}>Send break</button>
          </fieldset>
        {/if}
        <Terminal active={visible && active === tab.id} enabled={tab.state === 'ready'} label={tab.title}
          onAttach={(write) => { const runtime = runtimes.get(tab.id); if (runtime) runtime.write = write ?? undefined; }}
          onInput={(data, binary) => void input(tab, data, binary)} onResize={(size) => resize(tab, size)} />
      </section>
    {/each}
  </section>
{/if}

<style>
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-block: 8px; }
  .tabbar, .serial-controls { padding-inline: 12px; }
  .tab { display: flex; max-width: 100%; }
  .tab span { overflow-wrap: anywhere; }
  button[aria-pressed='true'] { color: var(--accent); border-color: var(--accent); }
  .line-ending { display: inline-flex; gap: 6px; align-items: center; font-size: 13px; }
  .line-ending select { margin-top: 0; width: auto; }
</style>
