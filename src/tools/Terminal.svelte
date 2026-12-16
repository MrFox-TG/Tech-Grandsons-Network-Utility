<script lang="ts">
  import { onMount } from 'svelte';
  import { Terminal as Xterm } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import '@xterm/xterm/css/xterm.css';
  import type { Size } from './terminal';

  interface Props {
    active: boolean;
    enabled: boolean;
    label: string;
    onInput: (data: string, binary: boolean) => void;
    onResize: (size: Size) => void;
    onAttach: (write: ((bytes: Uint8Array | string) => void) | null) => void;
  }
  let { active, enabled, label, onInput, onResize, onAttach }: Props = $props();
  let container: HTMLDivElement;
  let surface: HTMLDivElement;
  let terminal = $state.raw<Xterm>();
  let fit = $state.raw<FitAddon>();

  function resize() {
    if (!active || !terminal || !fit || !container.clientWidth || !container.clientHeight) return;
    fit.fit();
    const limit = (n: number) => Math.min(65535, n);
    onResize({ cols: limit(terminal.cols), rows: limit(terminal.rows),
      pixelWidth: limit(container.clientWidth), pixelHeight: limit(container.clientHeight) });
  }

  onMount(() => {
    const instance = new Xterm({
      cursorBlink: true,
      scrollback: 3000,
      fontFamily: '"IBM Plex Mono", "DejaVu Sans Mono", monospace',
      theme: { background: '#121718', foreground: '#eef1ef', cursor: '#ade3c7' },
    });
    const addon = new FitAddon();
    instance.loadAddon(addon);
    instance.open(surface);
    instance.onData((data) => { if (enabled) onInput(data, false); });
    instance.onBinary((data) => { if (enabled) onInput(data, true); });
    onAttach((bytes) => instance.write(bytes));
    terminal = instance;
    fit = addon;
    const observer = new ResizeObserver(resize);
    observer.observe(container);
    return () => { observer.disconnect(); onAttach(null); instance.dispose(); };
  });

  $effect(() => {
    if (terminal) terminal.options.disableStdin = !enabled;
  });

  $effect(() => {
    if (active && terminal && fit) {
      const frame = requestAnimationFrame(resize);
      return () => cancelAnimationFrame(frame);
    }
  });
</script>

<div class="terminal" role="group" aria-label={label} bind:this={container}>
  <div class="surface" bind:this={surface}></div>
</div>

<style>
  .terminal { height: clamp(18rem, 55vh, 44rem); min-width: 0; background: var(--field); padding: 8px; overflow: hidden; }
  .surface { height: 100%; }
</style>
