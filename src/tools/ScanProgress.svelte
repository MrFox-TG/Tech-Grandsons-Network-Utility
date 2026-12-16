<script lang="ts">
  let { busy, cancelling, cancelled, done, total, items }: {
    busy: boolean; cancelling: boolean; cancelled: boolean; done: number; total: number; items: string;
  } = $props();
</script>

{#if busy || total > 0 || cancelled}
  <div class="scan-progress">
    <p class="hint" role="status">{cancelling ? 'Cancelling…' : busy ? total ? 'Scanning…' : 'Preparing scan…' : cancelled ? 'Cancelled.' : done === total ? 'Scan complete.' : 'Scan stopped.'}</p>
    {#if total > 0}
      <progress max={total} value={done} aria-label={`${items} scanned`}></progress>
      <p class="hint">{done.toLocaleString()} / {total.toLocaleString()} {items} checked</p>
    {/if}
  </div>
{/if}

<style>
  .scan-progress { padding: 0 16px 12px; }
  progress { display: block; width: 100%; margin: 4px 0; accent-color: var(--accent); }
</style>
