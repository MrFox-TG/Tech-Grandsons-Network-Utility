import { Channel, invoke, isTauri } from '@tauri-apps/api/core';
import type { ScanEvent } from './scans';

interface ActiveRun {
  id: string;
  ready: boolean;
  cancelRequested: boolean;
}

/** Keep IPC handling and the ready/cancel handshake identical for both tools. */
export class Scan<Row> {
  rows = $state.raw<Row[]>([]);
  total = $state(0);
  target = $state<string | null>(null);
  busy = $state(false);
  cancelling = $state(false);
  cancelled = $state(false);
  failure = $state('');

  private active: ActiveRun | null = null;
  private pending: Row[] = [];
  private frame: number | null = null;
  private disposed = false;

  constructor(private onRows?: (rows: Row[]) => void) {}

  async start(command: 'scan_tcp_ports' | 'scan_lan', request: object) {
    if (this.active || this.disposed) return;
    this.failure = '';
    this.rows = [];
    this.total = 0;
    this.target = null;
    this.cancelled = false;
    if (!isTauri()) {
      this.failure = 'Open the desktop app to run scans.';
      return;
    }
    const id = Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-');
    const active = { id, ready: false, cancelRequested: false };
    this.active = active;
    this.busy = true;
    const progress = new Channel<ScanEvent<Row>>((event) => {
      if (this.active !== active) return;
      if (event.kind === 'ready') {
        active.ready = true;
        if (active.cancelRequested) void this.sendCancel(active);
      } else if (!this.disposed) {
        switch (event.kind) {
          case 'started':
            this.total = event.total;
            this.target = event.target;
            break;
          case 'rows':
            this.pending.push(...event.rows);
            if (this.frame === null) this.frame = requestAnimationFrame(() => this.flush());
            break;
          case 'finished':
            // Channel events are ordered; the invoke acknowledgement can race them.
            this.cancelled = event.cancelled;
            this.finish();
            break;
        }
      }
    });
    try {
      await invoke(command, { request, scanId: id, progress });
    } catch (error) {
      if (this.active !== active || this.disposed) return;
      this.failure = String(error);
      this.finish();
    }
  }

  cancel() {
    const active = this.active;
    if (!active || active.cancelRequested) return;
    active.cancelRequested = true;
    this.cancelling = true;
    if (active.ready) void this.sendCancel(active);
  }

  dispose() {
    this.disposed = true;
    this.cancel();
    if (this.frame !== null) cancelAnimationFrame(this.frame);
    this.pending = [];
  }

  private async sendCancel(active: ActiveRun) {
    try {
      await invoke('cancel_network_scan', { scanId: active.id });
    } catch (error) {
      if (this.active !== active || this.disposed) return;
      active.cancelRequested = false;
      this.cancelling = false;
      this.failure = `Could not cancel the scan: ${String(error)}`;
    }
  }

  private flush() {
    if (this.frame !== null) cancelAnimationFrame(this.frame);
    this.frame = null;
    if (this.pending.length) {
      this.rows = this.rows.concat(this.pending);
      this.onRows?.(this.pending);
      this.pending = [];
    }
  }

  private finish() {
    this.flush();
    this.active = null;
    this.busy = false;
    this.cancelling = false;
  }
}
