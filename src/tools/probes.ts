export type Family = 'auto' | 'v4' | 'v6';

export interface ProbeStats {
  sent: number;
  received: number;
  lossPercent: number;
  minMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  jitterMs: number | null;
}

export interface PingUpdate {
  address: string;
  rawSocket: boolean;
  sequence: number;
  rttMs: number | null;
  error: string | null;
  stats: ProbeStats;
}

export interface TraceHop {
  address: string;
  ttl: number;
  cycle: number;
  probes: {
    ip: string | null;
    hostname: string | null;
    outcome: 'hop' | 'destination' | 'unreachable' | 'timeout' | 'error';
    rttMs: number | null;
    detail: string | null;
  }[];
  stats: ProbeStats;
}

export type RunEvent =
  | { kind: 'started' }
  | { kind: 'update'; data: PingUpdate | TraceHop }
  | { kind: 'finished'; data: { cancelled: boolean; reached: boolean | null; error: string | null } };

let nextRun = 0;
export function nextRunId(): number {
  return ++nextRun;
}

export function latency(ms: number | null): string {
  return ms === null ? '—' : `${ms.toFixed(2)} ms`;
}
