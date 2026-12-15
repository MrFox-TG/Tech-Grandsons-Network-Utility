export type ScanEvent<T> =
  | { kind: 'ready' }
  | { kind: 'started'; total: number; target: string | null }
  | { kind: 'rows'; rows: T[] }
  | { kind: 'finished'; cancelled: boolean };

export type PortStatus = 'open' | 'closed' | 'timedOut' | 'error';
export type PortPreset = 'custom' | 'common' | 'wellKnown';

export interface PortResult {
  port: number;
  service: string | null;
  status: PortStatus;
  latencyMs: number;
  banner: string | null;
  error: string | null;
}

export interface LanResult {
  ip: string;
  status: 'up' | 'noResponse';
  latencyMs: number | null;
  hostname: string | null;
  mac: string | null;
  vendor: string | null;
  openPorts: number[] | null;
}

/** The input is already parsed and canonicalized by Rust's IpAddr. */
export function ipSortKey(ip: string): string {
  const v4 = (s: string) => s.split('.').map((n) => Number(n));
  if (!ip.includes(':')) return `4${v4(ip).map((n) => n.toString(16).padStart(2, '0')).join('')}`;
  const addr = ip.replace(/\d+\.\d+\.\d+\.\d+$/, (text) => {
    const [a, b, c, d] = v4(text);
    return `${(a * 256 + b).toString(16)}:${(c * 256 + d).toString(16)}`;
  });
  const split = (part: string) => part ? part.split(':') : [];
  const [left, right] = addr.split('::');
  const head = split(left);
  const tail = right === undefined ? [] : split(right);
  const zeros = Array<string>(8 - head.length - tail.length).fill('0');
  return `6${[...head, ...zeros, ...tail].map((part) => part.padStart(4, '0')).join('')}`;
}

function csvCell(value: string | number | null): string {
  let text = value === null ? '' : String(value);
  // A PTR answer or vendor name can be untrusted spreadsheet input.
  if (/^\s*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

export function lanCsv(rows: LanResult[]): string {
  const fields = ['ip', 'status', 'latencyMs', 'hostname', 'mac', 'vendor', 'openPorts'] as const;
  return [
    fields.join(','),
    ...rows.map((row) => fields.map((field) => csvCell(field === 'openPorts' ? row.openPorts?.join(',') ?? null : row[field])).join(',')),
  ].join('\r\n') + '\r\n';
}
