export type AuthMethod = 'password' | 'key' | 'agent';
export type Endpoint = { host: string; port: number; user: string; authMethod: AuthMethod; keyPath: string | null };
export type Profile = Endpoint & { name: string; remember?: boolean };
export type SshRequest = { endpoint: Endpoint; secret: string | null; savedProfile: string | null; logPath: string | null };
export type SerialRequest = {
  settings: { port: string; baud: number; dataBits: number; parity: 'none' | 'odd' | 'even';
    stopBits: number; flowControl: 'none' | 'software' | 'hardware' };
  logPath: string | null;
  hex: boolean;
};
export type PortInfo = { path: string; vid: string | null; pid: string | null; product: string | null };
export type Size = { cols: number; rows: number; pixelWidth: number; pixelHeight: number };
export type Decision = 'reject' | 'once' | 'save';
export type LineEnding = 'cr' | 'lf' | 'crlf';
export type TerminalEvent =
  | { kind: 'ready' }
  | { kind: 'deviceRemoved' }
  | { kind: 'output'; bytes: number[] }
  | { kind: 'hostKey'; host: string; fingerprint: string; algorithm: string }
  | { kind: 'notice'; message: string }
  | { kind: 'closed'; error: string | null };

export type TerminalControl =
  | { kind: 'write'; bytes: number[] }
  | { kind: 'break' }
  | { kind: 'hex'; enabled: boolean };

export const baudRates = [9600, 19200, 38400, 57600, 115200] as const;
export const endings = { cr: '\r', lf: '\n', crlf: '\r\n' } as const;
