export const recordTypes = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'SRV', 'CAA', 'PTR'] as const;
export type RecordType = typeof recordTypes[number];
export type Protocol = 'udp' | 'tcp';
export type ResolverChoice = 'system' | 'cloudflare' | 'google' | 'quad9' | 'custom';

export interface DnsResult {
  queryName: string;
  resolver: ResolverChoice;
  protocol: Protocol;
  elapsedMs: number;
  answers: {
    recordType: RecordType;
    resolverIp: string | null;
    protocol: Protocol;
    elapsedMs: number;
    status: string;
    error: string | null;
    records: { name: string; recordType: string; ttl: number; value: string }[];
  }[];
}
