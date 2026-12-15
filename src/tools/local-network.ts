export interface Route {
  interface: string;
  destination: string;
  source: string | null;
  gateway: string | null;
  metric: number;
}

export interface LocalDetails {
  hostname: string;
  interfaces: {
    name: string;
    state: string;
    mac: string | null;
    mtu: number | null;
    addresses: string[];
  }[];
  routes: Route[];
  defaultRoutes: Route[];
  dnsServers: string[];
  resolvedStub: boolean;
  resolvedUpstream: string[];
  warnings: string[];
}

export type PublicIps = Record<'ipv4' | 'ipv6', { address: string | null; error: string | null }>;
