export const tools = ['LAN scanner', 'DNS lookup', 'Ping / traceroute', 'Port scanner',
  'SSH / serial', 'Local network', 'Subnet calculator'] as const;
export type Tool = typeof tools[number];
export type HostAction = 'ping' | 'trace' | 'ports' | 'reverseDns' | 'ssh';
export interface HostPrefill { action: HostAction; host: string }

const destinations: Record<HostAction, Tool> = {
  ping: 'Ping / traceroute', trace: 'Ping / traceroute', ports: 'Port scanner',
  reverseDns: 'DNS lookup', ssh: 'SSH / serial',
};

let route = $state<{ page: Tool; prefill: HostPrefill | null }>({ page: 'LAN scanner', prefill: null });
export const navigation = {
  get page() { return route.page; },
  get prefill() { return route.prefill; },
  select(page: Tool) { route = { page, prefill: null }; },
  openHost(action: HostAction, host: string) { route = { page: destinations[action], prefill: { action, host } }; },
};
