export interface SubnetResult {
  network: string;
  broadcast: string | null;
  firstHost: string;
  lastHost: string;
  hostCount: string;
  wildcard: string;
  mask: string;
  binaryAddress: string;
  binaryNetwork: string;
  binaryMask: string;
}

export interface CidrSummary {
  exact: string[];
  covering: string[];
}
