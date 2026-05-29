export interface FlowEntry {
  source: string
  destination: string
  protocol: string
  packets: number
  bytes: number
  last_seen: number
}

export interface TopologyNode {
  id: string
  label: string
  type: 'local' | 'private' | 'public'
}

export interface TopologyEdge {
  source: string
  target: string
  value: number
  protocol: string
  packets: number
}

export interface TopologyData {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
}

export interface HeatmapPoint {
  source: string
  destination: string
  bytes: number
  packets: number
}

export interface StatsSummary {
  totalFlows: number
  totalPackets: number
  totalBytes: number
  topProtocols: Array<{ name: string; value: number }>
}

export enum AlertType {
  SYN_FLOOD = 1,
}

export interface AttackAlert {
  Type: AlertType
  Saddr: number
  SynCount: number
  Timestamp: number
}

export interface BannedIP {
  IP: string
  Reason: string
  BannedAt: string
  ExpiresAt: string
  SynCount: number
}
