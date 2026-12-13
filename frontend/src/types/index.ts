export interface User {
  id: number;
  email: string;
  full_name: string;
  role: string;
  operator_id?: string;
  is_email_verified?: boolean;
  is_active: boolean;
  theme_preference: string;
  notifications_enabled: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface VirtualDevice {
  id: number;
  device_uid: string;
  network_id: number;
  name: string;
  device_type:
    | 'router'
    | 'firewall'
    | 'switch'
    | 'server'
    | 'web_server'
    | 'database_server'
    | 'database'
    | 'desktop_pc'
    | 'laptop'
    | 'access_point'
    | 'client'
    | 'admin_workstation'
    | 'gateway';
  ip_address: string;
  mac_address?: string;
  operating_system?: string;
  origin_source?: 'simulated' | 'imported' | 'discovered';
  connection_status?: 'online' | 'offline' | 'disconnected';
  status: 'normal' | 'suspicious' | 'isolated';
  risk_score: number;
  packet_rate: number;
  bandwidth_mbps: number;
  cpu_load: number;
  open_ports: number[];
  pos_x: number;
  pos_y: number;
  is_demo: boolean;
}

export interface NetworkConnection {
  id: number;
  network_id: number;
  source_device_id: number;
  target_device_id: number;
  link_type: string;
  bandwidth_limit_mbps: number;
  latency_ms: number;
  status: 'active' | 'throttled' | 'blocked';
}

export interface VirtualNetworkDetail {
  id: number;
  name: string;
  description?: string;
  subnet_cidr: string;
  is_active: boolean;
  is_demo: boolean;
  devices: VirtualDevice[];
  connections: NetworkConnection[];
  graph_stats: {
    total_nodes: number;
    total_links: number;
    active_links: number;
    connected_components: number;
    normal_devices: number;
    suspicious_devices: number;
    isolated_devices: number;
    chokepoint_centrality: Record<string, number>;
  };
}

export interface SimulationSession {
  id: number;
  session_uid: string;
  network_id: number;
  target_device_id?: number | null;
  attack_type: 'brute_force' | 'port_scan' | 'ddos_traffic' | 'data_exfiltration';
  attack_name: string;
  intensity: 'low' | 'medium' | 'high' | 'critical';
  duration_seconds: number;
  status: 'pending' | 'running' | 'paused' | 'completed' | 'stopped';
  progress_pct: number;
  active_defences: string[];
  total_requests: number;
  blocked_requests: number;
  peak_packet_rate: number;
  peak_server_load: number;
  avg_risk_score: number;
  logs: Array<{
    tick: number;
    timestamp: string;
    message: string;
    risk_score: number;
    severity: string;
    blocked: boolean;
  }>;
  results_summary: Record<string, unknown>;
  is_demo: boolean;
  started_at?: string | null;
  ended_at?: string | null;
  created_at: string;
}

export interface DetectedAnomaly {
  id: number;
  threat_uid: string;
  network_id: number;
  simulation_id?: number | null;
  device_id?: number | null;
  device_name?: string | null;
  device_ip?: string | null;
  is_anomalous: boolean;
  predicted_category: string;
  risk_score: number;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  anomaly_score: number;
  classifier_confidence: number;
  feature_snapshot: Record<string, number>;
  explanation: string;
  recommended_action: string;
  status: 'open' | 'investigated' | 'mitigated';
  is_demo: boolean;
  detected_at: string;
}

export interface DefenceTestResult {
  id: number;
  test_uid: string;
  network_id: number;
  baseline_simulation_id?: number | null;
  target_device_id?: number | null;
  defence_type: string;
  defence_name: string;
  original_traffic_level: number;
  defended_traffic_level: number;
  blocked_requests: number;
  total_requests: number;
  remaining_suspicious_activity: number;
  original_server_load: number;
  defended_server_load: number;
  original_risk_score: number;
  defended_risk_score: number;
  effectiveness_pct: number;
  security_improvement_pct: number;
  verdict: string;
  notes: string;
  is_demo: boolean;
  tested_at: string;
}

export interface SecurityReportItem {
  id: number;
  report_uid: string;
  title: string;
  network_id?: number | null;
  report_format: 'pdf' | 'csv';
  summary_data: Record<string, unknown>;
  created_at: string;
}

export interface DashboardSummary {
  network_id: number | null;
  network_name: string;
  contains_demo_data: boolean;
  demo_only: boolean;
  kpis: {
    total_devices: number;
    active_connections: number;
    simulations_completed: number;
    detected_anomalies: number;
    critical_threats: number;
    network_risk_score: number;
    successful_defence_tests: number;
  };
  charts: {
    simulations_by_category: Array<{ category: string; count: number }>;
    severity_distribution: Array<{ severity: string; count: number }>;
    anomaly_history: Array<{ time: string; risk_score: number; anomaly_score: number; category: string; is_demo: boolean }>;
    defence_comparison: Array<{ name: string; before_risk: number; after_risk: number; effectiveness: number; is_demo: boolean }>;
  };
  activity_feed: Array<{
    id: string;
    kind: string;
    title: string;
    detail: string;
    is_demo: boolean;
    timestamp: string;
  }>;
  audit_trail: Array<{
    id: number;
    action: string;
    resource: string;
    details?: string | null;
    timestamp: string;
  }>;
}
