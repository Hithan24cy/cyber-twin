export type SecurityBadgeType =
  | 'SECURE'
  | 'VULNERABLE'
  | 'SCANNING'
  | 'REMEDIATION IN PROGRESS'
  | 'VERIFIED'
  | 'ACTION REQUIRED';

export interface SecurityScoreData {
  network_id: number;
  network_name: string;
  overall_score: number;
  previous_score: number | null;
  improvement_pct: number;
  category_breakdown: Record<string, { score: number; max: number }>;
  weights_config: Record<string, number>;
  remaining_vulnerabilities: number;
  unresolved_critical: number;
  failed_checks: number;
  unverified_checks: number;
  all_checks_passed: boolean;
  recommendations: string[];
  disclaimer: string;
  calculated_at?: string | null;
}

export interface VulnerabilityItem {
  id: number;
  vuln_uid: string;
  scan_id: number;
  network_id: number;
  device_id: number;
  device_name: string;
  device_ip: string;
  cve_id?: string | null;
  cvss_score: number;
  standard_ref: string;
  category: string;
  title: string;
  description: string;
  evidence: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  risk_score: number;
  possible_impact: string;
  recommended_fix: string;
  auto_fix_supported: boolean;
  remediation_action_key: string;
  expected_changes: string[];
  remediation_status: 'open' | 'in_progress' | 'resolved' | 'manual_required' | 'failed';
  status_badge: SecurityBadgeType;
  detected_at?: string | null;
  resolved_at?: string | null;
}

export interface MalwareResultItem {
  id: number;
  scan_uid: string;
  file_name: string;
  sha256_hash: string;
  file_type: string;
  file_size_bytes: number;
  scan_status: 'clean' | 'malicious' | 'suspicious' | 'quarantined' | 'restored';
  detection_reason: string;
  risk_level: 'Low' | 'Medium' | 'High' | 'Critical';
  recommended_action: string;
  static_indicators: string[];
  quarantined: boolean;
  scanned_at?: string | null;
}

export interface MonitorEventItem {
  id: number;
  event_uid: string;
  device_id?: number | null;
  device_name: string;
  device_ip: string;
  activity_type: string;
  severity: string;
  risk_score: number;
  model_confidence: number;
  assessment_score: number;
  explanation: string;
  recommended_response: string;
  status: string;
  detected_at?: string | null;
}

export interface RemediationItem {
  id: number;
  action_uid: string;
  vulnerability_id?: number | null;
  device_id?: number | null;
  action_type: string;
  title: string;
  expected_changes: string[];
  status: 'pending_approval' | 'applied' | 'verified' | 'rolled_back' | 'failed';
  error_message?: string | null;
  has_backup: boolean;
  created_at?: string | null;
  applied_at?: string | null;
}

export interface VerificationItem {
  id: number;
  verify_uid: string;
  before_score: number;
  after_score: number;
  checks_total: number;
  checks_passed: number;
  checks_failed: number;
  service_operational: boolean;
  summary: string;
  details: Record<string, unknown>;
  verified_at?: string | null;
}

export interface SecurityPolicyItem {
  network_id: number;
  active_profile: string;
  continuous_monitoring_enabled: boolean;
  scan_interval_seconds: number;
  auto_response_mode: 'manual' | 'approved_auto';
  response_rules: Record<string, unknown>;
  score_weights: Record<string, number>;
  last_continuous_scan_at?: string | null;
}
