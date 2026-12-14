export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus =
  | "open" | "acknowledged" | "in_progress" | "mitigated" | "resolved" | "accepted_risk" | "false_positive";

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }

export interface User {
  id: string; organization_id: string; email: string; full_name: string; role: string; is_active: boolean; created_at: string;
}
export interface Organization { id: string; name: string; slug: string }
export interface Environment { id: string; organization_id: string; name: string; description: string; environment_type: string }
export interface Zone {
  id: string; environment_id: string; name: string; zone_type: string; cidr_ranges: string[];
  firewall_aliases: string[]; trust_level: number; description: string;
}
export interface Scope {
  id: string; environment_id: string; name: string; allowed_cidrs: string[]; allowed_hostnames: string[];
  excluded_cidrs: string[]; allow_public_ips: boolean; max_rate: number; approved_at: string | null;
  is_active: boolean; authorization_reference: string; valid_until: string | null;
}
export interface Asset {
  id: string; environment_id: string; hostname: string; ip_address: string; mac_address: string | null; asset_type: string;
  operating_system: string; network_zone_id: string | null; business_owner: string; technical_owner: string;
  business_criticality: number; internet_exposed: boolean; lifecycle_status: string; authorized: boolean; tags: string[];
  first_discovered_at: string; last_seen_at: string; last_assessed_at: string | null;
}
export interface Service {
  id: string; port: number; protocol: string; service_name: string; product: string; service_version: string; cpe: string;
  detection_source: string;
}
export interface RiskFactor { factor: string; value: unknown; contribution: number; note: string }
export interface PathStep {
  from: string; to: string; ports: number[]; evidence_type: string; confidence: string;
  reference: Record<string, string>; vulnerabilities?: { finding_id: string; title: string; cve: string | null; severity: Severity }[];
}
export interface Finding {
  id: string; environment_id: string; finding_type: string; check_id: string; title: string; description: string;
  severity: Severity; contextual_risk_score: number | null; risk_factors: RiskFactor[]; confidence: string;
  status: FindingStatus; evidence: Record<string, unknown> & { path?: PathStep[]; alternate_paths?: string[]; affected_count?: number; affected_assets?: { id: string; name: string; ip: string }[] };
  remediation: string; asset_id: string | null; vulnerability_id: string | null; firewall_device_id: string | null;
  source: string; owner: string; first_detected_at: string; last_detected_at: string;
}
export interface FindingDetail {
  finding: Finding;
  vulnerability: { cve_id: string | null; cvss_score: number | null; epss_score: number | null; kev_status: boolean; references: string[] } | null;
  history: { from: string | null; to: string; comment: string; at: string }[];
  relationships: { finding_id: string; related_finding_id: string; type: string }[];
  controls: { mapping_id: string; framework: string; control_id: string; title: string; assessment_status: string }[];
  remediation_tasks: { id: string; status: string; due_date: string | null; remediation_description: string }[];
}
export interface Firewall {
  id: string; environment_id: string; vendor: string; hostname: string; model: string; management_ip: string;
  configuration_version: number; last_imported_at: string | null;
  last_collected_at: string | null; last_collection_error: string;
}
export interface FirewallConnection {
  url?: string; username?: string; method?: string; verify_tls?: boolean; scope_id?: string; has_secret: boolean; methods: string[];
}
export interface Rule {
  id: string; sequence: number; rule_identifier: string; rule_set: string; source: string[]; destination: string[];
  source_zones: string[]; destination_zones: string[]; ports: string[]; action: string; enabled: boolean;
  logging_enabled: boolean; description: string;
}
export interface Assessment {
  id: string; assessment_type: string; status: string; targets: string[]; result_summary: Record<string, unknown>;
  configuration?: { plugin?: string; batch?: { id: string; index: number; count: number } };
  error: string; started_at: string | null; completed_at: string | null; created_at: string;
}
export interface Summary {
  total_assets: number; active_assets: number; authorized_assets: number; internet_facing_assets: number;
  open_vulnerabilities: number; critical: number; high: number; medium: number; low: number; firewall_findings: number;
  segmentation_findings: number; unresolved_exposure_paths: number; posture_score: number; posture_score_note: string;
}
export interface Report { id: string; environment_id: string; report_type: string; format: string; title: string; generated_at: string }
