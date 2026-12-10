export interface WorkspaceSummary {
  id: string;
  slug: string;
  name: string;
  description?: string;
  retention_days?: number;
  role?: string;
  is_active?: boolean;
}

export interface SessionProfile {
  id: string;
  email: string;
  full_name: string;
  active_workspace: WorkspaceSummary;
  role: "Administrator" | "Security Analyst" | "Viewer" | string;
  permissions: string[];
  workspaces: WorkspaceSummary[];
  csrf_token: string;
  demo_environment: boolean;
}

export interface EventSummary {
  id: string;
  provider_event_id: string;
  event_time: string;
  event_source: string;
  event_name: string;
  event_category: string;
  outcome: string;
  error_code: string;
  principal_id: string;
  identity_arn: string;
  identity_type: string;
  source_ip: string;
  region: string;
  account_id: string;
  mfa_authenticated: string;
  ocsf_class_uid: number;
  ocsf_class_name: string;
  is_triggering_evidence?: boolean;
}

export interface EventDetail extends EventSummary {
  user_agent: string;
  identity_name: string;
  access_key_id_masked: string;
  read_only: boolean | null;
  management_event: boolean;
  request_parameters: Record<string, unknown>;
  response_elements: Record<string, unknown>;
  affected_resources: string[];
  ocsf_payload: Record<string, unknown>;
  sanitized_raw: Record<string, unknown>;
  normalization_version: string;
  source_metadata: Record<string, unknown>;
}

export interface MitreMapping {
  technique_id: string;
  technique_name: string;
  tactic: string;
  url?: string;
}

export interface RiskFactor {
  factor: string;
  label: string;
  weight_max: number;
  contribution: number;
  evidence: string;
}

export interface RiskBreakdown {
  model_version: string;
  risk_score: number;
  risk_level: string;
  factors: RiskFactor[];
  assumptions: string[];
  confidence_limitations: string[];
}

export interface FindingRow {
  id: string;
  rule_id: string;
  rule_name: string;
  rule_version: string;
  title: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational" | string;
  confidence: number;
  risk_score: number;
  status: "New" | "Acknowledged" | "Investigating" | "Resolved" | "False Positive";
  first_observed_at: string;
  last_observed_at: string;
  associated_principal: string;
  associated_arn: string;
  source_ip: string;
  related_resources: string[];
  mitre_techniques: MitreMapping[];
  assigned_to_user_id: string | null;
  assigned_to_email: string | null;
}

export interface AttackPathItem {
  path_id: string;
  source_arn: string;
  source_label: string;
  source_type: string;
  target_arn: string;
  target_label: string;
  access_mode: "direct" | "transitive";
  hop_count: number;
  certainty: string;
  permissions_involved: string[];
  nodes: string[];
  steps: string[];
  disclaimer: string;
}

export interface InvestigationBundle {
  report_schema: string;
  generated_at: string;
  finding: {
    id: string;
    rule_id: string;
    rule_name: string;
    rule_version: string;
    title: string;
    severity: string;
    confidence: number;
    confidence_rationale: string;
    risk_score: number;
    risk_breakdown: RiskBreakdown;
    status: FindingRow["status"];
    first_observed_at: string;
    last_observed_at: string;
    associated_principal: string;
    associated_arn: string;
    source_ip: string;
    related_resources: string[];
    explanation: string;
    evidence_summary: Record<string, unknown>;
    recommended_steps: string[];
    mitre_techniques: MitreMapping[];
    assigned_to: { id: string; email: string; full_name: string } | null;
    resolution_summary: string;
    resolved_at: string | null;
  };
  triggering_events: EventSummary[];
  timeline: EventSummary[];
  identity_context: {
    id: string;
    name: string;
    arn: string;
    entity_type: string;
    privilege_level: string;
    risk_score: number;
    risk_factors: Array<{ factor: string; detail: string }>;
    attached_policies: string[];
    group_memberships: string[];
    permission_boundary_arn: string;
    last_used_at: string | null;
  } | null;
  attack_paths: AttackPathItem[];
  notes: Array<{
    id: string;
    note_type: string;
    body: string;
    author_email: string;
    author_name: string;
    created_at: string;
  }>;
  limitations: string[];
}

export interface GraphNodePayload {
  id: string;
  label: string;
  entity_type: string;
  privilege_level: string;
  risk_score: number;
  is_high_risk: boolean;
  account_id: string;
  details: Record<string, unknown>;
}

export interface GraphEdgePayload {
  id: string;
  source: string;
  target: string;
  edge_type: string;
  certainty: string;
  is_direct: boolean;
  actions: string[];
  conditions: string[];
  reasoning: string;
}

export interface AttackGraphResponse {
  loaded: boolean;
  generated_at?: string;
  nodes: GraphNodePayload[];
  edges: GraphEdgePayload[];
  attack_paths: AttackPathItem[];
  limitations: string[];
}

export interface DetectionRuleItem {
  id: string;
  rule_id: string;
  name: string;
  description: string;
  severity: string;
  enabled: boolean;
  version: string;
  versions_recorded: number;
  rule_type: string;
  threshold_override: number | null;
  window_seconds_override: number | null;
  mitre_mappings: MitreMapping[];
  references: string[];
  recommended_steps: string[];
  false_positive_notes: string[];
  required_fields: string[];
  default_correlation: { threshold?: number; window_seconds?: number } | null;
  findings_count: number;
  last_triggered_at: string | null;
}

export interface IngestionJobItem {
  id: string;
  source_name: string;
  source_format: string;
  status: string;
  total_records: number;
  processed_records: number;
  duplicate_records: number;
  failed_records: number;
  findings_generated: number;
  error_details: Array<{ record_index: number; error: string }>;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}
