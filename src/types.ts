export type RequirementStatus =
  | 'IMPLEMENTED'
  | 'PARTIAL'
  | 'MISSING_EVIDENCE'
  | 'NEEDS_REVIEW'
  | 'REVALIDATION_REQUIRED';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: string;
}

export interface ProjectSummary {
  id: string;
  name: string;
  description: string;
  languages: string[];
  is_demo: boolean;
  created_at: string;
  updated_at: string;
  latest_run: {
    id: string;
    status: string;
    started_at: string;
    completed_at: string | null;
    duration_ms: number;
    files_analyzed: number;
    total_requirements: number;
    implemented_count: number;
    partial_count: number;
    missing_count: number;
    review_count: number;
    coverage_score: number;
  } | null;
}

export interface DashboardData {
  totals: {
    projects: number;
    totalRequirements: number;
    implemented: number;
    partial: number;
    missingEvidence: number;
    needsReview: number;
    revalidationRequired?: number;
    overallCoverage: number;
  };
  severityDistribution: Record<Severity, number>;
  recentScans: Array<{
    id: string;
    project_id: string;
    project_name: string;
    is_demo: number;
    status: string;
    started_at: string;
    duration_ms: number;
    files_analyzed: number;
    total_requirements: number;
    coverage_score: number;
  }>;
}

export interface RequirementRow {
  id: string;
  req_code: string;
  title: string;
  description: string;
  category: string;
  priority: string;
  source_reference: string;
  verification_criteria: string;
  status: RequirementStatus;
  confidence: string;
  rationale: string;
  created_at: string;
}

export interface CodeEvidenceRow {
  id: string;
  requirement_id: string | null;
  file_path: string;
  symbol_name: string;
  symbol_type: string;
  line_start: number;
  line_end: number;
  snippet: string;
  evidence_type: string;
  control_name: string;
  confidence: string;
  explanation: string;
}

export interface SecurityFindingRow {
  id: string;
  finding_code: string;
  requirement_id: string | null;
  requirement_code: string | null;
  category: string;
  severity: Severity;
  origin: 'CONFIRMED_SCANNER' | 'AI_HYPOTHESIS';
  rule_id: string;
  file_path: string;
  line_start: number;
  line_end: number;
  snippet: string;
  explanation: string;
  confidence: string;
  remediation: string;
  validation_test: string;
}

export interface TraceabilityRow {
  id: string;
  source_node_id: string;
  source_type: 'REQUIREMENT' | 'CONTROL' | 'FILE' | 'EVIDENCE' | 'TEST';
  source_label: string;
  target_node_id: string;
  target_type: 'REQUIREMENT' | 'CONTROL' | 'FILE' | 'EVIDENCE' | 'TEST';
  target_label: string;
  relationship: string;
  metadata: Record<string, unknown>;
}

export interface ProjectDetailResponse {
  project: {
    id: string;
    name: string;
    description: string;
    languages: string[];
    is_demo: boolean;
    created_at: string;
    updated_at: string;
  };
  documents: Array<{
    id: string;
    filename: string;
    file_type: string;
    size_bytes: number;
    sha256: string;
    created_at: string;
  }>;
  latest_run: {
    id: string;
    status: string;
    started_at: string;
    completed_at: string | null;
    duration_ms: number;
    files_analyzed: number;
    total_requirements: number;
    implemented_count: number;
    partial_count: number;
    missing_count: number;
    review_count: number;
    coverage_score: number;
    ai_provider: string;
    semgrep_available: boolean;
    limitations: string[];
    summary: {
      severityDistribution?: Record<string, number>;
      categoryBreakdown?: Array<{
        category: string;
        implemented: number;
        partial: number;
        missing: number;
        review: number;
      }>;
      analyzedFiles?: string[];
    };
  } | null;
  requirements: RequirementRow[];
  evidence: CodeEvidenceRow[];
  findings: SecurityFindingRow[];
  traceability: TraceabilityRow[];
}

export interface ChangedFileDiff {
  file_path: string;
  change_type: 'ADDED' | 'MODIFIED' | 'REMOVED';
  language: string;
  previous_sha256: string | null;
  current_sha256: string | null;
  lines_added: number;
  lines_removed: number;
  diff_hunk: string;
}

export interface AffectedFunctionDiff {
  file_path: string;
  symbol_name: string;
  symbol_kind: string;
  change_type: 'ADDED' | 'MODIFIED' | 'REMOVED';
  previous_lines: string | null;
  current_lines: string | null;
  before_snippet: string | null;
  after_snippet: string | null;
  categories: string[];
}

export interface BeforeAfterEvidencePair {
  req_code: string;
  requirement_title: string;
  file_path: string;
  symbol_name: string;
  change_type: 'ADDED' | 'MODIFIED' | 'REMOVED';
  before_snippet: string | null;
  after_snippet: string | null;
  before_lines: string | null;
  after_lines: string | null;
}

export interface DriftFindingDelta {
  finding_code: string;
  rule_id: string;
  severity: Severity;
  category: string;
  file_path: string;
  line_start: number;
  explanation: string;
  snippet: string;
}

export interface TargetedCheckResult {
  file_path: string;
  symbols_scanned: number;
  findings_detected: number;
  status: 'FINDINGS_DETECTED' | 'NO_STATIC_FINDINGS';
  summary: string;
}

export interface RevalidationItem {
  id: string;
  requirement_id: string;
  req_code: string;
  requirement_title: string;
  category: string;
  current_requirement_status: RequirementStatus;
  previous_status: string;
  detected_status: string;
  revalidation_state: 'PENDING_REVALIDATION' | 'REVALIDATED_PASS' | 'REVALIDATED_GAP' | 'MANUAL_REVIEW_NEEDED';
  affected_files: string[];
  affected_functions: string[];
  targeted_check_summary: string;
  revalidated_at: string | null;
  revalidated_by: string | null;
}

export interface DriftReportDetail {
  id: string;
  project_id: string;
  previous_run_id: string;
  current_run_id: string;
  changed_files_count: number;
  affected_functions_count: number;
  impacted_requirements_count: number;
  new_findings_count: number;
  resolved_findings_count: number;
  pending_revalidation_count: number;
  changed_files: ChangedFileDiff[];
  affected_functions: AffectedFunctionDiff[];
  impacted_requirements: Array<{
    requirement_id: string;
    req_code: string;
    title: string;
    category: string;
    previous_status: string;
    detected_status: string;
    affected_files: string[];
    affected_functions: string[];
    reason: string;
  }>;
  new_findings: DriftFindingDelta[];
  resolved_findings: DriftFindingDelta[];
  before_after_evidence: BeforeAfterEvidencePair[];
  targeted_checks: TargetedCheckResult[];
  created_at: string;
}

export interface DriftDashboardResponse {
  latest_drift: DriftReportDetail | null;
  revalidation_items: RevalidationItem[];
  drift_history: Array<{
    id: string;
    previous_run_id: string;
    current_run_id: string;
    changed_files_count: number;
    impacted_requirements_count: number;
    new_findings_count: number;
    resolved_findings_count: number;
    pending_revalidation_count: number;
    created_at: string;
  }>;
  analysis_history: Array<{
    id: string;
    status: string;
    started_at: string;
    completed_at: string | null;
    duration_ms: number;
    files_analyzed: number;
    total_requirements: number;
    implemented_count: number;
    partial_count: number;
    missing_count: number;
    review_count: number;
    revalidation_count: number;
    coverage_score: number;
  }>;
  audit_trail: Array<{
    id: string;
    user_id: string | null;
    action: string;
    resource_type: string;
    resource_id: string | null;
    details: Record<string, unknown>;
    created_at: string;
  }>;
}

