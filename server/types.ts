export type SecurityCategory =
  | 'Authentication'
  | 'Authorization'
  | 'Password Security'
  | 'Data Encryption'
  | 'Input Validation'
  | 'Session Management'
  | 'API Security'
  | 'Sensitive Data Protection'
  | 'Logging and Monitoring';

export type RequirementPriority = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type RequirementStatus =
  | 'IMPLEMENTED'
  | 'PARTIAL'
  | 'MISSING_EVIDENCE'
  | 'NEEDS_REVIEW'
  | 'REVALIDATION_REQUIRED';

export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type FindingOrigin = 'CONFIRMED_SCANNER' | 'AI_HYPOTHESIS';

export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';

export interface UserRecord {
  id: string;
  email: string;
  name: string;
  password_hash: string;
  role: string;
  created_at: string;
}

export interface ProjectRecord {
  id: string;
  user_id: string;
  name: string;
  description: string;
  languages: string[];
  is_demo: boolean;
  created_at: string;
  updated_at: string;
}

export interface DocumentRecord {
  id: string;
  project_id: string;
  filename: string;
  file_type: 'txt' | 'pdf' | 'zip';
  size_bytes: number;
  sha256: string;
  raw_text: string | null;
  created_at: string;
}

export interface ExtractedRequirement {
  id?: string;
  req_code: string;
  title: string;
  description: string;
  category: SecurityCategory;
  priority: RequirementPriority;
  source_reference: string;
  verification_criteria: string;
}

export interface RequirementRecord extends ExtractedRequirement {
  id: string;
  project_id: string;
  run_id: string;
  status: RequirementStatus;
  confidence: ConfidenceLevel;
  rationale: string;
  created_at: string;
}

export interface CodeEvidenceItem {
  id?: string;
  requirement_id?: string | null;
  file_path: string;
  symbol_name: string;
  symbol_type: string;
  line_start: number;
  line_end: number;
  snippet: string;
  evidence_type: 'IMPLEMENTATION' | 'PARTIAL_CONTROL' | 'TEST_EVIDENCE' | 'SECURITY_SIGNAL';
  control_name: string;
  confidence: ConfidenceLevel;
  explanation: string;
}

export interface SecurityFindingItem {
  id?: string;
  finding_code: string;
  requirement_id: string | null;
  requirement_code?: string | null;
  category: SecurityCategory;
  severity: FindingSeverity;
  origin: FindingOrigin;
  rule_id: string;
  file_path: string;
  line_start: number;
  line_end: number;
  snippet: string;
  explanation: string;
  confidence: ConfidenceLevel;
  remediation: string;
  validation_test: string;
}

export interface TraceabilityEdge {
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

export interface AnalysisRunRecord {
  id: string;
  project_id: string;
  status: 'PENDING' | 'PARSING' | 'ANALYZING' | 'MAPPING' | 'COMPLETED' | 'FAILED';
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
  summary: Record<string, unknown>;
}

export interface AstSymbol {
  name: string;
  kind: 'function' | 'async_function' | 'class' | 'route' | 'test';
  file_path: string;
  line_start: number;
  line_end: number;
  decorators: string[];
  calls: string[];
  snippet: string;
  categories: SecurityCategory[];
  signals: string[];
}

export interface StaticFindingRaw {
  rule_id: string;
  scanner: 'python-ast' | 'ts-js-ast' | 'semgrep';
  category: SecurityCategory;
  severity: FindingSeverity;
  file_path: string;
  line_start: number;
  line_end: number;
  snippet: string;
  message: string;
  remediation: string;
  validation_test: string;
  confidence: ConfidenceLevel;
}

export interface ParsedSourceFile {
  file_path: string;
  language: 'python' | 'typescript' | 'javascript' | 'other';
  line_count: number;
  content: string;
  is_test: boolean;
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
  categories: SecurityCategory[];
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
  severity: FindingSeverity;
  category: SecurityCategory;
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

export interface RevalidationItemRecord {
  id: string;
  project_id: string;
  drift_report_id: string;
  run_id: string;
  requirement_id: string;
  req_code: string;
  requirement_title?: string;
  category?: string;
  previous_status: string;
  detected_status: string;
  revalidation_state: 'PENDING_REVALIDATION' | 'REVALIDATED_PASS' | 'REVALIDATED_GAP' | 'MANUAL_REVIEW_NEEDED';
  affected_files: string[];
  affected_functions: string[];
  targeted_check_summary: string;
  revalidated_at: string | null;
  revalidated_by: string | null;
  created_at: string;
}

