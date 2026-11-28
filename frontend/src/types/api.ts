/**
 * Types mirroring the backend Pydantic schemas.
 *
 * Kept hand-written rather than generated so the shape stays readable and the
 * doc comments can carry the semantics that matter at the UI layer - above all,
 * which fields hold untrusted, user-submitted content.
 */

export type ScanType = 'url' | 'sms' | 'email' | 'screenshot' | 'website';

export type Verdict = 'SAFE' | 'SUSPICIOUS' | 'DANGEROUS' | 'INSUFFICIENT_EVIDENCE';

export type EvidenceKind = 'observation' | 'inference';
export type EvidenceSource = 'parser' | 'heuristic' | 'ml_model' | 'ocr' | 'community';
export type Severity = 'info' | 'low' | 'medium' | 'high';

export interface Evidence {
  code: string;
  label: string;
  detail: string | null;
  /** `observation` is a fact about the input; `inference` is our interpretation. */
  kind: EvidenceKind;
  source: EvidenceSource;
  severity: Severity;
  /** Signed contribution to the risk score. Negative argues for safety. */
  weight: number;
}

export interface Explanation {
  summary: string;
  suspicious_indicators: string[];
  supporting_evidence: string[];
  risk_factors: string[];
  benign_factors: string[];
  uncertainty: string[];
  recommended_actions: string[];
  possible_scam_category: string | null;
  generated_by: string;
  explainer_version: string;
  /** Cached AI analyst output, when one has been generated. */
  ai_analysis?: AiAnalysis | null;
}

/** A model's written analysis of a scan. Advisory: never changes verdict or score. */
export interface AiAnalysis {
  headline: string;
  assessment: string;
  tactics: string[];
  red_flags: string[];
  reassuring_signs: string[];
  what_to_do: string[];
  could_not_check: string[];
  agrees_with_verdict: boolean;
  disagreement_note: string | null;
  local_language: 'hi' | 'kn' | null;
  local_language_summary: string | null;
  provider: string;
  model: string;
  generated_at: string;
  version: string;
}

export interface AiAnalysisResponse {
  available: boolean;
  cached: boolean;
  analysis: AiAnalysis | null;
  /** User-facing reason when `available` is false. */
  reason: string | null;
  provider: string | null;
  model: string | null;
}

export interface IndicatorRef {
  id: string;
  kind: string;
  /** UNTRUSTED: extracted from user-submitted content. Render as text only. */
  value: string;
  display_value: string | null;
  relationship_type: string;
  evidence_note: string | null;
  occurrence_count: number;
  worst_verdict: string | null;
}

export interface ScanSummary {
  id: string;
  created_at: string;
  scan_type: ScanType;
  verdict: Verdict;
  /** 0-100 composite from the documented weighting. Not a probability. */
  risk_score: number;
  /** A classifier's own probability. Distinct from risk_score. */
  model_confidence: number | null;
  heuristic_only: boolean;
  scam_category: string | null;
  /** UNTRUSTED: excerpt of submitted content. Render as text only. */
  input_preview: string | null;
  is_demo: boolean;
  duration_ms: number;
}

export interface ScanDetail extends ScanSummary {
  model_name: string | null;
  model_version: string | null;
  engine_version: string;
  evidence: Evidence[];
  explanation: Explanation | null;
  analysis_detail: Record<string, unknown> | null;
  indicators: IndicatorRef[];
}

export interface OcrResult {
  available: boolean;
  success: boolean;
  /** UNTRUSTED: text read from a user-supplied image. */
  text: string;
  mean_confidence: number | null;
  word_count: number;
  /** Tesseract language models used, e.g. ["hin", "eng"]. */
  languages?: string[];
  image_format: string | null;
  width: number | null;
  height: number | null;
  error: string | null;
  unavailable_reason: string | null;
  notes: string[];
}

export interface ScreenshotScanResponse {
  ocr: OcrResult;
  scan: ScanDetail | null;
  next_step: string | null;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

// --- Intelligence graph ---
export type GraphNodeType =
  | 'scan'
  | 'domain'
  | 'url'
  | 'email_address'
  | 'phone_number'
  | 'scam_category'
  | 'brand'
  | 'fingerprint';

export type RelationshipType =
  | 'contains_url'
  | 'references_domain'
  | 'mentions_phone'
  | 'mentions_email'
  | 'resembles_brand'
  | 'shares_fingerprint'
  | 'reported_in'
  | 'classified_as';

export interface GraphNode {
  id: string;
  type: GraphNodeType;
  /** UNTRUSTED when the node is an indicator extracted from content. */
  label: string;
  risk_hint: string | null;
  occurrence_count: number;
  scan_id: string | null;
  detail: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship: RelationshipType;
  evidence_note: string | null;
  confidence: number | null;
}

export interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
  node_limit: number;
  includes_demo_data: boolean;
  relationship_legend: Record<string, string>;
}

export interface IndicatorNeighbourhood {
  indicator: {
    id: string;
    kind: string;
    value: string;
    display_value: string | null;
    first_seen: string;
    last_seen: string;
    occurrence_count: number;
    worst_verdict: string | null;
  };
  scans: Array<{
    id: string;
    scan_type: ScanType;
    verdict: Verdict;
    risk_score: number;
    created_at: string;
    relationship_type: string;
    evidence_note: string | null;
    is_demo: boolean;
  }>;
}

// --- Analytics ---
export interface AnalyticsOverview {
  total_scans: number;
  demo_scans_excluded: number;
  verdict_distribution: Array<{ verdict: string; count: number }>;
  type_distribution: Array<{ scan_type: string; count: number }>;
  top_categories: Array<{ category: string; label: string | null; count: number }>;
  daily: Array<{
    date: string;
    total: number;
    dangerous: number;
    suspicious: number;
    safe: number;
    insufficient: number;
  }>;
  mean_risk_score: number | null;
  median_duration_ms: number | null;
  distinct_indicators: number;
  community_reports_pending: number;
  data_scope: string;
}

// --- Models ---
export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc?: number;
  average_precision?: number;
  false_positive_rate: number;
  false_negative_rate: number;
  confusion_matrix: {
    labels: string[];
    matrix: number[][];
    true_negative: number;
    false_positive: number;
    false_negative: number;
    true_positive: number;
  };
  support: { negative: number; positive: number };
}

export interface ModelStatus {
  kind: string;
  available: boolean;
  unavailable_reason: string | null;
  name: string | null;
  version: string | null;
  algorithm: string | null;
  trained_at: string | null;
  predicts: string | null;
  dataset_description: string | null;
  training_rows: number | null;
  test_rows: number | null;
  split_strategy: string | null;
  decision_threshold: number | null;
  /** Measured on held-out test data at training time. Null when untrained. */
  metrics: ModelMetrics | null;
  feature_importance: Array<{ feature: string; value: number; std?: number }> | null;
  top_terms: { spam: Array<{ term: string; weight: number }>; ham: Array<{ term: string; weight: number }> } | null;
  limitations: string[];
}

export interface ModelStatusResponse {
  models: ModelStatus[];
  any_available: boolean;
  note: string;
}

// --- Config & health ---
export interface ScamCategoryInfo {
  code: string;
  label: string;
  description: string;
  channel: string;
  is_fraud: boolean;
}

export interface PublicConfig {
  app_name: string;
  version: string;
  environment: string;
  risk_bands: Record<string, string>;
  engine_version: string;
  scan_types: string[];
  scam_categories: ScamCategoryInfo[];
  limits: { max_upload_bytes: number; max_text_length: number };
  capabilities: {
    url_model: boolean;
    text_model: boolean;
    ocr: boolean;
    llm_explanations: boolean;
    /** True when the backend has MODERATION_TOKEN set. The token itself is never sent. */
    moderation: boolean;
  };
  privacy: {
    stores_raw_content: boolean;
    stores_screenshots: boolean;
    retention_days: number;
    /** 0 when no in-process sweep runs (retention then relies on an external scheduler). */
    retention_sweep_interval_hours: number;
    passive_url_analysis_only: boolean;
    notice: string;
  };
  llm_explanations_enabled: boolean;
  ai_provider?: string | null;
  ai_model?: string | null;
  ocr_available: boolean;
  ocr_unavailable_reason: string | null;
}

export interface HealthResponse {
  status: 'ok' | 'degraded';
  version: string;
  environment: string;
  database: string;
  models: Record<string, boolean>;
  ocr: boolean;
  checks: Record<string, string>;
}

// --- Community reports ---
export interface CommunityReport {
  id: string;
  created_at: string;
  indicator_kind: string;
  indicator_value: string;
  category: string | null;
  context: string | null;
  status: 'pending' | 'verified' | 'rejected' | 'duplicate';
  report_count: number;
  duplicate_of_id: string | null;
  moderated_at: string | null;
  moderation_note: string | null;
  /** Worded by the backend for this report's status. Always display it. */
  disclaimer: string;
}

export type ReportStatus = CommunityReport['status'];
export type ModerationStatus = Exclude<ReportStatus, 'duplicate'>;
export type ReportableKind = 'domain' | 'url' | 'email_address' | 'phone_number';

export interface ModelVersion {
  kind: string;
  name: string;
  version: string;
  algorithm: string;
  trained_at: string;
  artifact_path: string;
  artifact_present: boolean;
  dataset_description: string | null;
  training_rows: number | null;
  test_rows: number | null;
  /** Copied verbatim from that training run's held-out test split. */
  metrics: Record<string, unknown> | null;
  is_active: boolean;
}

export interface ModelHistoryResponse {
  versions: ModelVersion[];
  note: string;
}

export type TimelineEventType =
  | 'indicator_seen_before'
  | 'report_filed'
  | 'report_moderated'
  | 'scan_analysed'
  | 'feedback'
  | 'indicator_seen_after';

export interface TimelineEvent {
  at: string;
  type: TimelineEventType;
  title: string;
  detail: string | null;
  indicator_kind: string | null;
  /** UNTRUSTED: derived from submitted content. Render as text only. */
  indicator_value: string | null;
  related_scan_id: string | null;
  related_is_demo: boolean | null;
  verdict: Verdict | null;
  is_current_scan: boolean;
}

export interface TimelineResponse {
  scan_id: string;
  events: TimelineEvent[];
  note: string;
}

// --- Errors ---
export interface ApiErrorBody {
  error: { code: string; message: string; details?: unknown };
}
