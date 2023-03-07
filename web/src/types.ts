export type ScanMode = "timing" | "boolean" | "both";

export type ScanState = "queued" | "running" | "completed" | "failed";

export type PayloadVerdict =
  | "timing_leak"
  | "structural_leak"
  | "timing_and_structural"
  | "clean"
  | "inconclusive";

export interface ScanRequestBody {
  target_url: string;
  param: string;
  method: "GET" | "POST";
  mode: ScanMode;
  samples: number;
  alpha: number;
  min_effect_ms: number;
  templates: string[];
  encodings: string[];
  max_payloads: number;
  payloads?: string[];
  inter_request_delay_ms?: number;
  concurrency?: number;
}

export interface TemplateInfo {
  name: string;
  description: string;
  true_payload: string;
  false_payload: string;
}

export interface EncodingInfo {
  name: string;
  description: string;
}

export interface TemplateCatalogue {
  templates: TemplateInfo[];
  encodings: EncodingInfo[];
  defaults: {
    mode: ScanMode;
    samples: number;
    alpha: number;
    min_effect_ms: number;
    max_payloads: number;
    param: string;
  };
}

export interface ScanCreated {
  scan_id: string;
  status: ScanState;
  target_url: string;
  mode: ScanMode;
  payload_count: number;
  fingerprint: string;
}

export interface Progress {
  done: number;
  total: number;
  percent: number;
}

export interface ScanSummary {
  payload_count: number;
  timing_leaks: number;
  structural_leaks: number;
  clean: number;
  inconclusive: number;
  verdict: string;
  requests: number;
  failures: number;
  duration_s: number;
  requests_per_second: number;
}

export interface ScanStatusRow {
  id: string;
  status: ScanState;
  target_url: string;
  mode: string;
  created_at: string;
  updated_at: string;
  progress: Progress;
  error: string | null;
  has_report: boolean;
  summary: ScanSummary | null;
}

export interface ScanDetail extends ScanStatusRow {
  report: ScanReport | null;
}

export interface ScanList {
  items: ScanStatusRow[];
  total: number;
  limit: number;
  offset: number;
}

export interface ArmSummary {
  mean: number;
  variance: number;
  sd: number;
  n: number;
  removed: number;
}

export interface TimingSummary {
  deliberate: boolean;
  p_value: number;
  t_stat: number;
  df: number;
  effect_ms: number;
  ci95: [number, number];
  cohens_d: number;
  effect_label: string;
  samples_used: number;
  looks: number;
  alpha: number;
  alpha_adjusted: number;
  reason: string;
  direction: string;
  baseline: ArmSummary | null;
  probe: ArmSummary | null;
  requests: number;
  failures: number;
}

export interface StructureSummary {
  verdict: string;
  jaccard: number;
  lev_ratio: number;
  added_tokens: string[];
  removed_tokens: string[];
  reasons: string[];
  baseline_status: number;
  probe_status: number;
  baseline_bytes: number;
  probe_bytes: number;
}

export interface PayloadResult {
  probe_id: string;
  template: string;
  encoding: string;
  truth: boolean;
  payload: string;
  verdict: string;
  confidence: string;
  timing: TimingSummary | null;
  structure: StructureSummary | null;
}

export interface ScanConfig {
  mode: string;
  alpha: number;
  samples: number;
  min_effect_ms: number;
  param: string;
  method: string;
  concurrency: number;
  request_timeout_s: number;
  inter_request_delay_ms: number;
}

export interface ScanReport {
  schema_version: string;
  scan_id: string;
  target_url: string;
  plan_fingerprint: string;
  started_at: string;
  finished_at: string;
  config: ScanConfig;
  payloads: PayloadResult[];
  summary: ScanSummary;
  reproduction: string;
  tool: { name: string; version: string; python: string; platform: string };
}

export interface CurvePoint {
  n: number;
  p_value: number;
  t_stat: number;
  effect_ms: number;
  ci_low: number;
  ci_high: number;
}

export interface DistributionPayload {
  probe_id: string;
  payload: string;
  truth: boolean;
  verdict: string;
  baseline: number[];
  probe: number[];
  curve: CurvePoint[];
}

export interface Distributions {
  scan_id: string;
  alpha_adjusted: number;
  payloads: DistributionPayload[];
}

export interface SandboxState {
  allow_sandbox: boolean;
  running: boolean;
  url: string | null;
  port: number | null;
  delay_ms: number | null;
  base_delay_ms: number | null;
}

export interface Health {
  status: string;
  version: string;
  allow_sandbox: boolean;
  sandbox_running: boolean;
}
