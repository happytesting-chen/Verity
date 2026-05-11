/* eslint-disable @typescript-eslint/no-explicit-any */

export interface ErrorResponse {
  error: string
}

/***************************************************************************/

export interface HealthReadiness {
  status: string
  store_ok: boolean
  run_count: number
}

export interface AgentStatus {
  available: boolean
  provider?: string
}

export interface Host {
  ip: string
  hostname: string
  state: string
  mac: string
  vendor: string
}

export interface HostDiscover {
  hosts?: Host[]
}

export type PrerequisiteStatus = 'satisfied' | 'unsatisfied'

export interface PrerequisiteOutcome {
  name: string
  description: string
  required: boolean
  status: PrerequisiteStatus
  detail: string
}

export type ToolStatus = 'success' | 'failed' | 'skipped' | 'pending'

export interface ToolResult {
  tool_id: string
  title: string
  category: string
  status: ToolStatus
  outputs_keys: string[] /* key names only */
  outputs: Record<string, any> /* key names and raw outputs data */
  prerequisite_outcomes: PrerequisiteOutcome[]
  error: string
  executed_at: string /* ISO-8601 UTC */
}

export interface ToolReport {
  started_at: string
  total: number
  success: number
  failed: number
  skipped: number
  tools: ToolResult[]
}

export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical'

export type CheckResult =
  | 'pass' /* Fully automated — requirement met */
  | 'fail' /* Fully automated — requirement NOT met */
  | 'partial' /* Partially automated; remainder needs manual review */
  | 'manual' /* Cannot be automated; full manual intervention required */
  | 'skipped' /* Pre-conditions not met or upstream dependency failed */
  | 'pending' /* Not yet executed (initial / in-flight state) */

export interface Evidence {
  label: string
  value: any
  source: string
  captured_at: string /* ISO-8601 UTC */
}

export interface TestStep {
  action: string /* What was sent / attempted (e.g. "GET http://192.168.1.1/HNAP1/") */
  response: any /* What came back (e.g. "HTTP 200 OK — body: 64 bytes") */
  verdict?: string /* Short conclusion drawn from this step (optional) */
  captured_at: string /* ISO-8601 UTC */
}

export interface CheckOutcome {
  check_id: string
  title: string
  category: string
  cls_level: number
  section: string
  section_label: string
  severity: Severity
  result: CheckResult
  notes: string
  issues: string[]
  evidence: Evidence[]
  test_steps: TestStep[]
  remediation: string[]
  references: string[]
  executed_at: string /** ISO-8601 UTC */
}

export interface AuditReport {
  started_at: string
  stats: Record<CheckResult, number>
  outcomes: CheckOutcome[]
}

export interface AnalysisResult {
  provider: string
  model: string
  response: string
  error: string
  executed_at: string /** ISO-8601 UTC */
}

export type AuditRunStatus = 'queued' | 'running' | 'completed' | 'failed'

export interface AuditRunCreated {
  run_id: string
  target: string
  status: AuditRunStatus /* always "queued" at creation */
  initiated_by?: string
  created_at: string /* ISO-8601 UTC */
  links: Record<string, string> /* HATEOAS-style links to related resources. */
}

interface AuditRunBase {
  run_id: string
  status: AuditRunStatus
  initiated_by?: string
  created_at: string
  completed_at?: string
  duration_s?: number
  context_snapshot: Record<string, any>
}

export interface AuditRunSummary extends AuditRunBase {
  tool_stats: Record<string, number>
  check_stats: Record<string, number>
}

export interface AuditRunList {
  total: number
  offset: number
  limit: number
  runs: AuditRunSummary[]
}

export interface AuditRun extends AuditRunBase {
  tool_report?: ToolReport
  audit_report?: AuditReport
  analysis_result?: AnalysisResult
  error?: string
  logs?: RunLog[]
}

export interface RunLog {
  event: string /* "progress", "run_complete", "run_error" */
  data: Record<string, any>
}

export interface RunProgressEvent {
  run_id: string
  stage: string
  message: string
  progress: number
  timestamp: string
}

export interface RunErrorEvent {
  run_id: string
  error: string
  timestamp: string
}

export interface RunCompleteEvent {
  run_id: string
  status: AuditRunStatus
  completed_at: string
}
