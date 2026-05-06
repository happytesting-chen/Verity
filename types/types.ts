/* eslint-disable @typescript-eslint/no-explicit-any */

export interface ErrorResponse {
  error: string
}

export type RESULT = 'PASS' | 'FAIL' | 'WARNING' | 'MANUAL'

export interface AiAnalysis {
  risk_score?: number
  attack_paths?: string[]
  recommendations?: string[]
  compliance_notes?: string[]
  summary?: string
  raw_response?: string
  model?: string
  provider?: string
}

export interface Summary {
  passed: number
  failed: number
  warning: number
  manual: number
  total: number
}

export interface CLSSummary {
  compliance_pct?: number
  passed?: number
  failed?: number
  warning?: number
  manual?: number
}

export interface CLSCompliance {
  provisions?: AuditCheckType[]
  summary?: CLSSummary
  standard?: string
}

export interface FwFinding {
  severity: string
  provision: string
  description: string
  evidence?: string
}

export interface StaticAnalysis {
  provisions?: AuditCheckType[]
  summary?: CLSSummary
  fw_findings?: FwFinding[]
  firmware_path?: string
  standard?: string
  analysed_at?: string
}

// MTS test result — shared shape for all new checks
export interface AuditCheckType {
  provision?: string // TODO FIXME migrate to `check_id`
  test_id?: string // TODO FIXME migrate to `check_id`
  section?: string
  section_label?: string
  title: string
  cls_provision?: string
  cls_level?: number
  result: RESULT
  issues?: string[]
  evidence?: string[]
  /** Machine-verifiable steps: what was run and what came back */
  test_steps?: TestStep[]
  remediation?: string[]
  reference?: string
  checked_at?: string

  // Extra fields specific to some checks
  // TODO move to `extra` key
  accounts_found?: unknown[]
  endpoints_discovered?: string[]
  entropy_summary?: Record<string, unknown>
  connections_analysed?: number
}

export interface AuditResults {
  scan?: { hosts?: unknown[] }
  cls_compliance?: CLSCompliance
  static_analysis?: StaticAnalysis | null
  ai_analysis?: AiAnalysis
  // MTS §2.2 Port / Service
  mts_2_2_1_open_ports?: AuditCheckType
  mts_2_2_2_known_exploits?: AuditCheckType
  // MTS §2.3 Firmware
  mts_2_3_1_firmware_retrieval?: AuditCheckType
  mts_2_3_2_account_audit?: AuditCheckType
  mts_2_3_3_process_audit?: AuditCheckType
  // MTS §2.4 Firmware Update
  mts_2_4_1_channel_security?: AuditCheckType
  mts_2_4_2_downgrade_protection?: AuditCheckType
  mts_2_4_3_signature_verify?: AuditCheckType
  mts_2_4_4_tampered_firmware?: AuditCheckType
  mts_2_4_5_firmware_encryption?: AuditCheckType
  // MTS §2.5 Communications
  mts_2_5_1_secure_protocols?: AuditCheckType
  mts_2_5_2_mgmt_encryption?: AuditCheckType
  mts_2_5_3_tls_quality?: AuditCheckType
  mts_2_5_4_telemetry?: AuditCheckType
  // MTS §2.6 Portal / Web Interface
  mts_2_6_1_endpoint_discovery?: AuditCheckType
  mts_2_6_2_auth_bypass?: AuditCheckType
  mts_2_6_3_sql_injection?: AuditCheckType
  mts_2_6_4_command_injection?: AuditCheckType
  mts_2_6_5_session_security?: AuditCheckType
  mts_2_6_6_xss: AuditCheckType
  // MTS §2.7 Mobile Application
  mts_2_7_1_mobile_app_binary?: AuditCheckType
  mts_2_7_2_mobile_app_data_storage?: AuditCheckType
  mts_2_7_3_mobile_app_network_security?: AuditCheckType
  mts_2_7_4_mobile_app_authentication?: AuditCheckType
  mts_2_7_5_mobile_app_platform_interaction?: AuditCheckType
  mts_2_7_6_mobile_app_code_quality?: AuditCheckType
  // MTS §2.8 Authentication
  mts_2_8_1_brute_force?: AuditCheckType
  mts_2_8_3_breach_corpus?: AuditCheckType
  // MTS §2.9 Other Attacks
  mts_2_9_1_physical_tamper_resistance?: AuditCheckType
  mts_2_9_2_sca_and_fault_injection?: AuditCheckType
  mts_2_9_3_jtag_uart_debug_port_testing?: AuditCheckType
  mts_2_9_4_unnecessary_exposed_physical_interfaces?: AuditCheckType
  mts_2_9_5_usb_attack_surface_testing?: AuditCheckType
  // MTS §2.10 Wireless Routers
  mts_2_10_1_wps_pin?: AuditCheckType
  mts_2_10_2_disabled_services?: AuditCheckType
  mts_2_10_3_password_complexity?: AuditCheckType
  mts_2_10_4_wlan_isolation?: AuditCheckType
  summary: Summary
}

export interface AuditJob {
  job_id: string
  target: string
  status: string
  created_at: string
  started_at?: string
  completed_at?: string
  results?: AuditResults
  error?: string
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
