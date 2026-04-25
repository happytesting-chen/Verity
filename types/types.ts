export interface Host {
  ip: string
  hostname?: string
  state?: string
  mac?: string
  vendor?: string
}

export interface SystemStatus {
  online: boolean
  ai_available: boolean
  ai_provider: string | null
  version?: string
  timestamp: Date
}

export interface ErrorResponse {
  error: string
}

export interface DiscoverResponse {
  hosts?: Host[]
}

export type SEVERITY = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type RESULT = 'PASS' | 'FAIL' | 'WARNING' | 'MANUAL'
export type CONFIDENCE = 'CONFIRMED' | 'PROBABLE' | 'POSSIBLE' | 'LOW'

export interface Finding {
  cve_id?: string
  severity: SEVERITY
  confidence?: CONFIDENCE
  description?: string
  ip?: string
  matched_ports?: string[]
  affected_products?: string
  patch?: string
  raw_evidence?: string[]
  cls_provision?: string
  nvd_url?: string
  match_rationale?: string
  cvss?: string | number
  verification_steps?: string[]
  false_positive_note?: string
}

export interface StoredFinding {
  cve_id?: string
  severity: string
  confidence: string
  description?: string
  ip?: string
  matched_ports: string[]
  affected_products: string
  patch: string
  raw_evidence: string[]
  cls_provision: string
}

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

export interface VulnResults {
  findings?: Finding[]
  critical?: number
  high?: number
  medium?: number
  low?: number
  confirmed?: number
  probable?: number
  possible?: number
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
  severity: SEVERITY
  provision: string
  description: string
  evidence?: string
}

export interface StaticProvision {
  provision: string
  title: string
  cls_level: number
  result: RESULT
  issues?: string[]
  evidence?: string[]
  test_steps?: TestStep[]
  remediation?: string[]
  reference?: string
}

export interface StaticAnalysis {
  provisions?: StaticProvision[]
  summary?: CLSSummary
  fw_findings?: FwFinding[]
  firmware_path?: string
  standard?: string
  analysed_at?: string
}

export interface TestStep {
  /** What was sent / attempted (e.g. "GET http://192.168.1.1/HNAP1/") */
  action: string
  /** What came back (e.g. "HTTP 200 OK — body: 64 bytes") */
  response: string
  /** Short conclusion drawn from this step (optional) */
  verdict?: string
}

// MTS test result — shared shape for all new checks
export interface AuditCheckType {
  provision?: string // TODO FIXME migrate to `check_id`
  test_id?: string // TODO FIXME migrate to `check_id`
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
}

export interface AuditJobProgress {
  job_id: string
  stage: string
  message: string
  progress: number
  timestamp: string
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

export interface ErrorEvent {
  job_id: string
  error: string
}
