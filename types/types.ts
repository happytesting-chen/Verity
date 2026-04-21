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

export interface ExploitTest {
  confirmed: boolean
  test: string
  ip: string
  port: number
  severity: SEVERITY
  detail: string
}

export interface ExploitResults {
  tests?: ExploitTest[]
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

export interface CLSProvision {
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

export interface CLSSummary {
  compliance_pct?: number
  passed?: number
  failed?: number
  warning?: number
  manual?: number
}

export interface CLSCompliance {
  provisions?: CLSProvision[]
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

// SP-151-5 test result — shared shape for all new checks
export interface SP151Check {
  test_id: string
  title: string
  cls_provision?: string
  result: RESULT
  issues?: string[]
  evidence?: string[]
  /** Machine-verifiable steps: what was run and what came back */
  test_steps?: TestStep[]
  remediation?: string[]
  reference?: string
  checked_at?: string
  // Extra fields specific to some checks
  accounts_found?: unknown[]
  endpoints_discovered?: string[]
  entropy_summary?: Record<string, unknown>
  connections_analysed?: number
}

export interface AuditResults {
  scan?: { hosts?: unknown[] }
  enumeration?: unknown
  vulnerabilities?: VulnResults
  cls_compliance?: CLSCompliance
  static_analysis?: StaticAnalysis | null
  ai_analysis?: AiAnalysis
  exploits?: ExploitResults | null
  // SP-151-5 §4 Port / Service
  ps2?: SP151Check
  ps3?: SP151Check
  ps4?: SP151Check
  // SP-151-5 §5 Firmware
  fw2?: SP151Check
  fw3?: SP151Check
  // SP-151-5 §6 Firmware Update
  fu1?: SP151Check
  fu2?: SP151Check
  fu3?: SP151Check
  fu4?: SP151Check
  fu5?: SP151Check
  // SP-151-5 §7 Communications
  co1?: SP151Check
  co2?: SP151Check
  co3?: SP151Check
  co4_co5?: SP151Check
  // SP-151-5 §8 Portal / Web Interface
  cp1?: SP151Check
  cp2?: SP151Check
  cp3_cp4?: SP151Check
  cp5?: SP151Check
  cp6?: SP151Check
  cp7?: SP151Check
  // SP-151-5 §9 Authentication
  au1?: SP151Check
  au2_au3_au4?: SP151Check
  au5?: SP151Check
  au6?: SP151Check
  // SP-151-5 §2.7 Mobile Application
  ma1?: SP151Check
  ma2?: SP151Check
  ma3?: SP151Check
  ma4?: SP151Check
  ma5?: SP151Check
  ma6?: SP151Check
  // SP-151-5 §2.9 Other Attacks
  oa1?: SP151Check
  oa2?: SP151Check
  oa3?: SP151Check
  oa4?: SP151Check
  oa5?: SP151Check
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
