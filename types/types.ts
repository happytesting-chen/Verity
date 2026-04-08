export interface Host {
  ip: string
  hostname?: string
  state?: string
  mac?: string
  vendor?: string
}

export interface SystemStatus {
  online: boolean
  ai_available?: boolean
  ai_provider?: string
  nmap_available?: boolean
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

export interface AuditResults {
  scan?: { hosts?: unknown[] }
  enumeration?: unknown
  vulnerabilities?: VulnResults
  cls_compliance?: CLSCompliance
  static_analysis?: StaticAnalysis | null
  ai_analysis?: AiAnalysis
  exploits?: ExploitResults | null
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
