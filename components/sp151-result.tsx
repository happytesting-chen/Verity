import clsx from 'clsx'
import { order, complianceColor } from '@/utils/helpers'
import { AuditResults, AuditCheckType, RESULT } from '@/types/types'
import { ScoreCard } from '@/components/score-card'
import { AuditCheck } from '@/components/audit-check'

interface Sp151ResultProps {
  results: AuditResults
}

// Groups mirror SP-151-5 sections
const GROUPS: { label: string; keys: (keyof AuditResults)[]; section: string }[] = [
  {
    label: 'Ports & Services Tests',
    section: '§2.2',
    keys: ['mts_2_2_1_open_ports', 'mts_2_2_2_known_exploits'],
  },
  {
    label: 'Firmware Analysis',
    section: '§2.3',
    keys: [
      'mts_2_3_1_firmware_retrieval',
      'mts_2_3_2_account_audit',
      'mts_2_3_3_process_audit',
    ],
  },
  {
    label: 'Firmware Update',
    section: '§2.4',
    keys: [
      'mts_2_4_1_channel_security',
      'mts_2_4_2_downgrade_protection',
      'mts_2_4_3_signature_verify',
      'mts_2_4_4_tampered_firmware',
      'mts_2_4_5_firmware_encryption',
    ],
  },
  {
    label: 'Communications',
    section: '§2.5',
    keys: [
      'mts_2_5_1_secure_protocols',
      'mts_2_5_2_mgmt_encryption',
      'mts_2_5_3_tls_quality',
      'mts_2_5_4_telemetry',
    ],
  },
  {
    label: 'Portal / Web Interface',
    section: '§2.6',
    keys: [
      'mts_2_6_1_endpoint_discovery',
      'mts_2_6_2_auth_bypass',
      'mts_2_6_3_sql_injection',
      'mts_2_6_4_command_injection',
      'mts_2_6_5_session_security',
      'mts_2_6_6_xss',
    ],
  },
  {
    label: 'Mobile Application',
    section: '§2.7',
    keys: [
      'mts_2_7_1_mobile_app_binary',
      'mts_2_7_2_mobile_app_data_storage',
      'mts_2_7_3_mobile_app_network_security',
      'mts_2_7_4_mobile_app_authentication',
      'mts_2_7_5_mobile_app_platform_interaction',
      'mts_2_7_6_mobile_app_code_quality',
    ],
  },
  {
    label: 'Authentication',
    section: '§2.8',
    keys: ['mts_2_8_1_brute_force', 'mts_2_8_3_breach_corpus'],
  },
  {
    label: 'Other Attacks (Physical / Hardware)',
    section: '§2.9',
    keys: [
      'mts_2_9_1_physical_tamper_resistance',
      'mts_2_9_2_sca_and_fault_injection',
      'mts_2_9_3_jtag_uart_debug_port_testing',
      'mts_2_9_4_unnecessary_exposed_physical_interfaces',
      'mts_2_9_5_usb_attack_surface_testing',
    ],
  },
  {
    label: 'Wireless Routers',
    section: '§2.10',
    keys: [
      'mts_2_10_1_wps_pin',
      'mts_2_10_2_disabled_services',
      'mts_2_10_3_password_complexity',
      'mts_2_10_4_wlan_isolation',
    ],
  },
]

function resultCounts(checks: AuditCheckType[]) {
  return checks.reduce(
    (acc, c) => {
      acc[c.result] = (acc[c.result] || 0) + 1
      return acc
    },
    {} as Record<RESULT, number>
  )
}

export function Sp151Result({ results }: Sp151ResultProps) {
  // Collect all present checks for the summary row
  const allChecks = GROUPS.flatMap((g) =>
    g.keys.map((k) => results[k] as AuditCheckType | undefined).filter(Boolean)
  ) as AuditCheckType[]

  if (allChecks.length === 0) {
    return (
      <div className="text-muted p-5 font-mono text-[0.88em]">
        No SP-151-5 checks were run for this audit.
        <br />
        Provide a <span className="text-accent">portal_url</span> or{' '}
        <span className="text-accent">firmware_dir</span> in the audit options to enable
        additional checks.
      </div>
    )
  }

  const counts = resultCounts(allChecks)
  const total = allChecks.length
  const passed = counts.PASS || 0
  const pct = total > 0 ? (passed / total) * 100 : 0

  return (
    <div>
      {/* Summary row */}
      <div className="mb-4.5 grid grid-cols-[repeat(auto-fit,minmax(85px,1fr))] gap-2.25">
        <ScoreCard
          score={`${pct.toFixed(1)}%`}
          label="COMPLIANCE"
          color={complianceColor(pct)}
        />
        <ScoreCard score={counts.PASS || 0} label="PASSED" color="green" />
        <ScoreCard score={counts.FAIL || 0} label="FAILED" color="red" />
        <ScoreCard score={counts.WARNING || 0} label="PARTIAL" color="orange" />
        <ScoreCard score={counts.MANUAL || 0} label="MANUAL" color="muted" />
        <ScoreCard score={total} label="TOTAL" color="accent" />
      </div>

      <div className="bg-border mb-3.5 h-1.75 overflow-hidden rounded">
        <div
          className={clsx(
            'h-full rounded transition-[width] duration-1000',
            pct >= 80 ? 'bg-green' : pct >= 50 ? 'bg-orange' : 'bg-red'
          )}
          style={{ width: `${pct}%` }}
        />
      </div>

      <div className="text-muted mb-4 font-mono text-[0.77em]">
        Standard: CLS(IoT) CCC SP-151-5 v1.1 (2021) - Minimum Test Specifications and
        Methodology for Tier 4
      </div>

      {GROUPS.map((group) => {
        const checks = group.keys
          .map((k) => results[k] as AuditCheckType | undefined)
          .filter(Boolean) as AuditCheckType[]
        if (checks.length === 0) {
          return null
        }

        // Sort within group: FAIL first
        const sorted = [...checks].sort(
          (a, b) => (order[a.result] || 9) - (order[b.result] || 9)
        )
        const groupCounts = resultCounts(checks)

        return (
          <div key={group.label} className="mb-5">
            <div className="border-border2 mb-2.5 flex items-center gap-2 border-b pb-1.75">
              <span className="text-muted font-mono text-[0.73em]">
                {group.section}
              </span>
              <span className="font-mono text-[0.85em] font-semibold text-white">
                {group.label}
              </span>
              <div className="ml-auto flex gap-1.5">
                {(groupCounts.FAIL || 0) > 0 && (
                  <span className="bg-red/10 text-red rounded px-1.5 py-px font-mono text-[0.68em]">
                    {groupCounts.FAIL} FAIL
                  </span>
                )}
                {(groupCounts.PASS || 0) > 0 && (
                  <span className="bg-green/10 text-green rounded px-1.5 py-px font-mono text-[0.68em]">
                    {groupCounts.PASS} PASS
                  </span>
                )}
                {(groupCounts.MANUAL || 0) > 0 && (
                  <span className="bg-muted/10 text-muted rounded px-1.5 py-px font-mono text-[0.68em]">
                    {groupCounts.MANUAL} MANUAL
                  </span>
                )}
              </div>
            </div>
            {sorted.map((check) => (
              <AuditCheck key={check.test_id} check={check} />
            ))}
          </div>
        )
      })}
    </div>
  )
}
