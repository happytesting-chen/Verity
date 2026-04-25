import clsx from 'clsx'
import { complianceColor, esc, order, severityClassName } from '@/utils/helpers'
import { StaticAnalysis } from '@/types/types'
import { ScoreCard } from '@/components/score-card'
import { AuditCheck } from '@/components/audit-check'

interface StaticAnalysisResultProps {
  data: StaticAnalysis
}

export const StaticAnalysisResult = ({ data }: StaticAnalysisResultProps) => {
  const cls = data
  const cls_summary = data.summary || {}
  const pct = cls_summary.compliance_pct || 0
  const fwf = data.fw_findings || []

  return (
    <>
      {!cls?.provisions && (
        <div className="text-muted p-5 font-mono">CLS data not available.</div>
      )}
      {cls?.provisions && (
        <>
          <div className="mb-4.5 grid grid-cols-[repeat(auto-fit,minmax(85px,1fr))] gap-2.25">
            <ScoreCard
              score={`${pct.toFixed(1)}%`}
              label="COMPLIANCE"
              color={complianceColor(pct)}
            />
            <ScoreCard score={cls_summary.passed || 0} label="PASSED" color="green" />
            <ScoreCard score={cls_summary.failed || 0} label="FAILED" color="red" />
            <ScoreCard
              score={cls_summary.warning || 0}
              label="PARTIAL"
              color="orange"
            />
            <ScoreCard score={cls_summary.manual || 0} label="MANUAL" color="muted" />
            <ScoreCard score={cls.provisions.length} label="TOTAL" color="accent" />
          </div>
          <div className="bg-border my-2.75 h-1.75 overflow-hidden rounded">
            <div
              className={clsx(
                'h-full rounded transition-[width] duration-1000',
                pct >= 80 ? 'bg-green' : pct >= 50 ? 'bg-orange' : 'bg-red'
              )}
              style={{ width: `${pct}%` }}
            ></div>
          </div>
          <div className="text-muted mb-3.5 font-mono text-[0.77em]">
            {esc(data.standard || '')} — {esc(data.analysed_at?.substring(0, 19) || '')}
            {data.firmware_path &&
              data.firmware_path !== 'Not provided' &&
              ' | Firmware: ' + esc(data.firmware_path)}
          </div>
        </>
      )}

      {fwf.length > 0 && (
        <div className="mb-4">
          <div className="text-orange mb-2 font-mono text-[0.75em] tracking-wide">
            ⚠ FIRMWARE BINARY FINDINGS ({fwf.length})
          </div>
          <table className="ftable">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Provision</th>
                <th>Description</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {fwf.map((_finding) => (
                <tr key={_finding.provision}>
                  <td>
                    <span
                      className={
                        severityClassName[_finding.severity] || severityClassName.LOW
                      }
                    >
                      {esc(_finding.severity)}
                    </span>
                  </td>
                  <td className="text-accent font-mono text-[0.78em]">
                    {esc(_finding.provision)}
                  </td>
                  <td className="text-[0.8em]">{esc(_finding.description)}</td>
                  <td className="text-muted font-mono text-[0.73em] break-all">
                    {esc((_finding.evidence || '').substring(0, 80))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {fwf.length === 0 && data.firmware_path !== 'Not provided' && (
        <div className="text-green mb-3 font-mono text-[0.78em]">
          ✓ Firmware binary analysis: no hard-coded secrets or weak crypto patterns
          detected
        </div>
      )}

      {cls?.provisions &&
        [...cls.provisions]
          .sort((a, b) => (order[a.result] || 9) - (order[b.result] || 9))
          .map((_provision) => (
            <AuditCheck key={_provision.provision} check={_provision} />
          ))}
    </>
  )
}
