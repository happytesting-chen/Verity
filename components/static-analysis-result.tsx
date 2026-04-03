import clsx from 'clsx'
import {
  esc,
  order,
  resultClassName,
  severityClassName,
  toggleProv,
} from '@/utils/helpers'
import { StaticAnalysis } from '@/types/types'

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
            <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
              <div
                className={clsx(
                  'text-[1.9em] font-bold',
                  pct >= 80
                    ? 'text-green'
                    : pct >= 50
                      ? 'text-orange'
                      : 'text-red'
                )}
              >
                {pct}%
              </div>
              <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                COMPLIANCE
              </div>
            </div>
            <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
              <div className="text-green text-[1.9em] font-bold">
                {cls_summary.passed || 0}
              </div>
              <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                PASSED
              </div>
            </div>
            <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
              <div className="text-red text-[1.9em] font-bold">
                {cls_summary.failed || 0}
              </div>
              <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                FAILED
              </div>
            </div>
            <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
              <div className="text-orange text-[1.9em] font-bold">
                {cls_summary.warning || 0}
              </div>
              <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                WARNING
              </div>
            </div>
            <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
              <div className="text-muted text-[1.9em] font-bold">
                {cls_summary.manual || 0}
              </div>
              <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                MANUAL
              </div>
            </div>
          </div>
          <div className="bg-border my-2.75 h-1.75 overflow-hidden rounded">
            <div
              className={clsx(
                'h-full rounded transition-[width] duration-1000',
                `w-[${pct}]`,
                pct >= 80 ? 'bg-green' : pct >= 50 ? 'bg-orange' : 'bg-red'
              )}
            ></div>
          </div>
          <div className="text-muted mb-3.5 font-mono text-[0.77em]">
            {esc(data.standard || '')} —{' '}
            {esc(data.analysed_at?.substring(0, 19) || '')}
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
                <tr>
                  <td>
                    <span
                      className={
                        severityClassName[_finding.severity] ||
                        severityClassName.LOW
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
          ✓ Firmware binary analysis: no hard-coded secrets or weak crypto
          patterns detected
        </div>
      )}

      {cls?.provisions &&
        [...cls.provisions]
          .sort((a, b) => (order[a.result] || 9) - (order[b.result] || 9))
          .map((_provision) => {
            return (
              <div
                key={_provision.provision}
                className="border-border mb-1.75 overflow-hidden rounded-md border"
              >
                <div
                  className="bg-surface2 hover:bg-accent/5 flex cursor-pointer items-center gap-2.25 px-3.25 py-2.25 transition-colors"
                  onClick={() => toggleProv(_provision.provision)}
                >
                  <span className="text-accent min-w-12.5 font-mono text-[0.84em]">
                    {_provision.provision}
                  </span>
                  <span className="flex-1 text-[0.86em] font-semibold">
                    {esc(_provision.title)}
                  </span>
                  <span
                    className={clsx(
                      'font-mono text-[0.7em]',
                      _provision.cls_level === 1
                        ? 'text-accent'
                        : _provision.cls_level === 2
                          ? 'text-orange'
                          : 'text-muted'
                    )}
                  >
                    L{_provision.cls_level}
                  </span>
                  <span
                    className={
                      resultClassName[_provision.result] ||
                      resultClassName.MANUAL
                    }
                  >
                    {_provision.result}
                  </span>
                </div>
                <div
                  className="border-border bg-bg prov-body border-t p-[11px_15px]"
                  id={`prov-${_provision.provision.replace(/\./g, '_')}`}
                >
                  {_provision.issues && (
                    <>
                      <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
                        ISSUES
                      </div>
                      {_provision.issues.map((_issue) => (
                        <div key={esc(_issue)} className="prov-issue">
                          {esc(_issue)}
                        </div>
                      ))}
                    </>
                  )}
                  {_provision.evidence && (
                    <>
                      <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
                        EVIDENCE
                      </div>
                      {_provision.evidence.map((_evidence) => (
                        <div key={esc(_evidence)} className="prov-ev">
                          {esc(_evidence)}
                        </div>
                      ))}
                    </>
                  )}
                  {_provision.remediation && (
                    <>
                      <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
                        REMEDIATION
                      </div>
                      {_provision.remediation.map((_remediation) => (
                        <div key={esc(_remediation)} className="prov-rem">
                          {esc(_remediation)}
                        </div>
                      ))}
                    </>
                  )}
                  <div className="text-muted mt-1.5 font-mono text-[0.73em] italic">
                    {esc(_provision.reference || '')}
                  </div>
                </div>
              </div>
            )
          })}
    </>
  )
}
