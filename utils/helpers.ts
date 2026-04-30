import { CheckResult } from '@/types/types'

export const esc = (s: unknown): string =>
  String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')

export function boolToString(val: boolean | undefined): string {
  if (val === true) {
    return 'true'
  }
  if (val === false) {
    return 'false'
  }
  return ''
}

export const complianceColor = (percentage: number) => {
  return percentage >= 80 ? 'green' : percentage >= 50 ? 'orange' : 'red'
}

export const severityClassName = {
  CRITICAL:
    'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-red/20 text-red border border-red/30',
  HIGH: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-orange/20 text-orange border border-orange/30',
  MEDIUM:
    'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-yellow/20 text-yellow border border-yellow/30',
  LOW: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-green/20 text-green border border-green/30',
}

export const resultClassName: Record<CheckResult, string> = {
  pass: 'bg-green/[0.15] text-green border-green/30',
  fail: 'bg-red/[0.15] text-red border-red/30',
  partial: 'bg-orange/[0.15] text-orange border-orange/30',
  manual: 'bg-muted/[0.15] text-muted border-muted/30',
  skipped: 'bg-muted/[0.15] text-muted border-muted/30',
  pending: 'bg-muted/[0.15] text-muted border-muted/30',
}

export const order: Record<CheckResult, number> = {
  pass: 1,
  fail: 2,
  partial: 3,
  manual: 4,
  skipped: 5,
  pending: 6,
}
