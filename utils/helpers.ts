export const esc = (s: unknown): string =>
  String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')

export function boolVal(id: string): boolean | undefined {
  const v = (document.getElementById(id) as HTMLSelectElement | null)?.value
  if (v === 'true') {
    return true
  }
  if (v === 'false') {
    return false
  }
  return undefined
}

export function checkedVal(id: string): boolean {
  return (document.getElementById(id) as HTMLInputElement | null)?.checked || false
}

export function strVal(id: string): string {
  return (document.getElementById(id) as HTMLInputElement | null)?.value?.trim() || ''
}

export function csvList(id: string): string[] {
  const v = (document.getElementById(id) as HTMLInputElement | null)?.value?.trim()
  if (!v) {
    return []
  }
  return v
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

export function toggleProv(id: string): void {
  const normalized = id.replace(/\./g, '_')
  const el = document.getElementById(`prov-${normalized}`)
  if (el) {
    el.classList.toggle('open')
  }
}

export const confidenceClassName = {
  CONFIRMED:
    'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-red/[0.15] text-red border border-red/[0.35]',
  PROBABLE:
    'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-orange/[0.15] text-orange border border-orange/[0.35]',
  POSSIBLE:
    'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-yellow/[0.12] text-yellow border border-yellow/30',
  LOW: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-muted/10 text-muted border border-muted/25',
}

export const severityClassName = {
  CRITICAL:
    'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-red/20 text-red border border-red/30',
  HIGH: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-orange/20 text-orange border border-orange/30',
  MEDIUM:
    'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-yellow/20 text-yellow border border-yellow/30',
  LOW: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-green/20 text-green border border-green/30',
}

export const resultClassName = {
  PASS: 'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-green/[0.15] text-green border border-green/30',
  FAIL: 'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-red/[0.15] text-red border border-red/30',
  WARNING:
    'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-orange/[0.15] text-orange border border-orange/30',
  MANUAL:
    'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-muted/[0.15] text-muted border border-muted/30',
}

export const order: Record<string, number> = {
  FAIL: 0,
  WARNING: 1,
  MANUAL: 2,
  PASS: 3,
}
