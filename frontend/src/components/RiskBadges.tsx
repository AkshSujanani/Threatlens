import type { MlStatus, RiskLevel, Severity } from '../api/generated/model'

function severityClass(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return 'tl-pill tl-pill--critical'
    case 'high':
      return 'tl-pill tl-pill--high'
    case 'medium':
      return 'tl-pill tl-pill--medium'
    case 'low':
      return 'tl-pill tl-pill--low'
    default:
      return 'tl-pill tl-pill--muted'
  }
}

function riskClass(level: RiskLevel): string {
  switch (level) {
    case 'CRITICAL':
      return 'tl-pill tl-pill--critical'
    case 'HIGH':
      return 'tl-pill tl-pill--high'
    case 'MEDIUM':
      return 'tl-pill tl-pill--medium'
    case 'LOW':
      return 'tl-pill tl-pill--low'
  }
}

/** Always renders severity as text (never color alone, since --tl-low == --tl-accent). */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={severityClass(severity)}>Severity: {severity}</span>
}

/** Always renders risk_level as text (never color alone). */
export function RiskLevelBadge({
  level,
  score,
}: {
  level: RiskLevel
  score?: number
}) {
  return (
    <span className={riskClass(level)}>
      Risk: {level}
      {score !== undefined ? ` (${score.toFixed(1)})` : ''}
    </span>
  )
}

export function MlStatusBadge({ status }: { status: MlStatus }) {
  const cls =
    status === 'ready'
      ? 'tl-pill tl-pill--ok'
      : status === 'provisional'
        ? 'tl-pill tl-pill--medium'
        : 'tl-pill tl-pill--muted'
  return <span className={cls}>ML: {status}</span>
}
