import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { AlertTrendPoint } from '../api/generated/model'

/** Lazy-loaded Recharts trend view consuming the overview `alert_trend` series with --tl-* tokens. */
export default function AlertTrendChart({ data }: { data: AlertTrendPoint[] }) {
  const formatted = data.map((point) => ({
    label: new Date(point.hour_start).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
    }),
    count: point.count,
  }))

  return (
    <div style={{ width: '100%', height: 240 }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={formatted} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
          <CartesianGrid stroke="var(--tl-border)" strokeDasharray="3 3" />
          <XAxis
            dataKey="label"
            stroke="var(--tl-text-dim)"
            tick={{ fontSize: 11, fill: 'var(--tl-text-dim)' }}
          />
          <YAxis
            allowDecimals={false}
            stroke="var(--tl-text-dim)"
            tick={{ fontSize: 11, fill: 'var(--tl-text-dim)' }}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: 'var(--tl-surface-2)',
              borderColor: 'var(--tl-border-strong)',
              color: 'var(--tl-text)',
            }}
          />
          <Area
            type="monotone"
            dataKey="count"
            name="Alerts"
            stroke="var(--tl-accent)"
            fill="var(--tl-accent-soft)"
            strokeWidth={2}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}
