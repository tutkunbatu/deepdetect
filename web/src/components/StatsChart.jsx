import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts'

const COLORS = {
  Normal: '#38a169', DoS: '#e53e3e', DDoS: '#c53030',
  'Port Scan': '#dd6b20', 'Brute Force': '#d69e2e',
  'Web Attack': '#9b59b6', Botnet: '#e91e8c', Infiltration: '#718096',
}

export default function StatsChart({ events }) {
  const counts = {}
  events.forEach(e => { counts[e.label] = (counts[e.label] || 0) + 1 })
  const data = Object.entries(counts).map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count)

  if (data.length === 0) {
    return <p style={{ color: 'var(--text2)', padding: '1rem 0' }}>No data yet.</p>
  }

  return (
    <ResponsiveContainer width="100%" height={220}>
      <BarChart data={data} margin={{ top: 10, right: 10, bottom: 5 }}>
        <XAxis dataKey="label" tick={{ fontSize: 12, fill: 'var(--text2)' }} />
        <YAxis tick={{ fontSize: 12, fill: 'var(--text2)' }} />
        <Tooltip
          contentStyle={{
            background: 'var(--bg3)',
            border: '1px solid var(--border)',
            borderRadius: 8,
            fontSize: 13,
          }}
        />
        <Bar dataKey="count" radius={[4,4,0,0]}>
          {data.map((d, i) => <Cell key={i} fill={COLORS[d.label] || '#718096'} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}
