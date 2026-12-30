import { useState } from 'react'

const LABEL_COLOR = {
  Normal: 'badge-normal',
  DoS: 'badge-attack', DDoS: 'badge-attack',
  'Port Scan': 'badge-scan', 'Brute Force': 'badge-attack',
  'Web Attack': 'badge-attack', Botnet: 'badge-attack', Infiltration: 'badge-attack',
}

export default function EventTable({ events }) {
  const [filter, setFilter] = useState('all')

  const shown = filter === 'all'
    ? events
    : events.filter(e => filter === 'attacks' ? e.label !== 'Normal' : e.label === 'Normal')

  return (
    <div>
      <div className="table-toolbar">
        <div className="filter-tabs">
          {['all','attacks','normal'].map(f => (
            <button
              key={f}
              className={`filter-tab ${filter === f ? 'active' : ''}`}
              onClick={() => setFilter(f)}
            >
              {f.charAt(0).toUpperCase() + f.slice(1)}
            </button>
          ))}
        </div>
        <span className="table-count">{shown.length} events</span>
      </div>

      <div style={{ overflowX: 'auto' }}>
        <table className="event-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Protocol</th>
              <th>Label</th>
              <th>Confidence</th>
            </tr>
          </thead>
          <tbody>
            {shown.length === 0 ? (
              <tr><td colSpan={6} className="empty-row">No events</td></tr>
            ) : shown.map(e => (
              <tr key={e.id} className={e.label !== 'Normal' ? 'row-attack' : ''}>
                <td className="td-mono">{new Date(e.created_at).toLocaleTimeString()}</td>
                <td className="td-mono">{e.src_ip}:{e.src_port}</td>
                <td className="td-mono">{e.dst_ip}:{e.dst_port}</td>
                <td>{e.proto}</td>
                <td>
                  <span className={`badge ${LABEL_COLOR[e.label] || 'badge-attack'}`}>
                    {e.label}
                  </span>
                </td>
                <td>
                  <div className="conf-bar-wrap">
                    <div
                      className="conf-bar"
                      style={{
                        width: `${(e.confidence * 100).toFixed(0)}%`,
                        background: e.label === 'Normal' ? 'var(--green)' : 'var(--red)',
                      }}
                    />
                    <span>{(e.confidence * 100).toFixed(1)}%</span>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
