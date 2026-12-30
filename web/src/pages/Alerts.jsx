import { useState, useEffect, useCallback } from 'react'
import { getAlerts, dismissAlert, errorMessage } from '../api'

const SEVERITY_COLOR = { HIGH: '#e53e3e', MEDIUM: '#dd6b20', LOW: '#4299e1' }

export default function Alerts() {
  const [alerts,  setAlerts]  = useState([])
  const [loading, setLoading] = useState(true)
  const [showAll, setShowAll] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setAlerts(await getAlerts({ include_dismissed: showAll }))
    } catch {}
    finally { setLoading(false) }
  }, [showAll])

  useEffect(() => { load() }, [load])

  const dismiss = async (id) => {
    try {
      await dismissAlert(id)
      setAlerts(p => p.filter(a => a.id !== id))
    } catch (err) {
      alert(errorMessage(err, 'Failed to dismiss'))
    }
  }

  const fmt = (ts) => ts ? new Date(ts).toLocaleString() : '—'

  return (
    <div>
      <div className="page-header">
        <h2>Security alerts</h2>
        <label className="toggle-label">
          <input type="checkbox" checked={showAll} onChange={e => setShowAll(e.target.checked)} />
          Show dismissed
        </label>
      </div>

      {loading ? (
        <div className="loading">Loading alerts...</div>
      ) : alerts.length === 0 ? (
        <div className="card empty-state">
          <p>No active alerts.</p>
        </div>
      ) : (
        <div className="alerts-list">
          {alerts.map(a => (
            <div key={a.id} className={`alert-card ${a.dismissed ? 'dismissed' : ''}`}>
              <div className="alert-severity"
                   style={{ background: SEVERITY_COLOR[a.severity] || '#718096' }}>
                {a.severity}
              </div>
              <div className="alert-body">
                <div className="alert-title">
                  <span className="badge badge-attack">{a.label}</span>
                  <span className="alert-confidence">
                    {(a.confidence * 100).toFixed(1)}% confidence
                  </span>
                </div>
                <div className="alert-meta">
                  <span>{a.src_ip} → {a.dst_ip}:{a.dst_port}</span>
                  <span>{fmt(a.created_at)}</span>
                </div>
                {a.dismissed && (
                  <div className="alert-dismissed-note">
                    Dismissed by {a.dismissed_by} at {fmt(a.dismissed_at)}
                  </div>
                )}
              </div>
              {!a.dismissed && (
                <button className="btn btn-sm" onClick={() => dismiss(a.id)}>
                  Dismiss
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
