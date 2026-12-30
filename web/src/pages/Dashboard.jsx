import { useState, useEffect, useCallback } from 'react'
import { getEvents, getEventStats, getAlertCount } from '../api'
import { useWebSocket } from '../hooks/useWebSocket'
import EventTable from '../components/EventTable'
import StatsChart from '../components/StatsChart'

export default function Dashboard() {
  const [events,    setEvents]    = useState([])
  const [alertCounts, setAlertCounts] = useState({ total: 0, high: 0, medium: 0 })
  const [stats,     setStats]     = useState({ total: 0, attacks: 0, normal: 0 })
  const [loading,   setLoading]   = useState(true)
  const [liveCount, setLiveCount] = useState(0)

  const load = useCallback(async () => {
    try {
      const [evts, st, ac] = await Promise.all([getEvents(1000), getEventStats(), getAlertCount()])
      setEvents(evts)
      setStats({ total: st.total, attacks: st.attacks, normal: st.normal })
      setAlertCounts(ac)
    } catch {}
    finally { setLoading(false) }
  }, [])

  useEffect(() => { load() }, [load])

  // WebSocket — real-time updates
  const onMessage = useCallback((msg) => {
    if (msg.type === 'new_event') {
      setLiveCount(c => c + 1)
      setEvents(prev => [msg.data, ...prev].slice(0, 1000))
      // Refresh server-side stats so the counts stay accurate
      getEventStats().then(st => setStats({ total: st.total, attacks: st.attacks, normal: st.normal })).catch(() => {})
    }
    if (msg.type === 'new_alert') {
      // msg.data is the full alert count object from broadcast_alert
      if (msg.data && typeof msg.data === 'object' && 'total' in msg.data) {
        setAlertCounts(msg.data)
      } else {
        setAlertCounts(c => ({ ...c, total: c.total + 1 }))
      }
    }
    if (msg.type === 'connected') {
      setAlertCounts(msg.alert_count || { total: 0, high: 0, medium: 0 })
    }
    if (msg.type === 'pcap_complete') {
      // A PCAP was just processed — reload events and alert counts from server
      load()
    }
  }, [load])

  useWebSocket(onMessage)

  if (loading) return <div className="loading">Loading dashboard...</div>

  return (
    <div>
      <div className="page-header">
        <h2>Network Security Dashboard</h2>
        {liveCount > 0 && (
          <span className="live-badge">
            <span className="live-dot" /> {liveCount} live
          </span>
        )}
      </div>

      {/* Stats row */}
      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-value">{stats.total}</div>
          <div className="stat-label">Total events</div>
        </div>
        <div className="stat-card stat-danger">
          <div className="stat-value">{stats.attacks}</div>
          <div className="stat-label">Attacks detected</div>
        </div>
        <div className="stat-card stat-success">
          <div className="stat-value">{stats.normal}</div>
          <div className="stat-label">Normal traffic</div>
        </div>
        <div className="stat-card stat-warning">
          <div className="stat-value">{alertCounts.total}</div>
          <div className="stat-label">
            Active alerts
            {alertCounts.high > 0 && (
              <span className="badge badge-attack" style={{ marginLeft: 6 }}>
                {alertCounts.high} HIGH
              </span>
            )}
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Attack distribution</h3>
        <StatsChart events={events} />
      </div>

      <div className="card">
        <div className="card-header">
          <h3>Recent events</h3>
          <button className="btn btn-primary" onClick={load}>Refresh</button>
        </div>
        <EventTable events={events} />
      </div>
    </div>
  )
}
