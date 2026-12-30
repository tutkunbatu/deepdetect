import { useState, useRef } from 'react'
import { errorMessage, uploadPcap } from '../api'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts'

const MAX_ROWS = 500

const COLORS = { DoS:'#e53e3e', DDoS:'#c53030', 'Port Scan':'#dd6b20',
                 'Brute Force':'#d69e2e', 'Web Attack':'#9b59b6',
                 Botnet:'#e91e8c', Normal:'#38a169' }

export default function Upload() {
  const [result,    setResult]    = useState(null)
  const [loading,   setLoading]   = useState(false)
  const [error,     setError]     = useState(null)
  const [dragOver,  setDragOver]  = useState(false)
  const inputRef = useRef()

  const process = async (file) => {
    if (!file) return
    setLoading(true); setError(null); setResult(null)
    try {
      setResult(await uploadPcap(file))
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  const onDrop = (e) => {
    e.preventDefault(); setDragOver(false)
    process(e.dataTransfer.files[0])
  }

  // Attacks first, and capped: a capture can hold tens of thousands of flows.
  const rows = result
    ? [...result.flows]
        .sort((a, b) => (a.label === 'Normal') - (b.label === 'Normal'))
        .slice(0, MAX_ROWS)
    : []
  const notClassified = result
    ? Object.values(result.not_classified).reduce((a, b) => a + b, 0)
    : 0

  const breakdownData = result
    ? Object.entries(result.attack_breakdown).map(([k,v]) => ({ name: k, count: v }))
    : []

  return (
    <div>
      <h2 style={{ marginBottom: '1.5rem' }}>PCAP batch analysis</h2>

      {error && <div className="error">{error}</div>}

      <div
        className={`drop-zone ${dragOver ? 'drag-over' : ''} ${loading ? 'uploading' : ''}`}
        onClick={() => inputRef.current?.click()}
        onDragOver={e => { e.preventDefault(); setDragOver(true) }}
        onDragLeave={() => setDragOver(false)}
        onDrop={onDrop}
      >
        <input
          ref={inputRef} type="file" accept=".pcap,.pcapng,.cap"
          style={{ display: 'none' }}
          onChange={e => { process(e.target.files[0]); e.target.value = '' }}
        />
        {loading ? (
          <div className="drop-loading">Extracting flows and running model...</div>
        ) : (
          <>
            <div className="drop-icon">↑</div>
            <p>Drop a <strong>.pcap</strong> file here, or click to browse</p>
            <p className="drop-hint">Max 50 MB · IPv4 TCP/UDP · experimental, see the README for measured accuracy</p>
          </>
        )}
      </div>

      {result && (
        <div className="card" style={{ marginTop: '1.5rem' }}>
          <h3>Results: {result.filename}</h3>

          <div className="stats-grid" style={{ marginBottom: '1.5rem' }}>
            <div className="stat-card">
              <div className="stat-value">{result.total_flows}</div>
              <div className="stat-label">Total flows</div>
            </div>
            <div className="stat-card stat-danger">
              <div className="stat-value">{result.attack_count}</div>
              <div className="stat-label">Attacks</div>
            </div>
            <div className="stat-card stat-success">
              <div className="stat-value">{result.normal_count}</div>
              <div className="stat-label">Normal</div>
            </div>
            <div className="stat-card stat-warning">
              <div className="stat-value">{notClassified}</div>
              <div className="stat-label">Not classified</div>
            </div>
          </div>

          {notClassified > 0 && (
            <p className="notice">
              {notClassified} flows had a single packet or zero duration. The model was never
              trained on such flows, so they are not judged. Large numbers of them can
              themselves be a sign of a scan or flood.
            </p>
          )}

          {breakdownData.length > 0 && (
            <>
              <h4>Attack breakdown</h4>
              <ResponsiveContainer width="100%" height={180}>
                <BarChart data={breakdownData}>
                  <XAxis dataKey="name" tick={{ fontSize: 12 }} />
                  <YAxis tick={{ fontSize: 12 }} />
                  <Tooltip />
                  <Bar dataKey="count" radius={[4,4,0,0]}>
                    {breakdownData.map((d,i) => (
                      <Cell key={i} fill={COLORS[d.name] || '#718096'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </>
          )}

          <h4 style={{ marginTop: '1.2rem' }}>
            Per-flow results
            {result.flows.length > MAX_ROWS && ` (first ${MAX_ROWS} of ${result.flows.length}, attacks first)`}
          </h4>
          <div style={{ overflowX: 'auto' }}>
            <table className="event-table">
              <thead>
                <tr>
                  <th>#</th><th>Source</th><th>Destination</th>
                  <th>Dst port</th><th>Label</th><th>Confidence</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(f => (
                  <tr key={f.flow_index}>
                    <td>{f.flow_index + 1}</td>
                    <td><code>{f.src_ip}</code></td>
                    <td><code>{f.dst_ip}</code></td>
                    <td>{f.dst_port}</td>
                    <td>
                      <span className={`badge ${f.label === 'Normal' ? 'badge-normal' : 'badge-attack'}`}>
                        {f.label}
                      </span>
                    </td>
                    <td>{(f.confidence * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
