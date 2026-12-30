import { useState } from 'react'
import { analyzeFlow, errorMessage } from '../api'
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell,
} from 'recharts'

const DEFAULTS = {
  src_ip: '192.168.1.100', dst_ip: '10.0.0.5',
  src_port: 54321, dst_port: 80, proto: 'TCP',
  flow_duration: 150000,
  pkt_fwd: 150,    pkt_bwd: 50,
  bytes_fwd: 50000, bytes_bwd: 10000,
  pkt_len_mean: 300, pkt_len_std: 420, pkt_len_max: 1460,
  fwd_iat_mean: 1000, bwd_iat_mean: 3000,
  flow_bytes_per_sec: 400000, flow_pkts_per_sec: 1333.3, down_up_ratio: 0,
}

const TEXT_FIELDS = new Set(['src_ip', 'dst_ip', 'proto'])

// Defined outside Analyze: a component created on every render loses input focus.
function Field({ label, name, form, onChange, type = 'number', step = 'any' }) {
  return (
    <div className="form-group">
      <label htmlFor={name}>{label}</label>
      <input id={name} type={type} name={name} value={form[name]} onChange={onChange}
             required {...(type === 'number' ? { step, min: 0 } : {})} />
    </div>
  )
}

function ShapChart({ items }) {
  if (!items || items.length === 0) return null
  const data = items.map(i => ({
    name:  i.display_name,
    value: Math.abs(i.shap_value),
    supports: i.direction === 'supports',
    raw:   i.feature_value,
  }))
  return (
    <div className="shap-section">
      <h4>Why this prediction?</h4>
      <p className="shap-subtitle">
        Features with the most influence on the predicted class
      </p>
      <ResponsiveContainer width="100%" height={130}>
        <BarChart data={data} layout="vertical" margin={{ left: 10, right: 20 }}>
          <XAxis type="number" tick={{ fontSize: 11 }} />
          <YAxis type="category" dataKey="name" tick={{ fontSize: 12 }} width={160} />
          <Tooltip
            formatter={(v, n, p) => [
              `SHAP: ${p.payload.value.toFixed(4)}  (value: ${p.payload.raw})`,
              p.payload.supports ? 'Supports this prediction' : 'Opposes this prediction'
            ]}
          />
          <Bar dataKey="value" radius={[0,4,4,0]}>
            {data.map((d, i) => (
              <Cell key={i} fill={d.supports ? '#58a6ff' : '#d69e2e'} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <div className="shap-legend">
        <span className="shap-legend-supports">Blue = supports this prediction</span>
        <span className="shap-legend-opposes">Yellow = opposes this prediction</span>
      </div>
    </div>
  )
}

export default function Analyze() {
  const [form,    setForm]    = useState(DEFAULTS)
  const [result,  setResult]  = useState(null)
  const [loading, setLoading] = useState(false)
  const [error,   setError]   = useState(null)

  const handle = (e) => {
    const { name, value } = e.target
    setForm(p => ({ ...p, [name]: value }))
  }

  const submit = async (e) => {
    e.preventDefault()
    setLoading(true); setError(null); setResult(null)
    try {
      setResult(await analyzeFlow(Object.fromEntries(
        Object.entries(form).map(([k, v]) => [k, TEXT_FIELDS.has(k) ? v : Number(v)])
      )))
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  const field = (label, name, props) => (
    <Field label={label} name={name} form={form} onChange={handle} {...props} />
  )

  return (
    <div>
      <h2 style={{ marginBottom: '1.5rem', color: 'var(--text)' }}>
        Analyze network flow
      </h2>

      {error && <div className="error">{error}</div>}

      <div className="card">
        <h3>Flow information</h3>
        <form onSubmit={submit}>
          <div className="form-row">
            {field('Source IP', 'src_ip', { type: 'text' })}
            {field('Destination IP', 'dst_ip', { type: 'text' })}
            {field('Source port', 'src_port', { step: 1 })}
            {field('Destination port', 'dst_port', { step: 1 })}
          </div>
          <div className="form-row">
            <div className="form-group">
              <label htmlFor="proto">Protocol</label>
              <select id="proto" name="proto" value={form.proto} onChange={handle}>
                <option>TCP</option><option>UDP</option>
              </select>
            </div>
            {field('Flow duration (µs)', 'flow_duration')}
            {field('Fwd packets', 'pkt_fwd', { step: 1 })}
            {field('Bwd packets', 'pkt_bwd', { step: 1 })}
          </div>

          <h4 style={{ margin: '1.2rem 0 0.6rem' }}>Traffic statistics</h4>
          <div className="form-row">
            {field('Fwd bytes', 'bytes_fwd', { step: 1 })}
            {field('Bwd bytes', 'bytes_bwd', { step: 1 })}
            {field('Mean pkt length', 'pkt_len_mean')}
            {field('Pkt length std', 'pkt_len_std')}
            {field('Max pkt length', 'pkt_len_max')}
          </div>
          <div className="form-row">
            {field('Fwd IAT mean (µs)', 'fwd_iat_mean')}
            {field('Bwd IAT mean (µs)', 'bwd_iat_mean')}
            {field('Bytes/sec', 'flow_bytes_per_sec')}
            {field('Packets/sec', 'flow_pkts_per_sec')}
            {field('Down/up ratio', 'down_up_ratio')}
          </div>

          <button type="submit" className="btn btn-primary"
                  disabled={loading} style={{ marginTop: '1rem' }}>
            {loading ? 'Analyzing...' : 'Analyze flow'}
          </button>
        </form>
      </div>

      {result && (
        <div className={`result-box ${result.label !== 'Normal' ? 'result-attack' : ''}`}>
          <h3>Analysis result</h3>
          <div className="result-grid">
            <div className="result-item">
              <span className="result-label">Prediction</span>
              <span className={`badge ${result.label === 'Normal' ? 'badge-normal' : 'badge-attack'}`}>
                {result.label}
              </span>
            </div>
            <div className="result-item">
              <span className="result-label">Confidence</span>
              <span className="result-value">{(result.confidence * 100).toFixed(1)}%</span>
            </div>
            <div className="result-item">
              <span className="result-label">Model version</span>
              <span className="result-value">{result.model_version}</span>
            </div>
            {result.event_id && (
              <div className="result-item">
                <span className="result-label">Event ID</span>
                <code className="result-value">{result.event_id}</code>
              </div>
            )}
          </div>
          <ShapChart items={result.shap_explanation} />
        </div>
      )}
    </div>
  )
}
