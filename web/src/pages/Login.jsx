import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { errorMessage } from '../api'
import { useAuth } from '../context/AuthContext'

export default function Login() {
  const { login } = useAuth()
  const navigate  = useNavigate()
  const [form, setForm]     = useState({ username: '', password: '' })
  const [error, setError]   = useState(null)
  const [loading, setLoading] = useState(false)

  const handle = (e) => setForm(p => ({ ...p, [e.target.name]: e.target.value }))

  const submit = async (e) => {
    e.preventDefault()
    setLoading(true); setError(null)
    try {
      await login(form.username, form.password)
      navigate('/')
    } catch (err) {
      setError(errorMessage(err, 'Login failed'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-brand">
          <div className="login-logo">DD</div>
          <h1>deepdetect</h1>
          <p>Network Intrusion Detection System</p>
        </div>

        {error && <div className="error">{error}</div>}

        <form onSubmit={submit} className="login-form">
          <div className="form-group">
            <label>Username</label>
            <input
              name="username" value={form.username} onChange={handle}
              placeholder="Enter username" required autoFocus
            />
          </div>
          <div className="form-group">
            <label>Password</label>
            <input
              type="password" name="password" value={form.password} onChange={handle}
              placeholder="Enter password" required
            />
          </div>
          <button type="submit" className="btn btn-primary btn-full" disabled={loading}>
            {loading ? 'Signing in...' : 'Sign in'}
          </button>
        </form>

        <p className="login-hint">
          First run? See “Create the first admin” in the README.
        </p>
      </div>
    </div>
  )
}
