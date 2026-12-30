import { NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { useState, useEffect } from 'react'
import { getAlertCount } from '../api'

export default function Navbar() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [alertCount, setAlertCount] = useState(0)

  useEffect(() => {
    if (!user) return
    getAlertCount().then(c => setAlertCount(c.total)).catch(() => {})
    const id = setInterval(() => {
      getAlertCount().then(c => setAlertCount(c.total)).catch(() => {})
    }, 30000)
    return () => clearInterval(id)
  }, [user])

  const doLogout = () => { logout(); navigate('/login') }

  return (
    <nav className="navbar">
      <div className="navbar-brand">
        <span className="navbar-logo">DD</span>
        <span className="navbar-title">deepdetect</span>
      </div>

      <div className="navbar-links">
        <NavLink to="/"        className="nav-link" end>Dashboard</NavLink>
        <NavLink to="/analyze" className="nav-link">Analyze</NavLink>
        <NavLink to="/upload"  className="nav-link">PCAP upload</NavLink>
        <NavLink to="/alerts"  className="nav-link">
          Alerts
          {alertCount > 0 && <span className="alert-badge">{alertCount}</span>}
        </NavLink>
      </div>

      <div className="navbar-user">
        <span className={`role-chip role-${user?.role}`}>{user?.role}</span>
        <span className="navbar-username">{user?.username}</span>
        <button className="btn btn-sm" onClick={doLogout}>Sign out</button>
      </div>
    </nav>
  )
}
