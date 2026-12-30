import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuth } from './context/AuthContext'
import Navbar    from './components/Navbar'
import Login     from './pages/Login'
import Dashboard from './pages/Dashboard'
import Analyze   from './pages/Analyze'
import Upload    from './pages/Upload'
import Alerts    from './pages/Alerts'

function PrivateRoute({ children }) {
  const { user } = useAuth()
  return user ? children : <Navigate to="/login" replace />
}

export default function App() {
  const { user } = useAuth()
  return (
    <div className="app">
      {user && <Navbar />}
      <main className={user ? 'main-content' : ''}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/"        element={<PrivateRoute><Dashboard /></PrivateRoute>} />
          <Route path="/analyze" element={<PrivateRoute><Analyze /></PrivateRoute>} />
          <Route path="/upload"  element={<PrivateRoute><Upload /></PrivateRoute>} />
          <Route path="/alerts"  element={<PrivateRoute><Alerts /></PrivateRoute>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  )
}
