import { createContext, useContext, useState, useEffect } from 'react'
import { login as apiLogin } from '../api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try { return JSON.parse(localStorage.getItem('dd_user')) } catch { return null }
  })

  const login = async (username, password) => {
    const data = await apiLogin(username, password)
    localStorage.setItem('dd_token', data.access_token)
    const u = { username: data.username, role: data.role }
    localStorage.setItem('dd_user', JSON.stringify(u))
    setUser(u)
    return data
  }

  const logout = () => {
    localStorage.removeItem('dd_token')
    localStorage.removeItem('dd_user')
    setUser(null)
  }

  return (
    <AuthContext.Provider value={{ user, login, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export const useAuth = () => useContext(AuthContext)
