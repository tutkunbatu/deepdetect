import axios from 'axios'

const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000'

const api = axios.create({
  baseURL: API_BASE,
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('dd_token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

api.interceptors.response.use(
  (r) => r,
  (err) => {
    // A failed login is also a 401, and the login page shows that error itself.
    if (err.response?.status === 401 && err.config?.url !== '/auth/login') {
      localStorage.removeItem('dd_token')
      localStorage.removeItem('dd_user')
      window.location.href = '/login'
    }
    return Promise.reject(err)
  }
)

export const login = (username, password) => {
  const form = new URLSearchParams()
  form.append('username', username)
  form.append('password', password)
  return api.post('/auth/login', form, {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  }).then(r => r.data)
}

export const getMe         = ()         => api.get('/auth/me').then(r => r.data)
export const getEvents     = (limit=50) => api.get('/events', { params: { limit } }).then(r => r.data)
export const getEventStats = ()         => api.get('/events/stats').then(r => r.data)
export const analyzeFlow   = (data)     => api.post('/analyze', data).then(r => r.data)
export const getAlerts     = (opts={})  => api.get('/alerts', { params: opts }).then(r => r.data)
export const getAlertCount = ()         => api.get('/alerts/count').then(r => r.data)
export const dismissAlert  = (id)       => api.delete(`/alerts/${id}`).then(r => r.data)
export const uploadPcap    = (file)     => {
  const form = new FormData()
  form.append('file', file)
  return api.post('/upload/pcap', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  }).then(r => r.data)
}
export const getModelInfo  = ()         => api.get('/model/info').then(r => r.data)
export const healthCheck   = ()         => api.get('/health').then(r => r.data)

export const WS_URL = API_BASE.replace(/^http/, 'ws') + '/ws'
// FastAPI returns a string, or a list of validation problems.
export const errorMessage = (err, fallback = 'Request failed') => {
  const detail = err.response?.data?.detail
  if (Array.isArray(detail)) {
    return detail.map(d => `${d.loc?.at(-1)}: ${d.msg}`).join('; ')
  }
  return detail || err.message || fallback
}

export default api
