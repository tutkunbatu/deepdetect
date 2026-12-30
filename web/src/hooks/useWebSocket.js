import { useEffect } from 'react'
import { WS_URL } from '../api'

const POLICY_VIOLATION = 1008   // server rejected or expired our token

export function useWebSocket(onMessage) {
  useEffect(() => {
    let ws, timer
    let retries = 0
    let stopped = false

    const connect = () => {
      ws = new WebSocket(WS_URL)

      // The token goes in the first message, never in the URL.
      ws.onopen = () => ws.send(JSON.stringify({
        type: 'auth', token: localStorage.getItem('dd_token'),
      }))

      ws.onmessage = (e) => {
        const msg = JSON.parse(e.data)
        if (msg.type === 'connected') retries = 0
        if (msg.type !== 'ping') onMessage(msg)
      }

      ws.onclose = (e) => {
        if (stopped || e.code === POLICY_VIOLATION) return
        // Exponential back-off: 1s, 2s, 4s, ... max 30s
        timer = setTimeout(connect, Math.min(1000 * 2 ** retries++, 30000))
      }
    }

    // Deferred so React's development double-mount doesn't open two sockets.
    timer = setTimeout(connect, 0)
    return () => {
      stopped = true
      clearTimeout(timer)
      ws?.close()
    }
  }, [onMessage])
}
