import { createTransport } from './bifrost-transport.js'

// The ONLY network entry point for API calls. Never call window.fetch('/api/...') directly:
// in Bifrost mode that request would hit the gateway, not the Host.
const transport = createTransport({ promptToken: false })
const api = (path, init) => transport.fetch(path, init)

const $ = (id) => document.getElementById(id)
const out = (value) => ($('output').textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2))

const LABELS = {
  direct: 'direct HTTP',
  connecting: 'connecting…',
  relay: 'Bifrost relay',
  p2p: 'WebRTC P2P',
  reconnecting: 'reconnecting…',
  'need-token': 'token required',
  'auth-failed': 'wrong token',
  closed: 'closed',
}

transport.onStatus((s) => {
  $('status').textContent = LABELS[s.state] || s.state
  $('status').dataset.state = s.state
  $('token-form').hidden = !(s.state === 'need-token' || s.state === 'auth-failed')
})

$('token-form').addEventListener('submit', (e) => {
  e.preventDefault()
  transport.setToken($('token-input').value).catch((err) => out(`connect failed: ${err.message}`))
})

$('hello-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/hello')
    out(await res.json())
  } catch (err) {
    out(`request failed: ${err.message}`)
  }
})

$('echo-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  try {
    const res = await api('/api/echo', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: $('echo-input').value }),
    })
    out(await res.json())
  } catch (err) {
    out(`request failed: ${err.message}`)
  }
})
