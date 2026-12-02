// Per-deployment config. Leave empty when the page is served by the Host itself or by Bifrost:
// the transport auto-detects the mode. Serve this file with Cache-Control: no-store.
//
// Standalone frontend tunnelling through Bifrost (room comes from here or from ?room=):
//   window.__BIFROST_CONFIG__ = { signalUrl: 'wss://c.example.com/_signal', room: 'room_a' }
//
// Standalone frontend talking directly to a reachable Host HTTP API (Host must send CORS headers):
//   window.__BIFROST_CONFIG__ = { mode: 'direct', apiBase: 'https://host.lan:8080' }
window.__BIFROST_CONFIG__ = window.__BIFROST_CONFIG__ || {}
