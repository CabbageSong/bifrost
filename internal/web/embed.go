package web

import _ "embed"

// FallbackHTML is returned when a room's Host has not yet uploaded or served its UI shell,
// or when waiting for the Host to come online.
//
//go:embed fallback.html
var FallbackHTML []byte

// AdminHTML provides the single-user WebAuthn Passkey administration console.
//
//go:embed admin.html
var AdminHTML []byte
