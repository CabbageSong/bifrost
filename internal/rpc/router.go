package rpc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	ErrCodeBadRequest     = "BAD_REQUEST"
	ErrCodeMethodNotFound = "METHOD_NOT_FOUND"
	ErrCodeUnauthorized   = "UNAUTHORIZED"
	ErrCodeInternal       = "INTERNAL_ERROR"
)

// Error represents a structured application/RPC error sent as an ERR (0x04) frame.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("rpc error [%s]: %s", e.Code, e.Message)
}

// NewError creates a structured RPC error.
func NewError(code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// Request represents an incoming RPC call decoded from a REQ (0x01) frame.
type Request struct {
	RequestID uint32
	Method    string
	Params    json.RawMessage
	Subject   string
}

// DecodeParams unmarshals JSON request parameters into dst.
func (r *Request) DecodeParams(dst any) error {
	if len(r.Params) == 0 || string(r.Params) == "null" {
		return nil
	}
	if err := json.Unmarshal(r.Params, dst); err != nil {
		return NewError(ErrCodeBadRequest, "invalid request params: "+err.Error())
	}
	return nil
}

// Response represents the return value of an RPC HandlerFunc.
type Response struct {
	Data     any
	Binary   []byte
	IsBinary bool
}

// JSONResponse wraps a JSON-serializable value as an RPC response.
func JSONResponse(v any) Response {
	return Response{Data: v, IsBinary: false}
}

// BinaryResponse wraps raw bytes as a binary (IS_BINARY=1) RPC response.
func BinaryResponse(b []byte) Response {
	return Response{Binary: b, IsBinary: true}
}

// HandlerFunc handles an incoming RPC request on a peer Session.
type HandlerFunc func(ctx context.Context, sess *Session, req *Request) (Response, error)

// Middleware wraps a HandlerFunc to enforce cross-cutting policies (e.g., authentication).
type Middleware func(next HandlerFunc) HandlerFunc

// Router dispatches RPC methods through registered middlewares to handlers.
type Router struct {
	mu          sync.RWMutex
	middlewares []Middleware
	handlers    map[string]HandlerFunc
}

// NewRouter creates an empty RPC Router.
func NewRouter() *Router {
	return &Router{
		handlers: make(map[string]HandlerFunc),
	}
}

// Use appends one or more middlewares to the router chain.
func (rt *Router) Use(mws ...Middleware) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.middlewares = append(rt.middlewares, mws...)
}

// Handle registers a handler for the given RPC method name.
func (rt *Router) Handle(method string, h HandlerFunc) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.handlers[method] = h
}

// Dispatch invokes the middleware chain and target handler for req.
func (rt *Router) Dispatch(ctx context.Context, sess *Session, req *Request) (Response, error) {
	rt.mu.RLock()
	h, exists := rt.handlers[req.Method]
	mws := make([]Middleware, len(rt.middlewares))
	copy(mws, rt.middlewares)
	rt.mu.RUnlock()

	final := h
	if !exists {
		final = func(_ context.Context, _ *Session, r *Request) (Response, error) {
			return Response{}, NewError(ErrCodeMethodNotFound, fmt.Sprintf("unknown method %q", r.Method))
		}
	}

	for i := len(mws) - 1; i >= 0; i-- {
		final = mws[i](final)
	}
	return final(ctx, sess, req)
}

type tokenEntry struct {
	subject   string
	expiresAt time.Time
}

const defaultMaxActiveTokens = 4096

// TokenAuthenticator issues session tokens and provides an RPC authentication middleware
// that blocks unauthenticated calls prior to auth.login.
type TokenAuthenticator struct {
	mu            sync.RWMutex
	publicMethods map[string]struct{}
	tokens        map[string]tokenEntry
	defaultTTL    time.Duration
	maxTokens     int
}

// NewTokenAuthenticator creates a token authenticator with the specified public (unauthenticated) methods.
func NewTokenAuthenticator(defaultTTL time.Duration, publicMethods ...string) *TokenAuthenticator {
	if defaultTTL <= 0 {
		defaultTTL = 12 * time.Hour
	}
	pub := map[string]struct{}{
		"auth.login": {},
		"sys.ping":   {},
	}
	for _, m := range publicMethods {
		pub[m] = struct{}{}
	}
	return &TokenAuthenticator{
		publicMethods: pub,
		tokens:        make(map[string]tokenEntry),
		defaultTTL:    defaultTTL,
		maxTokens:     defaultMaxActiveTokens,
	}
}

// IssueToken generates a cryptographically random token for subject and binds it to sess if non-nil.
func (ta *TokenAuthenticator) IssueToken(sess *Session, subject string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	tok := hex.EncodeToString(b)
	now := time.Now()
	exp := now.Add(ta.defaultTTL)

	var prevSessToken string
	if sess != nil {
		prevSessToken = sess.AuthToken()
	}

	ta.mu.Lock()
	if prevSessToken != "" {
		delete(ta.tokens, prevSessToken)
	}
	for k, v := range ta.tokens {
		if now.After(v.expiresAt) {
			delete(ta.tokens, k)
		}
	}
	if len(ta.tokens) >= ta.maxTokens {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range ta.tokens {
			if first || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
				first = false
			}
		}
		if !first {
			delete(ta.tokens, oldestKey)
		}
	}
	ta.tokens[tok] = tokenEntry{
		subject:   subject,
		expiresAt: exp,
	}
	ta.mu.Unlock()

	if sess != nil {
		sess.SetAuthToken(tok, subject)
	}
	return tok
}

// ValidateToken verifies a token string and returns the authenticated subject.
func (ta *TokenAuthenticator) ValidateToken(tok string) (string, bool) {
	if tok == "" {
		return "", false
	}
	now := time.Now()
	ta.mu.RLock()
	entry, ok := ta.tokens[tok]
	ta.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return "", false
	}
	return entry.subject, true
}

// Middleware intercepts non-public RPC methods unless a valid session or params token is supplied.
func (ta *TokenAuthenticator) Middleware() Middleware {
	return func(next HandlerFunc) HandlerFunc {
		return func(ctx context.Context, sess *Session, req *Request) (Response, error) {
			if _, isPublic := ta.publicMethods[req.Method]; isPublic {
				return next(ctx, sess, req)
			}

			var probe struct {
				Token *string `json:"token"`
			}
			if len(req.Params) > 0 && string(req.Params) != "null" {
				_ = json.Unmarshal(req.Params, &probe)
			}

			var tokenToCheck string
			if probe.Token != nil {
				tokenToCheck = *probe.Token
			} else if sess != nil {
				tokenToCheck = sess.AuthToken()
			}

			subject, valid := ta.ValidateToken(tokenToCheck)
			if !valid {
				return Response{}, NewError(ErrCodeUnauthorized, "authentication required")
			}
			req.Subject = subject
			if sess != nil && sess.AuthToken() == "" {
				sess.SetAuthToken(tokenToCheck, subject)
			}
			return next(ctx, sess, req)
		}
	}
}

// ConstantTimeEqual compares two credential strings in constant time without leaking length.
func ConstantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func toWireError(err error) Error {
	var rpcErr *Error
	if errors.As(err, &rpcErr) && rpcErr != nil {
		code := rpcErr.Code
		if code == "" {
			code = ErrCodeInternal
		}
		return Error{Code: code, Message: rpcErr.Message}
	}
	return Error{
		Code:    ErrCodeInternal,
		Message: "internal server error",
	}
}
