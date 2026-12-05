package server

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultLimiterIdleTTL = 5 * time.Minute
	defaultMaxTrackedIPs  = 16384
)

type ipBucket struct {
	tokens   float64
	lastSeen time.Time
}

// IPRateLimiter enforces a bounded-memory per-IP token-bucket rate limit.
type IPRateLimiter struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	idleTTL  time.Duration
	maxIPs   int
	buckets  map[string]*ipBucket
	lastScan time.Time
}

// NewIPRateLimiter constructs a per-IP token bucket limiter.
// If ratePerSec <= 0, rate limiting is disabled (Allow always returns true).
func NewIPRateLimiter(ratePerSec float64, burst int) *IPRateLimiter {
	if burst <= 0 {
		burst = 30
	}
	return &IPRateLimiter{
		rate:    ratePerSec,
		burst:   float64(burst),
		idleTTL: defaultLimiterIdleTTL,
		maxIPs:  defaultMaxTrackedIPs,
		buckets: make(map[string]*ipBucket),
	}
}

// Allow consumes 1 token for ip at time now, returning false if rate-limited.
func (l *IPRateLimiter) Allow(ip string, now time.Time) bool {
	if l == nil || l.rate <= 0 {
		return true
	}
	if ip == "" {
		ip = "unknown"
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.lastScan.IsZero() || now.Sub(l.lastScan) >= time.Minute || len(l.buckets) >= l.maxIPs {
		l.pruneLocked(now)
		l.lastScan = now
	}

	b, exists := l.buckets[ip]
	if !exists {
		if len(l.buckets) >= l.maxIPs {
			// Evict oldest bucket when capacity is reached under IP spoofing/flooding.
			var oldestIP string
			var oldestTime time.Time
			first := true
			for k, v := range l.buckets {
				if first || v.lastSeen.Before(oldestTime) {
					oldestIP = k
					oldestTime = v.lastSeen
					first = false
				}
			}
			if !first {
				delete(l.buckets, oldestIP)
			}
		}
		l.buckets[ip] = &ipBucket{
			tokens:   l.burst - 1,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastSeen = now
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

func (l *IPRateLimiter) pruneLocked(now time.Time) {
	for ip, b := range l.buckets {
		if now.Sub(b.lastSeen) > l.idleTTL {
			delete(l.buckets, ip)
		}
	}
}

func extractClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				candidate := strings.TrimSpace(parts[i])
				if ip := net.ParseIP(candidate); ip != nil {
					return ip.String()
				}
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
