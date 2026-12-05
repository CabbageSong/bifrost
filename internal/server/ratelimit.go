package server

import (
	"container/list"
	"fmt"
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
	ip       string
	tokens   float64
	lastSeen time.Time
	elem     *list.Element
}

// IPRateLimiter enforces a bounded-memory per-IP token-bucket rate limit with O(1) LRU eviction.
type IPRateLimiter struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	idleTTL  time.Duration
	maxIPs   int
	buckets  map[string]*ipBucket
	lru      *list.List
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
		lru:     list.New(),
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

	if l.lastScan.IsZero() || now.Sub(l.lastScan) >= time.Minute {
		l.pruneLocked(now)
		l.lastScan = now
	}

	b, exists := l.buckets[ip]
	if !exists {
		if len(l.buckets) >= l.maxIPs {
			// O(1) eviction of the least-recently-used bucket.
			if oldest := l.lru.Back(); oldest != nil {
				evicted := oldest.Value.(*ipBucket)
				l.lru.Remove(oldest)
				delete(l.buckets, evicted.ip)
			}
		}
		b = &ipBucket{
			ip:       ip,
			tokens:   l.burst - 1,
			lastSeen: now,
		}
		b.elem = l.lru.PushFront(b)
		l.buckets[ip] = b
		return true
	}

	l.lru.MoveToFront(b.elem)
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
	// Walk from tail (oldest) and stop early once buckets are within idleTTL.
	for e := l.lru.Back(); e != nil; {
		prev := e.Prev()
		b := e.Value.(*ipBucket)
		if now.Sub(b.lastSeen) <= l.idleTTL {
			break
		}
		l.lru.Remove(e)
		delete(l.buckets, b.ip)
		e = prev
	}
}

// ParseTrustedProxies parses a comma-separated list of CIDR ranges or single IPs.
func ParseTrustedProxies(rawList []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, raw := range rawList {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, ipNet, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("invalid proxy CIDR %q: %w", s, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid proxy IP %q", s)
		}
		bits := 128
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
			bits = 32
		}
		nets = append(nets, &net.IPNet{
			IP:   ip,
			Mask: net.CIDRMask(bits, bits),
		})
	}
	return nets, nil
}

func defaultTrustedProxies() []*net.IPNet {
	nets, _ := ParseTrustedProxies([]string{
		"127.0.0.0/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	})
	return nets
}

func isTrustedProxyIP(remoteIP net.IP, trusted []*net.IPNet) bool {
	if remoteIP == nil {
		return false
	}
	for _, n := range trusted {
		if n.Contains(remoteIP) {
			return true
		}
	}
	return false
}

func extractRemoteIP(r *http.Request) net.IP {
	raw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return net.ParseIP(raw)
}

func extractClientIP(r *http.Request, trustProxy bool, trusted []*net.IPNet) string {
	remoteIP := extractRemoteIP(r)
	if trustProxy && isTrustedProxyIP(remoteIP, trusted) {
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
	if remoteIP != nil {
		return remoteIP.String()
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
