package hub

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/CabbageSong/bifrost/internal/auth"
)

func TestIsCacheableAsset(t *testing.T) {
	cases := []struct {
		cc   string
		want bool
	}{
		{"", false},
		{"no-cache", false},
		{"no-store", false},
		{"public, no-cache, must-revalidate", false},
		{"private, max-age=3600", false},
		{"public, max-age=0", false},
		{"public, max-age=31536000, immutable", true},
		{"public, max-age=600", true},
	}
	for _, tc := range cases {
		if got := isCacheableAsset(tc.cc); got != tc.want {
			t.Errorf("isCacheableAsset(%q) = %v, want %v", tc.cc, got, tc.want)
		}
	}
}

func dialTestWS(t *testing.T, addr, path string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 handshake, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	_ = sha1.Size
	return conn, br
}

func writeMaskedTextFrame(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	var hdr []byte
	hdr = append(hdr, 0x81) // FIN + text
	n := len(payload)
	if n < 126 {
		hdr = append(hdr, 0x80|byte(n))
	} else {
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	}
	mask := [4]byte{1, 2, 3, 4}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := conn.Write(append(hdr, masked...)); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}
}

func readServerTextFrame(t *testing.T, br *bufio.Reader) []byte {
	t.Helper()
	for {
		b1, err := br.ReadByte()
		if err != nil {
			t.Fatalf("read ws opcode: %v", err)
		}
		b2, err := br.ReadByte()
		if err != nil {
			t.Fatalf("read ws len: %v", err)
		}
		length := int(b2 & 0x7f)
		if length == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				t.Fatalf("read ws ext16: %v", err)
			}
			length = int(binary.BigEndian.Uint16(ext[:]))
		} else if length == 127 {
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				t.Fatalf("read ws ext64: %v", err)
			}
			length = int(binary.BigEndian.Uint64(ext[:]))
		}
		if (b2 & 0x80) != 0 {
			var mask [4]byte
			if _, err := io.ReadFull(br, mask[:]); err != nil {
				t.Fatalf("read ws mask: %v", err)
			}
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(br, data); err != nil {
			t.Fatalf("read ws payload: %v", err)
		}
		if (b1 & 0x0f) == 0x8 {
			t.Fatalf("unexpected ws close frame")
		}
		if (b1 & 0x0f) == 0x1 {
			return data
		}
	}
}

func TestAssetCachingRespectsCacheControl(t *testing.T) {
	tmpCache := t.TempDir()
	tmpData := t.TempDir()
	h := NewHub("", tmpCache, tmpData)

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	_ = auth.VerifyDeviceJWT

	ts := httptest.NewServer(h)
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	// Connect Host WS for room_cache_test
	wsConn, wsReader := dialTestWS(t, addr, "/_signal?role=host&room=room_cache_test")
	defer wsConn.Close()

	// Expect registered confirmation
	regReply := readServerTextFrame(t, wsReader)
	if !strings.Contains(string(regReply), `"registered"`) {
		t.Fatalf("expected registered, got %s", regReply)
	}
	_ = pubPEM

	// Host responder goroutine
	var noCacheHits atomic.Int32
	var immutableHits atomic.Int32
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			b, err := func() ([]byte, error) {
				// Use small wrapper so closed conn exits quietly
				b1, err := wsReader.ReadByte()
				if err != nil {
					return nil, err
				}
				_ = wsReader.UnreadByte()
				_ = b1
				return readServerTextFrame(t, wsReader), nil
			}()
			if err != nil {
				return
			}
			var env SignalEnvelope
			if json.Unmarshal(b, &env) != nil || env.Type != "static:req" {
				continue
			}
			var p struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(env.Payload, &p)
			var res StaticAssetResponse
			if p.Path == "/plugins/@dsh-plugin/webrtc-p2p/client.js" {
				n := noCacheHits.Add(1)
				res = StaticAssetResponse{
					Status:      http.StatusOK,
					ContentType: "application/javascript",
					Cache:       "no-cache",
					BodyBase64:  base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll("v=__N__", "__N__", string(rune('0'+n))))),
				}
			} else {
				n := immutableHits.Add(1)
				res = StaticAssetResponse{
					Status:      http.StatusOK,
					ContentType: "application/javascript",
					Cache:       "public, max-age=31536000, immutable",
					BodyBase64:  base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll("imm=__N__", "__N__", string(rune('0'+n))))),
				}
			}
			resBytes, _ := json.Marshal(res)
			out, _ := json.Marshal(SignalEnvelope{Type: "static:res", ReqID: env.ReqID, Payload: resBytes})
			var hdr []byte
			hdr = append(hdr, 0x81)
			l := len(out)
			if l < 126 {
				hdr = append(hdr, 0x80|byte(l))
			} else {
				hdr = append(hdr, 0x80|126, byte(l>>8), byte(l))
			}
			mask := [4]byte{1, 2, 3, 4}
			hdr = append(hdr, mask[:]...)
			masked := make([]byte, l)
			for i := 0; i < l; i++ {
				masked[i] = out[i] ^ mask[i%4]
			}
			_, _ = wsConn.Write(append(hdr, masked...))
		}
	}()

	// 1. Fetch unhashed no-cache plugin script twice: must hit host both times & keep Cache-Control: no-cache.
	for i := 1; i <= 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/plugins/@dsh-plugin/webrtc-p2p/client.js", nil)
		req.Host = "room_cache_test.example.com"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET no-cache #%d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if gotCC := resp.Header.Get("Cache-Control"); gotCC != "no-cache" {
			t.Fatalf("GET no-cache #%d Cache-Control = %q, want no-cache", i, gotCC)
		}
		want := "v=" + string(rune('0'+i))
		if string(body) != want {
			t.Fatalf("GET no-cache #%d body = %q, want %q", i, string(body), want)
		}
	}
	if noCacheHits.Load() != 2 {
		t.Fatalf("expected 2 host fetches for no-cache asset, got %d", noCacheHits.Load())
	}

	// 2. Fetch immutable hashed script twice: must hit host only once, serving second from cache.
	for i := 1; i <= 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/plugins/bundle.js?rev=abc", nil)
		req.Host = "room_cache_test.example.com"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET immutable #%d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "imm=1" {
			t.Fatalf("GET immutable #%d body = %q, want imm=1", i, string(body))
		}
	}
	if immutableHits.Load() != 1 {
		t.Fatalf("expected 1 host fetch for immutable asset, got %d", immutableHits.Load())
	}

	// 3. Verify stale non-cacheable disk entry is ignored.
	rm := h.getOrCreateRoom("room_cache_test")
	h.saveAssetToDisk(rm.ID, "/plugins/stale.js", &CachedAsset{
		Status:      http.StatusOK,
		ContentType: "application/javascript",
		Cache:       "no-cache",
		Body:        []byte("stale"),
	})
	if loaded := h.loadAssetFromDisk(rm.ID, "/plugins/stale.js", rm); loaded != nil {
		t.Fatalf("expected stale non-cacheable disk asset to be rejected, got %+v", loaded)
	}
}
