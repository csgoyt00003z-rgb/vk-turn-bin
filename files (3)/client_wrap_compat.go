// wrap_compat_client.go — клиентская сторона ChaCha20-XOR обертки (compat v0.11.0).
//
// Алгоритм идентичен client/wrap.go из v0.11.0.
// Отличие от сервера: клиент сбрасывает MSB в sessionID/SSRC (сервер устанавливает).
//
// Использование в client/main.go:
//
//   if opts.wrapMode {
//       wrapKey, _ := ParseCompatClientWrapKey(opts.wrapKeyHex)
//       setCompatWrapDialer(wrapKey)
//   }
//   // затем в месте DTLS-дозвона:
//   rawConn, _ := net.DialUDP("udp", nil, serverAddr)
//   wrappedConn, _ := WrapConnIfEnabled(rawConn)
//   dtlsConn, _ := dtls.Client(wrappedConn, dtlsConfig)

package main

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	clientWrapKeyLen    = 32
	clientWrapRTPHdrLen = 12
	clientWrapNonceLen  = 12
	clientWrapTagLen    = 16
	clientWrapHeaderLen = clientWrapRTPHdrLen + clientWrapNonceLen
	clientWrapOverhead  = clientWrapHeaderLen + clientWrapTagLen
	clientWrapRTPVer    = 0x80
	clientWrapRTPPT     = 0x6F
	clientWrapTSStep    = 960
)

var clientWrapBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048+clientWrapOverhead)
		return &b
	},
}

type clientWrapState struct {
	aead cipher.AEAD
}

func newClientWrapState(key []byte) (*clientWrapState, error) {
	if len(key) != clientWrapKeyLen {
		return nil, fmt.Errorf("client wrap: key must be %d bytes (got %d)", clientWrapKeyLen, len(key))
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("client wrap: aead init: %w", err)
	}
	return &clientWrapState{aead: aead}, nil
}

// ParseCompatClientWrapKey декодирует hex-строку ключа (64 hex-символа → 32 байта).
func ParseCompatClientWrapKey(hexKey string) ([]byte, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("-wrap-key invalid hex: %w", err)
	}
	if len(key) != clientWrapKeyLen {
		return nil, fmt.Errorf("-wrap-key must decode to %d bytes (got %d)", clientWrapKeyLen, len(key))
	}
	return key, nil
}

// GenCompatClientWrapKey генерирует случайный ключ и возвращает его в hex.
// Вывод совместим с -gen-wrap-key из v0.11.0.
func GenCompatClientWrapKey() (string, error) {
	key := make([]byte, clientWrapKeyLen)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("gen-wrap-key: rand.Read: %w", err)
	}
	return hex.EncodeToString(key), nil
}

// clientWrapConn оборачивает net.Conn (обычно *net.UDPConn) в ChaCha20-XOR слой.
// Реализует интерфейс net.Conn и прозрачно шифрует/расшифровывает пакеты.
type clientWrapConn struct {
	net.Conn
	ws        *clientWrapState
	sessionID [4]byte
	ssrc      [4]byte
	counter   atomic.Uint64
	seq       atomic.Uint32
	timestamp atomic.Uint32
}

func newClientWrapConn(inner net.Conn, ws *clientWrapState) (*clientWrapConn, error) {
	c := &clientWrapConn{Conn: inner, ws: ws}
	var rnd [14]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("client wrap: rand init: %w", err)
	}
	copy(c.sessionID[:], rnd[0:4])
	copy(c.ssrc[:], rnd[4:8])
	// Клиент СБРАСЫВАЕТ MSB — сервер v0.11.0 использует это для различения направлений.
	c.sessionID[0] &^= 0x80
	c.ssrc[0] &^= 0x80
	c.seq.Store(uint32(binary.BigEndian.Uint16(rnd[8:10])))
	c.timestamp.Store(binary.BigEndian.Uint32(rnd[10:14]))

	var cb [8]byte
	if _, err := rand.Read(cb[:]); err != nil {
		return nil, fmt.Errorf("client wrap: counter rand: %w", err)
	}
	c.counter.Store(binary.BigEndian.Uint64(cb[:]))
	return c, nil
}

// Write шифрует пакет p и записывает его в обёрнутое соединение.
func (c *clientWrapConn) Write(p []byte) (int, error) {
	wireLen := clientWrapOverhead + len(p)
	bp := clientWrapBufPool.Get().(*[]byte) //nolint:errcheck
	out := *bp
	if cap(out) < wireLen {
		out = make([]byte, wireLen)
		*bp = out
	}
	out = out[:wireLen]
	defer clientWrapBufPool.Put(bp)

	// RTP header (имитация для обфускации)
	out[0] = clientWrapRTPVer
	out[1] = clientWrapRTPPT
	seq := uint16(c.seq.Add(1) - 1)
	binary.BigEndian.PutUint16(out[2:4], seq)
	ts := c.timestamp.Add(clientWrapTSStep) - clientWrapTSStep
	binary.BigEndian.PutUint32(out[4:8], ts)
	copy(out[8:12], c.ssrc[:])

	// Nonce = sessionID (4 байта) + counter (8 байт) = 12 байт
	noncePos := clientWrapRTPHdrLen
	copy(out[noncePos:noncePos+4], c.sessionID[:])
	ctr := c.counter.Add(1) - 1
	binary.BigEndian.PutUint64(out[noncePos+4:noncePos+clientWrapNonceLen], ctr)

	nonce := out[noncePos : noncePos+clientWrapNonceLen]
	aad := out[:clientWrapHeaderLen] // RTP header + nonce = AAD
	ctPos := clientWrapHeaderLen
	copy(out[ctPos:], p)
	c.ws.aead.Seal(out[ctPos:ctPos], nonce, out[ctPos:ctPos+len(p)], aad)

	_, err := c.Conn.Write(out)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read расшифровывает пакет, полученный из обёрнутого соединения.
func (c *clientWrapConn) Read(p []byte) (int, error) {
	bp := clientWrapBufPool.Get().(*[]byte) //nolint:errcheck
	buf := *bp
	need := len(p) + clientWrapOverhead
	if cap(buf) < need {
		buf = make([]byte, need)
		*bp = buf
	}
	defer clientWrapBufPool.Put(bp)

	n, err := c.Conn.Read(buf[:cap(buf)])
	if err != nil {
		return 0, err
	}
	wire := buf[:n]
	if len(wire) < clientWrapOverhead {
		return 0, errors.New("client wrap: packet too short")
	}
	nonce := wire[clientWrapRTPHdrLen : clientWrapRTPHdrLen+clientWrapNonceLen]
	aad := wire[:clientWrapHeaderLen]
	ct := wire[clientWrapHeaderLen:]

	plain, err := c.ws.aead.Open(ct[:0], nonce, ct, aad)
	if err != nil {
		return 0, fmt.Errorf("client wrap: AEAD open: %w", err)
	}
	if len(plain) > len(p) {
		return 0, errors.New("client wrap: dst buffer too small")
	}
	copy(p[:len(plain)], plain)
	return len(plain), nil
}

// SetDeadline / SetReadDeadline / SetWriteDeadline делегируются внутреннему соединению.
func (c *clientWrapConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(t) }
func (c *clientWrapConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(t) }
func (c *clientWrapConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }

// ─── Глобальный singleton wrap-state ────────────────────────────────────────

var (
	activeClientWrapState *clientWrapState
	activeClientWrapMu    sync.Mutex
)

// setCompatWrapDialer активирует wrap-mode для последующих DTLS-соединений.
// Вызывать один раз в main() до создания любых соединений.
func setCompatWrapDialer(key []byte) {
	ws, err := newClientWrapState(key)
	if err != nil {
		panic(fmt.Sprintf("setCompatWrapDialer: %v", err))
	}
	activeClientWrapMu.Lock()
	activeClientWrapState = ws
	activeClientWrapMu.Unlock()
}

// WrapConnIfEnabled оборачивает соединение в ChaCha20-XOR слой, если wrap-mode активен.
// Вызывать сразу после установки raw UDP-соединения, до DTLS-рукопожатия.
// Если wrap-mode не активирован, возвращает conn без изменений.
func WrapConnIfEnabled(conn net.Conn) (net.Conn, error) {
	activeClientWrapMu.Lock()
	ws := activeClientWrapState
	activeClientWrapMu.Unlock()
	if ws == nil {
		return conn, nil
	}
	return newClientWrapConn(conn, ws)
}
