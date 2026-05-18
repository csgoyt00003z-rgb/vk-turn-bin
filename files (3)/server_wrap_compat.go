// wrap_compat.go — ChaCha20-XOR DTLS obfuscation layer (compat v0.11.0).
//
// Позволяет серверу v1.8.3 принимать клиентов v0.11.0 с флагом -wrap/-wrap-key.
// Wire-формат полностью идентичен server/wrap.go из v0.11.0.
//
// Использование в server/main.go:
//
//   if opts.wrapMode {
//       wrapKey, _ := ParseCompatWrapKey(opts.wrapKeyHex)
//       wrapPL, _ := ListenWrappedCompat(addr, wrapKey)
//       listener, err = dtls.NewListenerWithOptions(wrapPL, dtlsConfig)
//   }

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

	dtlsnet "github.com/pion/dtls/v3/pkg/net"
	pionudp "github.com/pion/transport/v4/udp"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	compatWrapKeyLen    = 32
	compatWrapRTPHdrLen = 12
	compatWrapNonceLen  = 12
	compatWrapTagLen    = 16
	compatWrapHeaderLen = compatWrapRTPHdrLen + compatWrapNonceLen
	compatWrapOverhead  = compatWrapHeaderLen + compatWrapTagLen
	compatWrapRTPVer    = 0x80
	compatWrapRTPPT     = 0x6F
	compatWrapTSStep    = 960
)

var compatBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 1600+compatWrapOverhead)
		return &b
	},
}

type compatWrapState struct {
	aead cipher.AEAD
}

func newCompatWrapState(key []byte) (*compatWrapState, error) {
	if len(key) != compatWrapKeyLen {
		return nil, fmt.Errorf("compat wrap: key must be %d bytes (got %d)", compatWrapKeyLen, len(key))
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("compat wrap: aead init: %w", err)
	}
	return &compatWrapState{aead: aead}, nil
}

// ParseCompatWrapKey декодирует hex-строку в 32-байтовый ключ.
func ParseCompatWrapKey(hexKey string) ([]byte, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("-wrap-key invalid hex: %w", err)
	}
	if len(key) != compatWrapKeyLen {
		return nil, fmt.Errorf("-wrap-key must decode to %d bytes (got %d)", compatWrapKeyLen, len(key))
	}
	return key, nil
}

// GenCompatWrapKey генерирует случайный 32-байтовый ключ и возвращает его в hex.
func GenCompatWrapKey() (string, error) {
	key := make([]byte, compatWrapKeyLen)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("gen-wrap-key: rand.Read: %w", err)
	}
	return hex.EncodeToString(key), nil
}

// ListenWrappedCompat открывает UDP-listener с ChaCha20-XOR оберткой (compat v0.11.0).
func ListenWrappedCompat(addr *net.UDPAddr, key []byte) (dtlsnet.PacketListener, error) {
	ws, err := newCompatWrapState(key)
	if err != nil {
		return nil, err
	}
	inner, err := pionudp.Listen("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("compat wrap: udp listen: %w", err)
	}
	return &compatWrapPacketListener{
		inner: dtlsnet.PacketListenerFromListener(inner),
		ws:    ws,
	}, nil
}

type compatWrapPacketListener struct {
	inner dtlsnet.PacketListener
	ws    *compatWrapState
}

func (l *compatWrapPacketListener) Accept() (net.PacketConn, net.Addr, error) {
	pc, addr, err := l.inner.Accept()
	if err != nil {
		return pc, addr, err
	}
	c := &compatWrapPacketConn{inner: pc, ws: l.ws}

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, addr, fmt.Errorf("compat wrap: rand init: %w", err)
	}
	copy(c.sessionID[:], rnd[0:4])
	copy(c.ssrc[:], rnd[4:8])
	// Сервер устанавливает MSB в 1; клиент v0.11.0 сбрасывает его в 0.
	// Это позволяет различать направления на одном шифрованном канале.
	c.sessionID[0] |= 0x80
	c.ssrc[0] |= 0x80
	c.seq.Store(uint32(binary.BigEndian.Uint16(rnd[8:10])))
	c.timestamp.Store(binary.BigEndian.Uint32(rnd[10:14]))

	var cb [8]byte
	if _, err := rand.Read(cb[:]); err != nil {
		return nil, addr, fmt.Errorf("compat wrap: counter rand: %w", err)
	}
	c.counter.Store(binary.BigEndian.Uint64(cb[:]))
	return c, addr, nil
}

func (l *compatWrapPacketListener) Close() error   { return l.inner.Close() }
func (l *compatWrapPacketListener) Addr() net.Addr { return l.inner.Addr() }

type compatWrapPacketConn struct {
	inner     net.PacketConn
	ws        *compatWrapState
	sessionID [4]byte
	ssrc      [4]byte
	counter   atomic.Uint64
	seq       atomic.Uint32
	timestamp atomic.Uint32
}

func (c *compatWrapPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := compatBufPool.Get().(*[]byte) //nolint:errcheck
	buf := *bp
	need := len(p) + compatWrapOverhead
	if cap(buf) < need {
		buf = make([]byte, need)
		*bp = buf
	}
	defer compatBufPool.Put(bp)

	n, addr, err := c.inner.ReadFrom(buf[:cap(buf)])
	if err != nil {
		return 0, addr, err
	}
	wire := buf[:n]
	if len(wire) < compatWrapOverhead {
		return 0, addr, errors.New("compat wrap: packet too short")
	}
	nonce := wire[compatWrapRTPHdrLen : compatWrapRTPHdrLen+compatWrapNonceLen]
	aad := wire[:compatWrapHeaderLen]
	ct := wire[compatWrapHeaderLen:]

	plain, err := c.ws.aead.Open(ct[:0], nonce, ct, aad)
	if err != nil {
		return 0, addr, fmt.Errorf("compat wrap: AEAD open: %w", err)
	}
	if len(plain) > len(p) {
		return 0, addr, errors.New("compat wrap: dst buffer too small")
	}
	copy(p[:len(plain)], plain)
	return len(plain), addr, nil
}

func (c *compatWrapPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	wireLen := compatWrapOverhead + len(p)

	bp := compatBufPool.Get().(*[]byte) //nolint:errcheck
	out := *bp
	if cap(out) < wireLen {
		out = make([]byte, wireLen)
		*bp = out
	}
	out = out[:wireLen]
	defer compatBufPool.Put(bp)

	out[0] = compatWrapRTPVer
	out[1] = compatWrapRTPPT
	seq := uint16(c.seq.Add(1) - 1)
	binary.BigEndian.PutUint16(out[2:4], seq)
	ts := c.timestamp.Add(compatWrapTSStep) - compatWrapTSStep
	binary.BigEndian.PutUint32(out[4:8], ts)
	copy(out[8:12], c.ssrc[:])

	noncePos := compatWrapRTPHdrLen
	copy(out[noncePos:noncePos+4], c.sessionID[:])
	ctr := c.counter.Add(1) - 1
	binary.BigEndian.PutUint64(out[noncePos+4:noncePos+compatWrapNonceLen], ctr)

	nonce := out[noncePos : noncePos+compatWrapNonceLen]
	aad := out[:compatWrapHeaderLen]
	ctPos := compatWrapHeaderLen
	copy(out[ctPos:], p)
	c.ws.aead.Seal(out[ctPos:ctPos], nonce, out[ctPos:ctPos+len(p)], aad)

	if _, err := c.inner.WriteTo(out, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *compatWrapPacketConn) Close() error { return c.inner.Close() }
func (c *compatWrapPacketConn) LocalAddr() net.Addr {
	return c.inner.LocalAddr()
}
func (c *compatWrapPacketConn) SetDeadline(t time.Time) error {
	return c.inner.SetDeadline(t)
}
func (c *compatWrapPacketConn) SetReadDeadline(t time.Time) error {
	return c.inner.SetReadDeadline(t)
}
func (c *compatWrapPacketConn) SetWriteDeadline(t time.Time) error {
	return c.inner.SetWriteDeadline(t)
}
