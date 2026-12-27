// sipgrep - SIP messages flow viewer
//
// (C) Homer Project 2014-2026 (http://www.sipcapture.org)
// Copyright (C) 2013-2026 Ivan Alonso (Kaian), Irontec S.L. (sngrep, original C code)
//
// This program is a Go port of sngrep (https://github.com/irontec/sngrep).
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package capture

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"os"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// TLS decryption.
//
// TLS 1.0 - 1.2 with RSA key exchange can be decrypted with the server
// private key given with -k. Any TLS 1.0 - 1.3 connection, including
// (EC)DHE key exchange, can be decrypted with the secrets of a key log
// file (--keylog, SSLKEYLOGFILE format, see tls_keylog.go). Resumed TLS
// 1.0 - 1.2 sessions (session ID or session ticket) reuse the master
// secret of the connection that created the session.

const (
	tlsChangeCipherSpec = 20
	tlsAlert            = 21
	tlsHandshake        = 22
	tlsApplicationData  = 23

	hsClientHello       = 1
	hsServerHello       = 2
	hsNewSessionTicket  = 4
	hsClientKeyExchange = 16
	hsFinished          = 20
	hsKeyUpdate         = 24

	modeCBC    = 1
	modeGCM    = 2
	modeChaCha = 3

	tcpStateSyn = iota
	tcpStateSynAck
	tcpStateEstablished

	// TLS 1.3 key stages of a direction
	stageHandshake   = 1
	stageApplication = 2

	// tlsMaxRecord is the biggest TLS record (2^14 + 2048)
	tlsMaxRecord = 18432
	// tlsSeqWindow is how many records may be missing from the capture
	// before a direction using implicit sequence numbers is lost
	tlsSeqWindow = 32
)

type cipherData struct {
	num    uint16
	keyLen int // bytes
	ivLen  int
	digest func() hash.Hash
	digLen int
	mode   int
	tls13  bool
}

var tlsCiphers = []cipherData{
	// RSA key exchange: -k keyfile or key log
	{0x002F, 16, 16, sha1.New, 20, modeCBC, false},     // TLS_RSA_WITH_AES_128_CBC_SHA
	{0x0035, 32, 16, sha1.New, 20, modeCBC, false},     // TLS_RSA_WITH_AES_256_CBC_SHA
	{0x003C, 16, 16, sha256.New, 32, modeCBC, false},   // TLS_RSA_WITH_AES_128_CBC_SHA256
	{0x003D, 32, 16, sha256.New, 32, modeCBC, false},   // TLS_RSA_WITH_AES_256_CBC_SHA256
	{0x009c, 16, 4, sha256.New, 32, modeGCM, false},    // TLS_RSA_WITH_AES_128_GCM_SHA256
	{0x009d, 32, 4, sha512.New384, 48, modeGCM, false}, // TLS_RSA_WITH_AES_256_GCM_SHA384
	// (EC)DHE key exchange: key log only
	{0x0033, 16, 16, sha1.New, 20, modeCBC, false},      // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
	{0x0039, 32, 16, sha1.New, 20, modeCBC, false},      // TLS_DHE_RSA_WITH_AES_256_CBC_SHA
	{0x0067, 16, 16, sha256.New, 32, modeCBC, false},    // TLS_DHE_RSA_WITH_AES_128_CBC_SHA256
	{0x006B, 32, 16, sha256.New, 32, modeCBC, false},    // TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
	{0x009E, 16, 4, sha256.New, 32, modeGCM, false},     // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
	{0x009F, 32, 4, sha512.New384, 48, modeGCM, false},  // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
	{0xC009, 16, 16, sha1.New, 20, modeCBC, false},      // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
	{0xC00A, 32, 16, sha1.New, 20, modeCBC, false},      // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
	{0xC013, 16, 16, sha1.New, 20, modeCBC, false},      // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
	{0xC014, 32, 16, sha1.New, 20, modeCBC, false},      // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
	{0xC023, 16, 16, sha256.New, 32, modeCBC, false},    // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
	{0xC024, 32, 16, sha512.New384, 48, modeCBC, false}, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
	{0xC027, 16, 16, sha256.New, 32, modeCBC, false},    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
	{0xC028, 32, 16, sha512.New384, 48, modeCBC, false}, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
	{0xC02B, 16, 4, sha256.New, 32, modeGCM, false},     // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	{0xC02C, 32, 4, sha512.New384, 48, modeGCM, false},  // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
	{0xC02F, 16, 4, sha256.New, 32, modeGCM, false},     // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	{0xC030, 32, 4, sha512.New384, 48, modeGCM, false},  // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	{0xCCA8, 32, 12, sha256.New, 32, modeChaCha, false}, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
	{0xCCA9, 32, 12, sha256.New, 32, modeChaCha, false}, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
	{0xCCAA, 32, 12, sha256.New, 32, modeChaCha, false}, // TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
	// TLS 1.3: key log only
	{0x1301, 16, 12, sha256.New, 32, modeGCM, true},    // TLS_AES_128_GCM_SHA256
	{0x1302, 32, 12, sha512.New384, 48, modeGCM, true}, // TLS_AES_256_GCM_SHA384
	{0x1303, 32, 12, sha256.New, 32, modeChaCha, true}, // TLS_CHACHA20_POLY1305_SHA256
}

// helloRetryRandom is the ServerHello random of a TLS 1.3 HelloRetryRequest
var helloRetryRandom, _ = hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

type tlsDir struct {
	macKey    []byte
	key       []byte
	iv        []byte
	block     cipher.Block
	cbc       cipher.BlockMode
	aead      cipher.AEAD
	encrypted bool
	// seq is the sequence number of the next record (implicit nonces)
	seq uint64
	// buf holds a record split between TCP segments
	buf []byte
	// TLS 1.3: key stage and current traffic secret
	stage  int
	secret []byte
}

type tlsConn struct {
	client, server packet.Address
	state          int
	version        uint8 // minor version: 1 TLS1.0, 2 TLS1.1, 3 TLS1.2
	tls13          bool
	clientRandom   []byte
	serverRandom   []byte
	cipher         *cipherData
	dirs           [2]tlsDir
	direction      int
	// transcript holds the handshake messages up to ClientKeyExchange
	// (session hash of the extended master secret, RFC 7627)
	transcript []byte
	// ems: extended master secret negotiated (RFC 7627)
	ems bool
	// etm: encrypt-then-mac negotiated (RFC 7366)
	etm bool
	// Session resumption (TLS 1.0 - 1.2)
	master          []byte
	clientSessionID []byte // offered in ClientHello
	clientTicket    []byte // offered in ClientHello
	serverSessionID []byte
	newTicket       []byte // sent by the server in NewSessionTicket
}

var (
	tlsConns []*tlsConn
	tlsKey   *rsa.PrivateKey
	// tlsSessions maps session IDs and tickets to master secrets
	tlsSessions = map[string][]byte{}
)

const maxTLSSessions = 10000

func tlsSessionKey(kind string, id []byte) string { return kind + hex.EncodeToString(id) }

func tlsSessionStore(kind string, id, master []byte) {
	if len(id) == 0 || master == nil {
		return
	}
	if len(tlsSessions) >= maxTLSSessions {
		tlsSessions = map[string][]byte{}
	}
	tlsSessions[tlsSessionKey(kind, id)] = master
}

func loadRSAKey(file string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no RSA private key found")
		}
		if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return k, nil
		}
		if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if rk, ok := k.(*rsa.PrivateKey); ok {
				return rk, nil
			}
			return nil, errors.New("private key is not RSA")
		}
	}
}

// TLSCheckKeyfile validates the TLS private key file
func TLSCheckKeyfile(file string) error {
	k, err := loadRSAKey(file)
	if err != nil {
		return fmt.Errorf("Error loading keyfile: %v", err)
	}
	tlsKey = k
	return nil
}

func (c *tlsConn) dir(a packet.Address) int {
	if c.client.Equals(a) {
		return 0
	}
	if c.server.Equals(a) {
		return 1
	}
	return -1
}

func tlsFind(src, dst packet.Address) *tlsConn {
	for _, c := range tlsConns {
		if (c.dir(src) == 0 && c.dir(dst) == 1) || (c.dir(src) == 1 && c.dir(dst) == 0) {
			return c
		}
	}
	return nil
}

// maxTLSConns connections are followed: the oldest is forgotten for a new
// one (connections whose end is not captured, or a SYN flood, would keep
// adding)
const maxTLSConns = 4096

func tlsAdd(conn *tlsConn) {
	if len(tlsConns) >= maxTLSConns {
		tlsConns[0] = nil
		tlsConns = tlsConns[1:]
	}
	tlsConns = append(tlsConns, conn)
}

func tlsDestroy(conn *tlsConn) {
	for i, c := range tlsConns {
		if c == conn {
			tlsConns = append(tlsConns[:i], tlsConns[i+1:]...)
			return
		}
	}
}

// isClientHello tells if a TCP payload starts with a TLS ClientHello record
func isClientHello(p []byte) bool {
	return len(p) >= 6 && p[0] == tlsHandshake && p[1] == 3 && p[5] == hsClientHello
}

// tlsProcessSegment decrypts the TLS records of a TCP segment
func tlsProcessSegment(pkt *packet.Packet, flags uint8) {
	const (
		thFin = 0x01
		thSyn = 0x02
		thRst = 0x04
		thAck = 0x10
	)
	if tlsKey == nil && cfg.keyfile != "" {
		TLSCheckKeyfile(cfg.keyfile)
	}
	conn := tlsFind(pkt.Src, pkt.Dst)
	if conn != nil && ((flags&thSyn != 0 && flags&thAck == 0) ||
		(conn.clientRandom != nil && conn.dir(pkt.Src) == 0 && isClientHello(pkt.Payload))) {
		// A new connection reusing the addresses of one whose end was not
		// captured: forget the old one
		tlsDestroy(conn)
		conn = nil
	}
	if conn == nil {
		if cfg.tlsServer.Port != 0 && !cfg.tlsServer.Equals(pkt.Dst) {
			return
		}
		if flags&thSyn != 0 && flags&thAck == 0 {
			tlsAdd(&tlsConn{client: pkt.Src, server: pkt.Dst, state: tcpStateSyn})
			return
		}
		// Connections whose TCP handshake was not captured can still be
		// decrypted when the TLS handshake is (sngrep #221)
		if !isClientHello(pkt.Payload) {
			return
		}
		conn = &tlsConn{client: pkt.Src, server: pkt.Dst, state: tcpStateEstablished}
		tlsAdd(conn)
	}
	conn.direction = conn.dir(pkt.Src)
	if flags&(thFin|thRst) != 0 && len(pkt.Payload) == 0 {
		tlsDestroy(conn)
		return
	}
	switch conn.state {
	case tcpStateSyn:
		if flags&thSyn != 0 {
			conn.state = tcpStateSynAck
		}
	case tcpStateSynAck:
		if flags&thAck != 0 {
			conn.state = tcpStateEstablished
		}
		fallthrough
	case tcpStateEstablished:
		payload := pkt.Payload
		if len(payload) == 0 {
			return
		}
		var out []byte
		var err error
		if isSSLv2Hello(payload) {
			err = conn.processSSLv2(payload)
		} else {
			out, err = conn.processRecords(payload)
		}
		if err != nil {
			tlsDestroy(conn)
			return
		}
		if len(out) > 0 {
			pkt.SetPayload(out)
			pkt.Type = packet.SIPTLS
		}
	}
}

func isSSLv2Hello(p []byte) bool {
	return len(p) >= 3 && p[0] == 0x80 && p[2] == 0x01
}

func (c *tlsConn) processSSLv2(p []byte) error {
	var rtype int
	var frag []byte
	if p[0]&0x80 != 0 {
		rtype = int(p[2])
		frag = p[3:]
	} else {
		if len(p) < 4 {
			return nil
		}
		rtype = int(p[3])
		frag = p[4:]
	}
	// struct ClientHelloSSLv2 { version(2) cipherlist_len(2) sessionid_len(2) random_len(2) }
	if rtype != 1 || len(frag) < 8 {
		return nil
	}
	if frag[0] != 3 || frag[1] < 1 || frag[1] > 3 {
		return errors.New("unsupported version")
	}
	c.version = frag[1]
	cl := int(binary.BigEndian.Uint16(frag[2:]))
	sl := int(binary.BigEndian.Uint16(frag[4:]))
	chl := int(binary.BigEndian.Uint16(frag[6:]))
	start := 8 + cl + sl
	if chl > 32 {
		chl = 32
	}
	if start+chl > len(frag) {
		return nil
	}
	// Challenge is right-aligned in 32 bytes client random
	random := make([]byte, 32)
	copy(random[32-chl:], frag[start:start+chl])
	c.clientRandom = random
	return nil
}

func (c *tlsConn) processRecords(p []byte) ([]byte, error) {
	var out []byte
	d := &c.dirs[c.direction]
	if len(d.buf) > 0 {
		p = append(d.buf, p...)
		d.buf = nil
	}
	for len(p) >= 5 {
		rtype := p[0]
		rlen := int(binary.BigEndian.Uint16(p[3:]))
		if rtype < tlsChangeCipherSpec || rtype > tlsApplicationData || p[1] != 3 || rlen > tlsMaxRecord {
			// Not a TLS record (or a segment is missing): skip the segment
			return out, nil
		}
		if 5+rlen > len(p) {
			// The rest of the record comes in the next segments
			break
		}
		hdr := p[:5]
		frag := p[5 : 5+rlen]
		p = p[5+rlen:]
		if c.tls13 {
			out = append(out, c.processRecord13(hdr, frag)...)
			continue
		}
		switch rtype {
		case tlsHandshake:
			if d.encrypted {
				// Encrypted handshake (Finished): decrypt to keep CBC state
				c.decrypt(hdr, frag)
			} else if err := c.processHandshake(frag); err != nil {
				return nil, err
			}
		case tlsChangeCipherSpec:
			if !c.keysReady() {
				c.setupMaster()
			}
			if !c.keysReady() {
				return nil, errors.New("no keys to decrypt the connection")
			}
			d.encrypted = true
			d.seq = 0
		case tlsApplicationData:
			if d.encrypted {
				out = append(out, c.decrypt(hdr, frag)...)
			}
		case tlsAlert:
			if d.encrypted {
				c.decrypt(hdr, frag)
			}
		}
	}
	if len(p) > 0 {
		d.buf = append([]byte(nil), p...)
	}
	return out, nil
}

func (c *tlsConn) keysReady() bool {
	d := &c.dirs[c.direction]
	return d.block != nil || d.aead != nil
}

func (c *tlsConn) processHandshake(frag []byte) error {
	for len(frag) >= 4 {
		htype := frag[0]
		hlen := int(frag[1])<<16 | int(frag[2])<<8 | int(frag[3])
		body := frag[4:]
		if hlen > len(body) {
			hlen = len(body)
		}
		body = body[:hlen]
		if !c.tls13 && len(c.transcript)+4+hlen <= MaxCaptureLen {
			c.transcript = append(c.transcript, frag[:4+hlen]...)
		}
		switch htype {
		case hsClientHello:
			if len(body) < 34 {
				return nil
			}
			if body[0] != 3 || body[1] < 1 || body[1] > 3 {
				return errors.New("unsupported version")
			}
			c.version = body[1]
			c.clientRandom = append([]byte(nil), body[2:34]...)
			c.parseClientHello(body)
		case hsServerHello:
			if c.keysReady() {
				// The keys belong to the negotiated cipher, and a real
				// renegotiation is encrypted: this one is forged
				break
			}
			if err := c.serverHello(body); err != nil {
				return err
			}
		case hsNewSessionTicket:
			if len(body) >= 6 {
				l := int(binary.BigEndian.Uint16(body[4:]))
				if 6+l <= len(body) {
					c.newTicket = append([]byte(nil), body[6:6+l]...)
					tlsSessionStore("tk:", c.newTicket, c.master)
				}
			}
		case hsClientKeyExchange:
			c.clientKeyExchange(body)
		}
		frag = frag[4+hlen:]
	}
	return nil
}

// parseClientHello reads the session ID and session ticket offered by the
// client to resume a session
func (c *tlsConn) parseClientHello(body []byte) {
	c.clientSessionID, c.clientTicket = nil, nil
	b := body[34:]
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return
	}
	c.clientSessionID = append([]byte(nil), b[1:1+int(b[0])]...)
	b = b[1+int(b[0]):]
	if len(b) < 2 || len(b) < 2+int(binary.BigEndian.Uint16(b)) {
		return
	}
	b = b[2+int(binary.BigEndian.Uint16(b)):] // cipher suites
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return
	}
	b = b[1+int(b[0]):] // compression methods
	forExtensions(b, func(typ uint16, data []byte) {
		if typ == 0x0023 && len(data) > 0 {
			c.clientTicket = append([]byte(nil), data...)
		}
	})
}

// forExtensions calls fn for each extension of a hello extensions block
func forExtensions(ext []byte, fn func(typ uint16, data []byte)) {
	if len(ext) < 2 {
		return
	}
	total := int(binary.BigEndian.Uint16(ext))
	ext = ext[2:]
	if total < len(ext) {
		ext = ext[:total]
	}
	for len(ext) >= 4 {
		typ := binary.BigEndian.Uint16(ext)
		l := int(binary.BigEndian.Uint16(ext[2:]))
		if 4+l > len(ext) {
			return
		}
		fn(typ, ext[4:4+l])
		ext = ext[4+l:]
	}
}

func (c *tlsConn) serverHello(body []byte) error {
	if len(body) < 35 {
		return nil
	}
	random := body[2:34]
	sid := int(body[34])
	if len(body) < 35+sid+3 {
		return nil
	}
	cs := binary.BigEndian.Uint16(body[35+sid:])
	var ext []byte
	if len(body) > 35+sid+3 {
		ext = body[35+sid+3:]
	}
	c.ems, c.etm, c.tls13 = false, false, false
	forExtensions(ext, func(typ uint16, data []byte) {
		switch typ {
		case 0x0016:
			c.etm = true
		case 0x0017:
			c.ems = true
		case 0x002b: // supported_versions
			if len(data) == 2 && data[0] == 3 && data[1] == 4 {
				c.tls13 = true
			}
		}
	})
	c.cipher = nil
	for i := range tlsCiphers {
		if tlsCiphers[i].num == cs && tlsCiphers[i].tls13 == c.tls13 {
			c.cipher = &tlsCiphers[i]
		}
	}
	if c.cipher == nil {
		return errors.New("unsupported cipher")
	}
	if c.tls13 {
		if bytes.Equal(random, helloRetryRandom) {
			// HelloRetryRequest: wait for the second ServerHello
			c.tls13 = false
			return nil
		}
		c.serverRandom = append([]byte(nil), random...)
		c.transcript = nil
		// Everything after the ServerHello is encrypted with the
		// handshake traffic secrets
		for i := range c.dirs {
			c.dirs[i].stage = stageHandshake
			c.dirs[i].encrypted = true
		}
		return nil
	}
	c.serverRandom = append([]byte(nil), random...)
	c.serverSessionID = append([]byte(nil), body[35:35+sid]...)
	// Server version is the negotiated one
	if body[0] == 3 && body[1] >= 1 && body[1] <= 3 {
		c.version = body[1]
	}
	return nil
}

// setupMaster finds the master secret of a connection that did not send
// a ClientKeyExchange the private key can decrypt: from the key log, or
// from the connection that created a resumed session
func (c *tlsConn) setupMaster() {
	if c.cipher == nil || c.serverRandom == nil {
		return
	}
	master := c.master
	if master == nil {
		master = tlsKeyLog.lookup(klClientRandom, c.clientRandom)
	}
	if master == nil && len(c.serverSessionID) > 0 && bytes.Equal(c.serverSessionID, c.clientSessionID) {
		master = tlsSessions[tlsSessionKey("id:", c.serverSessionID)]
	}
	if master == nil && len(c.clientTicket) > 0 {
		master = tlsSessions[tlsSessionKey("tk:", c.clientTicket)]
	}
	if master != nil {
		c.deriveKeys(master)
	}
}

// sessionHash returns the hash of the handshake transcript
func (c *tlsConn) sessionHash() []byte {
	if c.version < 3 {
		m := md5.Sum(c.transcript)
		s := sha1.Sum(c.transcript)
		return append(m[:], s[:]...)
	}
	h := sha256.New()
	if c.cipher.digLen == 48 {
		h = sha512.New384()
	}
	h.Write(c.transcript)
	return h.Sum(nil)
}

func pHash(h func() hash.Hash, secret, seed []byte, n int) []byte {
	out := make([]byte, 0, n)
	mac := hmac.New(h, secret)
	mac.Write(seed)
	a := mac.Sum(nil)
	for len(out) < n {
		mac.Reset()
		mac.Write(a)
		mac.Write(seed)
		out = append(out, mac.Sum(nil)...)
		mac.Reset()
		mac.Write(a)
		a = mac.Sum(nil)
	}
	return out[:n]
}

func (c *tlsConn) prf(secret []byte, label string, seed []byte, n int) []byte {
	lseed := append([]byte(label), seed...)
	if c.version < 3 {
		half := (len(secret) + 1) / 2
		s1 := secret[:half]
		s2 := secret[len(secret)-half:]
		a := pHash(md5.New, s1, lseed, n)
		b := pHash(sha1.New, s2, lseed, n)
		for i := range a {
			a[i] ^= b[i]
		}
		return a
	}
	h := sha256.New
	if c.cipher.digLen == 48 {
		h = sha512.New384
	}
	return pHash(h, secret, lseed, n)
}

func (c *tlsConn) clientKeyExchange(body []byte) {
	if c.cipher == nil || len(body) < 2 {
		return
	}
	l := int(binary.BigEndian.Uint16(body))
	enc := body[2:]
	if l <= len(enc) {
		enc = enc[:l]
	}
	var pms []byte
	if tlsKey != nil {
		if p, err := rsa.DecryptPKCS1v15(rand.Reader, tlsKey, enc); err == nil {
			pms = p
		}
	}
	if pms == nil && len(enc) >= 8 {
		// Key log RSA line: first 8 bytes of the encrypted premaster
		pms = tlsKeyLog.lookup(klRSA, enc[:8])
	}
	if len(pms) != 48 {
		return
	}
	var master []byte
	if c.ems {
		master = c.prf(pms, "extended master secret", c.sessionHash(), 48)
	} else {
		seed := append(append([]byte(nil), c.clientRandom...), c.serverRandom...)
		master = c.prf(pms, "master secret", seed, 48)
	}
	c.deriveKeys(master)
}

// deriveKeys computes the TLS 1.0 - 1.2 key block from the master secret
// and remembers the session for resumption
func (c *tlsConn) deriveKeys(master []byte) {
	c.master = master
	c.transcript = nil
	if len(c.serverSessionID) > 0 {
		tlsSessionStore("id:", c.serverSessionID, master)
	}
	tlsSessionStore("tk:", c.newTicket, master)
	seed := append(append([]byte(nil), c.serverRandom...), c.clientRandom...)
	cd := c.cipher
	macLen := 0
	if cd.mode == modeCBC {
		macLen = cd.digLen
	}
	n := 2*macLen + 2*cd.keyLen + 2*cd.ivLen
	km := c.prf(master, "key expansion", seed, n)
	take := func(n int) []byte {
		v := km[:n]
		km = km[n:]
		return v
	}
	c.dirs[0].macKey = take(macLen)
	c.dirs[1].macKey = take(macLen)
	c.dirs[0].key = take(cd.keyLen)
	c.dirs[1].key = take(cd.keyLen)
	c.dirs[0].iv = take(cd.ivLen)
	c.dirs[1].iv = take(cd.ivLen)
	for i := range c.dirs {
		d := &c.dirs[i]
		if cd.mode == modeChaCha {
			aead, err := chacha20poly1305.New(d.key)
			if err != nil {
				return
			}
			d.aead = aead
			continue
		}
		block, err := aes.NewCipher(d.key)
		if err != nil {
			return
		}
		d.block = block
		if cd.mode == modeCBC {
			d.cbc = cipher.NewCBCDecrypter(block, d.iv)
		}
	}
}

// decrypt decrypts a TLS 1.0 - 1.2 record fragment, returning the plaintext
func (c *tlsConn) decrypt(hdr, frag []byte) []byte {
	d := &c.dirs[c.direction]
	if c.cipher == nil || (d.block == nil && d.aead == nil) {
		return nil
	}
	defer func() { d.seq++ }()
	switch c.cipher.mode {
	case modeCBC:
		macLen := c.cipher.digLen
		if c.etm {
			// encrypt-then-mac: the MAC follows the ciphertext
			if len(frag) <= macLen {
				return nil
			}
			frag = frag[:len(frag)-macLen]
			macLen = 0
		}
		if c.version >= 2 {
			if len(frag) <= 16 {
				return nil
			}
			d.cbc = cipher.NewCBCDecrypter(d.block, frag[:16])
			frag = frag[16:]
		}
		if len(frag) == 0 || len(frag)%16 != 0 {
			return nil
		}
		plain := make([]byte, len(frag))
		d.cbc.CryptBlocks(plain, frag)
		pad := int(plain[len(plain)-1])
		dlen := len(plain) - pad - 1 - macLen
		if dlen <= 0 {
			return nil
		}
		return plain[:dlen]
	case modeGCM:
		// The explicit nonce is in the record: no need of the sequence
		if len(frag) <= 8+16 {
			return nil
		}
		nonce := make([]byte, 16)
		copy(nonce, d.iv)
		copy(nonce[4:], frag[:8])
		nonce[15] = 2
		ct := frag[8 : len(frag)-16]
		plain := make([]byte, len(ct))
		cipher.NewCTR(d.block, nonce).XORKeyStream(plain, ct)
		return plain
	case modeChaCha:
		if len(frag) < d.aead.Overhead() {
			return nil
		}
		aad := make([]byte, 13)
		copy(aad[8:], hdr[:3])
		binary.BigEndian.PutUint16(aad[11:], uint16(len(frag)-d.aead.Overhead()))
		for seq := d.seq; seq < d.seq+tlsSeqWindow; seq++ {
			binary.BigEndian.PutUint64(aad, seq)
			if plain, err := d.aead.Open(nil, seqNonce(d.iv, seq), frag, aad); err == nil {
				d.seq = seq
				return plain
			}
		}
	}
	return nil
}

// seqNonce returns the per-record nonce: the IV xored with the sequence
func seqNonce(iv []byte, seq uint64) []byte {
	nonce := append([]byte(nil), iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(seq >> (8 * i))
	}
	return nonce
}

// hkdfExpandLabel implements HKDF-Expand-Label of TLS 1.3 (RFC 8446 7.1)
func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, context []byte, n int) []byte {
	full := "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(full))}
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	mac := hmac.New(h, secret)
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		mac.Reset()
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{i})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}

// setSecret13 sets the TLS 1.3 traffic keys of a direction
func (c *tlsConn) setSecret13(d *tlsDir, secret []byte) bool {
	cd := c.cipher
	key := hkdfExpandLabel(cd.digest, secret, "key", nil, cd.keyLen)
	iv := hkdfExpandLabel(cd.digest, secret, "iv", nil, cd.ivLen)
	var aead cipher.AEAD
	var err error
	if cd.mode == modeChaCha {
		aead, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		return false
	}
	d.secret, d.key, d.iv, d.aead, d.seq = secret, key, iv, aead, 0
	return true
}

// keys13 loads from the key log the traffic secret of a direction stage
func (c *tlsConn) keys13(dir, stage int) []byte {
	labels := [2][2]string{
		{klClientHandshake, klClientTraffic0},
		{klServerHandshake, klServerTraffic0},
	}
	return tlsKeyLog.lookup(labels[dir][stage-1], c.clientRandom)
}

// open13 decrypts a TLS 1.3 record with the current keys of d, allowing
// some records missing from the capture
func open13(d *tlsDir, hdr, frag []byte) ([]byte, bool) {
	if d.aead == nil {
		return nil, false
	}
	for seq := d.seq; seq < d.seq+tlsSeqWindow; seq++ {
		if plain, err := d.aead.Open(nil, seqNonce(d.iv, seq), frag, hdr); err == nil {
			d.seq = seq + 1
			return plain, true
		}
	}
	return nil, false
}

// processRecord13 handles a TLS 1.3 record after the ServerHello,
// returning the application data
func (c *tlsConn) processRecord13(hdr, frag []byte) []byte {
	d := &c.dirs[c.direction]
	if hdr[0] != tlsApplicationData || d.stage == 0 {
		// ChangeCipherSpec (middlebox compatibility), plain alerts
		return nil
	}
	if d.aead == nil {
		if s := c.keys13(c.direction, d.stage); s == nil || !c.setSecret13(d, s) {
			return nil
		}
	}
	plain, ok := open13(d, hdr, frag)
	if !ok && d.stage == stageHandshake {
		// The Finished message was not seen: try the application keys
		if s := c.keys13(c.direction, stageApplication); s != nil {
			next := *d
			if c.setSecret13(&next, s) {
				if plain, ok = open13(&next, hdr, frag); ok {
					next.stage = stageApplication
					*d = next
				}
			}
		}
	}
	if !ok {
		return nil
	}
	// Inner plaintext: content, content type, zero padding
	i := len(plain) - 1
	for i >= 0 && plain[i] == 0 {
		i--
	}
	if i < 0 {
		return nil
	}
	ctype, content := plain[i], plain[:i]
	switch ctype {
	case tlsApplicationData:
		return content
	case tlsHandshake:
		for len(content) >= 4 {
			htype := content[0]
			hlen := int(content[1])<<16 | int(content[2])<<8 | int(content[3])
			switch htype {
			case hsFinished:
				if d.stage == stageHandshake {
					if s := c.keys13(c.direction, stageApplication); s != nil && c.setSecret13(d, s) {
						d.stage = stageApplication
					} else {
						d.stage, d.aead = stageApplication, nil
					}
				}
			case hsKeyUpdate:
				if d.secret != nil {
					c.setSecret13(d, hkdfExpandLabel(c.cipher.digest, d.secret, "traffic upd", nil, c.cipher.digLen))
				}
			}
			if 4+hlen > len(content) {
				break
			}
			content = content[4+hlen:]
		}
	}
	return nil
}
