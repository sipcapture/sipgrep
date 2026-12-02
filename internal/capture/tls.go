package capture

import (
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
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"os"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// TLS decryption for RSA key exchange cipher suites (TLS 1.0 - 1.2).
// Only connections using the server private key given with -k can be
// decrypted (no (EC)DHE forward secrecy).

const (
	tlsChangeCipherSpec = 20
	tlsAlert            = 21
	tlsHandshake        = 22
	tlsApplicationData  = 23

	hsClientHello       = 1
	hsServerHello       = 2
	hsClientKeyExchange = 16

	modeCBC = 1
	modeGCM = 2

	tcpStateSyn = iota
	tcpStateSynAck
	tcpStateEstablished
)

type cipherData struct {
	num    uint16
	keyLen int // bytes
	ivLen  int
	digest func() hash.Hash
	digLen int
	mode   int
}

var tlsCiphers = []cipherData{
	{0x002F, 16, 16, sha1.New, 20, modeCBC},     // TLS_RSA_WITH_AES_128_CBC_SHA
	{0x0035, 32, 16, sha1.New, 20, modeCBC},     // TLS_RSA_WITH_AES_256_CBC_SHA
	{0x003C, 16, 16, sha256.New, 32, modeCBC},   // TLS_RSA_WITH_AES_128_CBC_SHA256
	{0x003D, 32, 16, sha256.New, 32, modeCBC},   // TLS_RSA_WITH_AES_256_CBC_SHA256
	{0x009c, 16, 4, sha256.New, 32, modeGCM},    // TLS_RSA_WITH_AES_128_GCM_SHA256
	{0x009d, 32, 4, sha512.New384, 48, modeGCM}, // TLS_RSA_WITH_AES_256_GCM_SHA384
}

type tlsDir struct {
	macKey    []byte
	key       []byte
	iv        []byte
	block     cipher.Block
	cbc       cipher.BlockMode
	encrypted bool
}

type tlsConn struct {
	client, server packet.Address
	state          int
	version        uint8 // minor version: 1 TLS1.0, 2 TLS1.1, 3 TLS1.2
	clientRandom   []byte
	serverRandom   []byte
	cipher         *cipherData
	dirs           [2]tlsDir
	direction      int
}

var (
	tlsConns []*tlsConn
	tlsKey   *rsa.PrivateKey
)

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

func tlsDestroy(conn *tlsConn) {
	for i, c := range tlsConns {
		if c == conn {
			tlsConns = append(tlsConns[:i], tlsConns[i+1:]...)
			return
		}
	}
}

// tlsProcessSegment decrypts the TLS records of a TCP segment
func tlsProcessSegment(pkt *packet.Packet, flags uint8) {
	const (
		thFin = 0x01
		thSyn = 0x02
		thRst = 0x04
		thAck = 0x10
	)
	if tlsKey == nil {
		if err := TLSCheckKeyfile(cfg.keyfile); err != nil {
			return
		}
	}
	conn := tlsFind(pkt.Src, pkt.Dst)
	if conn == nil {
		if flags&thSyn == 0 || flags&thAck != 0 {
			return
		}
		if cfg.tlsServer.Port != 0 && !cfg.tlsServer.Equals(pkt.Dst) {
			return
		}
		tlsConns = append(tlsConns, &tlsConn{client: pkt.Src, server: pkt.Dst, state: tcpStateSyn})
		return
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
	var rlen, rtype int
	var frag []byte
	if p[0]&0x80 != 0 {
		rlen = int(p[0]&0x7f)<<8 | int(p[1])
		rtype = int(p[2])
		frag = p[3:]
	} else {
		if len(p) < 4 {
			return nil
		}
		rlen = int(p[0]&0x3f)<<8 | int(p[1])
		rtype = int(p[3])
		frag = p[4:]
	}
	_ = rlen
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
	for len(p) >= 5 {
		rtype := p[0]
		rlen := int(binary.BigEndian.Uint16(p[3:]))
		if 5+rlen > len(p) {
			rlen = len(p) - 5
		}
		frag := p[5 : 5+rlen]
		d := &c.dirs[c.direction]
		switch rtype {
		case tlsHandshake:
			if d.encrypted {
				// Encrypted handshake (Finished): decrypt to keep CBC state
				c.decrypt(frag)
			} else if err := c.processHandshake(frag); err != nil {
				return nil, err
			}
		case tlsChangeCipherSpec:
			if d.block != nil {
				d.encrypted = true
			}
		case tlsApplicationData:
			if d.encrypted {
				out = append(out, c.decrypt(frag)...)
			}
		case tlsAlert:
			if d.encrypted {
				c.decrypt(frag)
			}
		default:
			return out, nil
		}
		p = p[5+rlen:]
	}
	return out, nil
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
		case hsServerHello:
			if len(body) < 35 {
				return nil
			}
			c.serverRandom = append([]byte(nil), body[2:34]...)
			sid := int(body[34])
			if len(body) < 35+sid+2 {
				return nil
			}
			cs := binary.BigEndian.Uint16(body[35+sid:])
			c.cipher = nil
			for i := range tlsCiphers {
				if tlsCiphers[i].num == cs {
					c.cipher = &tlsCiphers[i]
				}
			}
			if c.cipher == nil {
				return errors.New("unsupported cipher")
			}
			// Server version is the negotiated one
			if body[0] == 3 && body[1] >= 1 && body[1] <= 3 {
				c.version = body[1]
			}
		case hsClientKeyExchange:
			c.clientKeyExchange(body)
		}
		frag = frag[4+hlen:]
	}
	return nil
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
	if c.cipher == nil || tlsKey == nil || len(body) < 2 {
		return
	}
	l := int(binary.BigEndian.Uint16(body))
	enc := body[2:]
	if l <= len(enc) {
		enc = enc[:l]
	}
	pms, err := rsa.DecryptPKCS1v15(rand.Reader, tlsKey, enc)
	if err != nil || len(pms) != 48 {
		return
	}
	seed := append(append([]byte(nil), c.clientRandom...), c.serverRandom...)
	master := c.prf(pms, "master secret", seed, 48)
	seed = append(append([]byte(nil), c.serverRandom...), c.clientRandom...)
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

// decrypt decrypts a record fragment, returning the plaintext
func (c *tlsConn) decrypt(frag []byte) []byte {
	d := &c.dirs[c.direction]
	if d.block == nil || c.cipher == nil {
		return nil
	}
	switch c.cipher.mode {
	case modeCBC:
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
		dlen := len(plain) - pad - 1 - c.cipher.digLen
		if dlen <= 0 {
			return nil
		}
		return plain[:dlen]
	case modeGCM:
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
	}
	return nil
}
