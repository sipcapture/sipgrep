package capture

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"testing"
)

// A second ServerHello in the clear, after the keys are derived, must not
// change the cipher those keys belong to
func TestTLSServerHelloAfterKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := tlsKey
	tlsKey = key
	defer func() { tlsKey = oldKey }()

	record := func(typ byte, frag []byte) []byte {
		b := []byte{typ, 3, 3, 0, 0}
		binary.BigEndian.PutUint16(b[3:], uint16(len(frag)))
		return append(b, frag...)
	}
	hs := func(typ byte, body []byte) []byte {
		return record(tlsHandshake, append([]byte{typ, 0, byte(len(body) >> 8), byte(len(body))}, body...))
	}
	hello := func(tail ...byte) []byte {
		return append(append([]byte{3, 3}, make([]byte, 32)...), tail...)
	}
	enc, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, make([]byte, 48))
	if err != nil {
		t.Fatal(err)
	}
	for name, suites := range map[string][2]uint16{
		"gcm to chacha": {0x009c, 0xCCA8},
		"chacha to gcm": {0xCCA8, 0x009c},
	} {
		c := &tlsConn{state: tcpStateEstablished}
		send := func(dir int, rec []byte) {
			c.direction = dir
			if _, err := c.processRecords(rec); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		send(0, hs(hsClientHello, hello(0, 0, 0, 0)))
		send(1, hs(hsServerHello, hello(0, byte(suites[0]>>8), byte(suites[0]), 0)))
		send(0, hs(hsClientKeyExchange, append([]byte{byte(len(enc) >> 8), byte(len(enc))}, enc...)))
		send(0, record(tlsChangeCipherSpec, []byte{1}))
		if !c.keysReady() {
			t.Fatalf("%s: no keys", name)
		}
		send(1, hs(hsServerHello, hello(0, byte(suites[1]>>8), byte(suites[1]), 0)))
		send(0, record(tlsApplicationData, make([]byte, 64)))
		if c.cipher.num != suites[0] {
			t.Errorf("%s: cipher changed to %#x", name, c.cipher.num)
		}
	}
}
