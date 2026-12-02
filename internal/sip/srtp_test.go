// sipgrep - SIP messages flow viewer
//
// (C) Homer Project 2014-2026 (http://www.sipcapture.org)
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

package sip

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testCrypto returns the libsrtp test master key and salt as SDES crypto
func testCrypto(t *testing.T, suite string) *Crypto {
	t.Helper()
	ks := unhex(t, "e1f97a0d3e018be0d64fa32c06de41390ec675ad498afeebb6960b3aabe6")
	c := parseCrypto("1 " + suite + " inline:" + base64.StdEncoding.EncodeToString(ks) + "|2^20|1:4")
	if c == nil {
		t.Fatalf("%s not parsed", suite)
	}
	c.mkiLen = 0
	return c
}

// RFC 3711 appendix B.3 key derivation
func TestSRTPKeyDerivation(t *testing.T) {
	c := testCrypto(t, "AES_CM_128_HMAC_SHA1_80")
	if k := hex.EncodeToString(c.deriveKey(0, 16)); k != "c61e7a93744f39ee10734afe3ff7a087" {
		t.Errorf("cipher key %s", k)
	}
	if k := hex.EncodeToString(c.deriveKey(2, 14)); k != "30cbbc08863d8c85d49db34a9ae1" {
		t.Errorf("cipher salt %s", k)
	}
	if k := hex.EncodeToString(c.deriveKey(1, 20)); k != "cebe321f6ff7716b6fd4ab49af256a156d38baa4" {
		t.Errorf("auth key %s", k)
	}
}

// libsrtp test vectors (srtp_driver, AES_CM_128_HMAC_SHA1_80)
func TestSRTPDecrypt(t *testing.T) {
	c := testCrypto(t, "AES_CM_128_HMAC_SHA1_80")
	srtp := unhex(t, "800f1234decafbadcafebabe4e55dc4ce79978d88ca4d215949d2402b78d6acc99ea179b8dbb")
	want := "800f1234decafbadcafebabe" + strings.Repeat("ab", 16)
	if out := decryptSRTP(c, srtp, 0); hex.EncodeToString(out) != want {
		t.Errorf("SRTP: %x", out)
	}
	srtp[20] ^= 1
	if out := decryptSRTP(c, srtp, 0); out != nil {
		t.Error("altered SRTP packet authenticated")
	}
	srtcp := unhex(t, "81c8000bcafebabe7128035be487b9bdbef89041f977a5a880000001993e08cd54d6c1230798")
	if out := decryptSRTCP(c, srtcp); hex.EncodeToString(out) != "81c8000bcafebabe"+strings.Repeat("ab", 16) {
		t.Errorf("SRTCP: %x", out)
	}
}

func TestParseCrypto(t *testing.T) {
	for _, c := range []struct {
		in    string
		suite string
		mki   int
	}{
		{"1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:32", "AES_CM_128_HMAC_SHA1_80", 32},
		{"2 AES_CM_128_HMAC_SHA1_32 inline:NzB4d1BINUAvLEw6UzF3WSJ+PSdFcGdUJShpX1Zj", "AES_CM_128_HMAC_SHA1_32", 0},
		{"3 AEAD_AES_128_GCM inline:4Sqa6JiZdHJWh4Pd85nM4gNpHaNWXtgUOKkzSw==", "AEAD_AES_128_GCM", 0},
		{"1 F8_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR", "", 0},
		{"1 AES_CM_128_HMAC_SHA1_80 inline:short", "", 0},
	} {
		got := parseCrypto(c.in)
		switch {
		case c.suite == "" && got != nil:
			t.Errorf("%q accepted", c.in)
		case c.suite != "" && (got == nil || got.Suite != c.suite || got.mkiLen != c.mki):
			t.Errorf("%q: %+v", c.in, got)
		}
	}
}

// RFC 7714 section 16.1.1 (AEAD_AES_128_GCM, session key and salt given)
func TestSRTPDecryptGCM(t *testing.T) {
	c := &Crypto{Suite: "AEAD_AES_128_GCM", suite: &srtpSuites[6]}
	block, _ := aes.NewCipher(unhex(t, "000102030405060708090a0b0c0d0e0f"))
	gcm, _ := cipher.NewGCM(block)
	c.rtp = &srtpKeys{block: block, gcm: gcm, salt: unhex(t, "517569642070726f2071756f")}
	srtp := unhex(t, "8040f17b8041f8d35501a0b2f24de3a3fb34de6cacba861c9d7e4bcabe633bd50d294e6f42a5f47a51c7d19b36de3adf8833899d7f27beb16a9152cf765ee4390cce")
	out := decryptSRTP(c, srtp, 0)
	if want := "8040f17b8041f8d35501a0b2" + hex.EncodeToString([]byte("Gallia est omnis divisa in partes tres")); hex.EncodeToString(out) != want {
		t.Errorf("SRTP GCM: %x", out)
	}
}

// encryptSRTP is the inverse of decryptSRTP, for tests
func encryptSRTP(c *Crypto, p []byte, roc uint32) []byte {
	keys := c.sessionKeys(false)
	hl := rtpHeaderLen(p)
	ssrc := binary.BigEndian.Uint32(p[8:])
	seq := binary.BigEndian.Uint16(p[2:])
	if c.suite.aead {
		iv := make([]byte, 12)
		binary.BigEndian.PutUint32(iv[2:], ssrc)
		binary.BigEndian.PutUint32(iv[6:], roc)
		binary.BigEndian.PutUint16(iv[10:], seq)
		for i := range iv {
			iv[i] ^= keys.salt[i]
		}
		return keys.gcm.Seal(append([]byte(nil), p[:hl]...), iv, p[hl:], p[:hl])
	}
	out := append([]byte(nil), p...)
	iv := make([]byte, 16)
	copy(iv, keys.salt)
	for i := 0; i < 4; i++ {
		iv[4+i] ^= byte(ssrc >> (24 - 8*i))
	}
	index := uint64(roc)<<16 | uint64(seq)
	for i := 0; i < 6; i++ {
		iv[8+i] ^= byte(index >> (40 - 8*i))
	}
	cipher.NewCTR(keys.block, iv).XORKeyStream(out[hl:], out[hl:])
	mac := hmac.New(sha1.New, keys.auth)
	mac.Write(out)
	var r [4]byte
	binary.BigEndian.PutUint32(r[:], roc)
	mac.Write(r[:])
	return append(out, mac.Sum(nil)[:c.suite.rtpTag]...)
}

// encryptSRTCP is the inverse of decryptSRTCP (HMAC suites), for tests
func encryptSRTCP(c *Crypto, p []byte, index uint32) []byte {
	keys := c.sessionKeys(true)
	out := append([]byte(nil), p...)
	iv := make([]byte, 16)
	copy(iv, keys.salt)
	ssrc := binary.BigEndian.Uint32(p[4:])
	for i := 0; i < 4; i++ {
		iv[4+i] ^= byte(ssrc >> (24 - 8*i))
	}
	for i := 0; i < 4; i++ {
		iv[10+i] ^= byte(index >> (24 - 8*i))
	}
	cipher.NewCTR(keys.block, iv).XORKeyStream(out[8:], out[8:])
	out = binary.BigEndian.AppendUint32(out, index|0x80000000)
	mac := hmac.New(sha1.New, keys.auth)
	mac.Write(out)
	return append(out, mac.Sum(nil)[:c.suite.rtcpTag]...)
}

// sngrep #439: SRTP with SDES keys (Asterisk with SIPS): DTMF events and
// RTCP reports are read from the decrypted packets, with both HMAC and
// GCM suites and a sequence number wrap
func TestIssue439SRTP(t *testing.T) {
	reset(t)
	keyA := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xa1}, 30))
	keyB := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xb2}, 28))
	media := func(port, crypto string) string {
		return "m=audio " + port + " RTP/SAVP 0 101\r\na=rtpmap:101 telephone-event/8000\r\na=crypto:1 " + crypto
	}
	feed(t, t0, sipMsg{"10.0.0.1:5060", "10.0.0.2:5060", "INVITE sip:bob@10.0.0.2 SIP/2.0", "srtp@x", "1 INVITE", nil,
		sdp("10.0.0.1", media("40000", "AES_CM_128_HMAC_SHA1_80 inline:"+keyA+"|2^31"))})
	feed(t, t0.Add(time.Second), sipMsg{"10.0.0.2:5060", "10.0.0.1:5060", "SIP/2.0 200 OK", "srtp@x", "1 INVITE", nil,
		sdp("10.0.0.2", media("50000", "AEAD_AES_128_GCM inline:"+keyB))})
	ca := parseCrypto("1 AES_CM_128_HMAC_SHA1_80 inline:" + keyA)
	cb := parseCrypto("1 AEAD_AES_128_GCM inline:" + keyB)

	ts := t0.Add(2 * time.Second)
	// A -> B: audio around a sequence wrap, then DTMF 5
	var seq uint16 = 65530
	var roc uint32
	send := func(src, dst string, c *Crypto, plain []byte) *Stream {
		t.Helper()
		binary.BigEndian.PutUint16(plain[2:], seq)
		p := encryptSRTP(c, plain, roc)
		ts = ts.Add(20 * time.Millisecond)
		s := CheckRTPPacket(mkPacket(src, dst, ts, p))
		if seq == 65535 {
			roc++
		}
		seq++
		return s
	}
	var a *Stream
	for i := 0; i < 10; i++ {
		a = send("10.0.0.1:40000", "10.0.0.2:50000", ca, rtpBytes(0, 0, uint32(i)*160))
	}
	for i := 0; i < 3; i++ {
		ev := rtpBytes(101, 0, 1600)[:16]
		ev[12], ev[13] = 5, 10
		if i == 2 {
			ev[13] |= 0x80
		}
		a = send("10.0.0.1:40000", "10.0.0.2:50000", ca, ev)
	}
	if a == nil || a.Label() != "SRTP" || !a.Decrypted() {
		t.Fatalf("A stream: %+v", a)
	}
	if n := len(a.Events); n != 3 || a.Events[0].DTMF != '5' || a.Events[0].Error != 0 || !a.Events[2].End {
		t.Fatalf("DTMF events %d, first %+v", n, a.Events)
	}
	// B -> A with GCM
	seq, roc = 100, 0
	plain := rtpBytes(0, 0, 0)
	for i := range plain[12:] {
		plain[12+i] = byte(i)
	}
	want := append([]byte(nil), plain...)
	binary.BigEndian.PutUint16(want[2:], seq)
	binary.BigEndian.PutUint16(plain[2:], seq)
	p := encryptSRTP(cb, plain, 0)
	pkt := mkPacket("10.0.0.2:50000", "10.0.0.1:40000", ts, p)
	if s := CheckRTPPacket(pkt); s == nil || !s.Decrypted() || !bytes.Equal(pkt.Payload, want) {
		t.Fatalf("B stream not decrypted: %+v", s)
	}
	// SRTCP sender report from A with one report block (fraction lost 64)
	sr := make([]byte, 52)
	sr[0], sr[1] = 0x81, rtcpSR
	binary.BigEndian.PutUint16(sr[2:], 12)
	binary.BigEndian.PutUint32(sr[4:], 0x1234)
	sr[28+4] = 64
	rs := CheckRTPPacket(mkPacket("10.0.0.1:40001", "10.0.0.2:50001", ts, encryptSRTCP(ca, sr, 1)))
	if rs == nil || rs.Label() != "SRTCP" || rs.RTCP.SRCount != 1 || rs.RTCP.FLost != 64 {
		t.Fatalf("SRTCP report: %+v", rs)
	}
}

// A call captured after its sequence numbers wrapped: the rollover
// counter of the first packet is found by trying the next values
func TestSRTPLateCapture(t *testing.T) {
	c := testCrypto(t, "AES_CM_128_HMAC_SHA1_32")
	p := rtpBytes(0, 7, 0)
	enc := encryptSRTP(c, p, 3)
	s := &Stream{Type: packet.RTP, Media: &Media{Crypto: []*Crypto{c}, Msg: &Msg{Call: &Call{}}}}
	s.Media.Msg.Call.Msgs = []*Msg{s.Media.Msg}
	s.Media.Msg.Medias = []*Media{s.Media}
	pkt := &packet.Packet{Payload: enc}
	if !s.decrypt(pkt) || !bytes.Equal(pkt.Payload, p) {
		t.Fatal("packet with rollover counter 3 not decrypted")
	}
	if roc, known := c.estimateIndex(0x1234, 8); !known || roc != 3 {
		t.Fatalf("next packet: roc %d known %v", roc, known)
	}
}
