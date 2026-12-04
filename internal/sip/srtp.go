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

// SRTP and SRTCP decryption with SDES keys (sngrep #439).
//
// SDES (RFC 4568) carries the master keys in the SDP: each side lists the
// key it encrypts its own media with in "a=crypto" lines. When the SDP is
// visible (plain SIP, or SIP over TLS decrypted with a key log or the
// server key), SRTP (RFC 3711) and AEAD (RFC 7714) packets are decrypted:
// DTMF events (RFC 4733), RTCP reports (SRTCP) and saved RTP become
// readable. RTP headers are not encrypted, so stream statistics don't need
// the keys.
//
// Which key a packet uses is found by trying the keys of the call: the
// authentication tag (HMAC-SHA1 or GCM) tells the right one, which is then
// remembered for the stream.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// srtpSuite describes a SDES crypto suite
type srtpSuite struct {
	name    string
	keyLen  int
	saltLen int
	// rtpTag and rtcpTag are the HMAC-SHA1 tag lengths (0 for AEAD)
	rtpTag, rtcpTag int
	aead            bool
}

var srtpSuites = []srtpSuite{
	{"AES_CM_128_HMAC_SHA1_80", 16, 14, 10, 10, false},
	{"AES_CM_128_HMAC_SHA1_32", 16, 14, 4, 10, false},
	{"AES_192_CM_HMAC_SHA1_80", 24, 14, 10, 10, false},
	{"AES_192_CM_HMAC_SHA1_32", 24, 14, 4, 10, false},
	{"AES_256_CM_HMAC_SHA1_80", 32, 14, 10, 10, false},
	{"AES_256_CM_HMAC_SHA1_32", 32, 14, 4, 10, false},
	{"AEAD_AES_128_GCM", 16, 12, 0, 0, true},
	{"AEAD_AES_256_GCM", 32, 12, 0, 0, true},
}

// gcmTagLen is the AEAD authentication tag length
const gcmTagLen = 16

// Crypto is a SDES key of a SDP media ("a=crypto" line)
type Crypto struct {
	Tag    int
	Suite  string
	suite  *srtpSuite
	key    []byte
	salt   []byte
	mkiLen int
	// session keys, derived on first use
	rtp, rtcp *srtpKeys
	// rollover counter and highest sequence number per SSRC (the SRTP
	// crypto context is the key and the SSRC, whatever the stream)
	roc  map[uint32]uint32
	high map[uint32]uint16
}

// srtpKeys are the session keys of SRTP or SRTCP
type srtpKeys struct {
	block cipher.Block
	gcm   cipher.AEAD
	auth  []byte
	salt  []byte
}

// parseCrypto parses the value of a "a=crypto:" attribute:
// "<tag> <suite> inline:<base64 key||salt>[|lifetime][|MKI:length] ..."
func parseCrypto(v string) *Crypto {
	f := strings.Fields(v)
	if len(f) < 3 {
		return nil
	}
	tag, err := strconv.Atoi(f[0])
	if err != nil {
		return nil
	}
	var suite *srtpSuite
	for i := range srtpSuites {
		if strings.EqualFold(srtpSuites[i].name, f[1]) {
			suite = &srtpSuites[i]
		}
	}
	if suite == nil || !strings.HasPrefix(strings.ToLower(f[2]), "inline:") {
		return nil
	}
	// Only the first key of the list is used (several keys are only used
	// with MKI, which SIP endpoints don't send in practice)
	params := strings.Split(strings.SplitN(f[2][7:], ";", 2)[0], "|")
	ks, err := base64.StdEncoding.DecodeString(params[0])
	if err != nil {
		ks, err = base64.RawStdEncoding.DecodeString(params[0])
	}
	if err != nil || len(ks) != suite.keyLen+suite.saltLen {
		return nil
	}
	c := &Crypto{Tag: tag, Suite: suite.name, suite: suite, key: ks[:suite.keyLen], salt: ks[suite.keyLen:]}
	for _, p := range params[1:] {
		// MKI value:length (lifetime has no colon)
		if i := strings.IndexByte(p, ':'); i > 0 {
			if n, err := strconv.Atoi(p[i+1:]); err == nil && n > 0 && n <= 128 {
				c.mkiLen = n
			}
		}
	}
	return c
}

// deriveKey runs the AES-CM key derivation (RFC 3711 4.3.3) for label
// with a key derivation rate of 0
func (c *Crypto) deriveKey(label byte, n int) []byte {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil
	}
	iv := make([]byte, 16)
	copy(iv, c.salt)
	iv[7] ^= label
	out := make([]byte, n)
	cipher.NewCTR(block, iv).XORKeyStream(out, out)
	return out
}

// sessionKeys returns the SRTP (rtcp false) or SRTCP session keys
func (c *Crypto) sessionKeys(rtcp bool) *srtpKeys {
	k := &c.rtp
	label := byte(0)
	if rtcp {
		k, label = &c.rtcp, 3
	}
	if *k != nil {
		return *k
	}
	keys := &srtpKeys{salt: c.deriveKey(label+2, c.suite.saltLen)}
	block, err := aes.NewCipher(c.deriveKey(label, c.suite.keyLen))
	if err != nil {
		return nil
	}
	keys.block = block
	if c.suite.aead {
		if keys.gcm, err = cipher.NewGCM(block); err != nil {
			return nil
		}
	} else {
		keys.auth = c.deriveKey(label+1, 20)
	}
	*k = keys
	return keys
}

// rtpHeaderLen returns the length of a RTP header with its CSRC list and
// extension, or -1
func rtpHeaderLen(p []byte) int {
	if len(p) < RTPHdrLength {
		return -1
	}
	n := RTPHdrLength + int(p[0]&0x0f)*4
	if p[0]&0x10 != 0 {
		if len(p) < n+4 {
			return -1
		}
		n += 4 + int(binary.BigEndian.Uint16(p[n+2:]))*4
	}
	if n > len(p) {
		return -1
	}
	return n
}

// srtpState is the decryption state of a SRTP stream
type srtpState struct {
	crypto *Crypto
	// failed counts packets no key could decrypt
	failed int
}

// srtpMaxROC is the highest rollover counter tried for the first packet
// of a SSRC: the capture may start long after the call (each 65536
// packets, about 22 minutes of 20 ms audio)
const srtpMaxROC = 16

// estimateIndex returns the rollover counter of seq (RFC 3711 3.3.1) and
// whether the SSRC was seen before
func (c *Crypto) estimateIndex(ssrc uint32, seq uint16) (roc uint32, known bool) {
	high, ok := c.high[ssrc]
	if !ok {
		return 0, false
	}
	roc = c.roc[ssrc]
	switch {
	case high < 32768:
		if int(seq)-int(high) > 32768 && roc > 0 {
			roc--
		}
	default:
		if int(high)-32768 > int(seq) {
			roc++
		}
	}
	return roc, true
}

// update records a decrypted packet index
func (c *Crypto) update(ssrc uint32, seq uint16, roc uint32) {
	if c.roc == nil {
		c.roc, c.high = map[uint32]uint32{}, map[uint32]uint16{}
	}
	high, ok := c.high[ssrc]
	if !ok || roc > c.roc[ssrc] || (roc == c.roc[ssrc] && seq > high) {
		c.roc[ssrc] = roc
		c.high[ssrc] = seq
	}
}

// decryptSRTP decrypts a SRTP packet with c and returns the RTP packet
// (header and clear payload, without MKI and tag), or nil when the packet
// does not authenticate with c
func decryptSRTP(c *Crypto, p []byte, roc uint32) []byte {
	keys := c.sessionKeys(false)
	hl := rtpHeaderLen(p)
	if keys == nil || hl < 0 {
		return nil
	}
	ssrc := binary.BigEndian.Uint32(p[8:])
	seq := binary.BigEndian.Uint16(p[2:])
	if c.suite.aead {
		end := len(p) - c.mkiLen
		if end-gcmTagLen < hl {
			return nil
		}
		iv := make([]byte, 12)
		binary.BigEndian.PutUint32(iv[2:], ssrc)
		binary.BigEndian.PutUint32(iv[6:], roc)
		binary.BigEndian.PutUint16(iv[10:], seq)
		for i := range iv {
			iv[i] ^= keys.salt[i]
		}
		out := append([]byte(nil), p[:hl]...)
		out, err := keys.gcm.Open(out, iv, p[hl:end], p[:hl])
		if err != nil {
			return nil
		}
		return out
	}
	tag := c.suite.rtpTag
	end := len(p) - c.mkiLen - tag
	if end < hl {
		return nil
	}
	mac := hmac.New(sha1.New, keys.auth)
	mac.Write(p[:end])
	var r [4]byte
	binary.BigEndian.PutUint32(r[:], roc)
	mac.Write(r[:])
	if !hmac.Equal(mac.Sum(nil)[:tag], p[len(p)-tag:]) {
		return nil
	}
	out := append([]byte(nil), p[:end]...)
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
	return out
}

// decryptSRTCP decrypts a SRTCP packet with c and returns the RTCP
// packet, or nil when it does not authenticate with c
func decryptSRTCP(c *Crypto, p []byte) []byte {
	keys := c.sessionKeys(true)
	if keys == nil || len(p) < 8 {
		return nil
	}
	ssrc := binary.BigEndian.Uint32(p[4:])
	if c.suite.aead {
		// header | ciphertext + tag | E||index | MKI
		end := len(p) - c.mkiLen - 4
		if end-gcmTagLen < 8 {
			return nil
		}
		eidx := binary.BigEndian.Uint32(p[end:])
		if eidx&0x80000000 == 0 {
			return append([]byte(nil), p[:end-gcmTagLen]...)
		}
		iv := make([]byte, 12)
		binary.BigEndian.PutUint32(iv[2:], ssrc)
		binary.BigEndian.PutUint32(iv[8:], eidx&0x7fffffff)
		for i := range iv {
			iv[i] ^= keys.salt[i]
		}
		aad := append(append([]byte(nil), p[:8]...), p[end:end+4]...)
		out := append([]byte(nil), p[:8]...)
		out, err := keys.gcm.Open(out, iv, p[8:end], aad)
		if err != nil {
			return nil
		}
		return out
	}
	// header | encrypted | E||index | MKI | tag
	tag := c.suite.rtcpTag
	end := len(p) - tag - c.mkiLen - 4
	if end < 8 {
		return nil
	}
	mac := hmac.New(sha1.New, keys.auth)
	mac.Write(p[:end+4])
	if !hmac.Equal(mac.Sum(nil)[:tag], p[len(p)-tag:]) {
		return nil
	}
	eidx := binary.BigEndian.Uint32(p[end:])
	out := append([]byte(nil), p[:end]...)
	if eidx&0x80000000 == 0 {
		return out
	}
	iv := make([]byte, 16)
	copy(iv, keys.salt)
	for i := 0; i < 4; i++ {
		iv[4+i] ^= byte(ssrc >> (24 - 8*i))
	}
	index := eidx & 0x7fffffff
	for i := 0; i < 4; i++ {
		iv[10+i] ^= byte(index >> (24 - 8*i))
	}
	cipher.NewCTR(keys.block, iv).XORKeyStream(out[8:], out[8:])
	return out
}

// callCryptos returns the SDES keys of all the SDP of a call
func callCryptos(call *Call) []*Crypto {
	var cs []*Crypto
	if call == nil {
		return nil
	}
	for _, msg := range call.Msgs {
		for _, m := range msg.Medias {
			cs = append(cs, m.Crypto...)
		}
	}
	return cs
}

// srtpMaxFailures stops trying keys on a stream that none decrypts
const srtpMaxFailures = 50

// decrypt replaces the payload of a SRTP/SRTCP packet of the stream with
// the decrypted RTP/RTCP packet. It returns false when the stream is not
// SRTP or no key of the call decrypts it.
func (s *Stream) decrypt(pkt *packet.Packet) bool {
	if s.Media == nil || !s.Media.Secure() {
		return false
	}
	call := s.Call()
	if s.srtp == nil {
		s.srtp = &srtpState{}
	}
	st := s.srtp
	p := pkt.Payload
	rtcp := s.Type == packet.RTCP
	try := func(c *Crypto) bool {
		if rtcp {
			if out := decryptSRTCP(c, p); out != nil {
				pkt.Payload = out
				return true
			}
			return false
		}
		if len(p) < RTPHdrLength {
			return false
		}
		ssrc := binary.BigEndian.Uint32(p[8:])
		seq := binary.BigEndian.Uint16(p[2:])
		roc, known := c.estimateIndex(ssrc, seq)
		last := roc
		if !known {
			last = srtpMaxROC - 1
		}
		for ; roc <= last; roc++ {
			if out := decryptSRTP(c, p, roc); out != nil {
				c.update(ssrc, seq, roc)
				pkt.Payload = out
				return true
			}
		}
		return false
	}
	if st.crypto != nil && try(st.crypto) {
		pkt.Decrypted = true
		return true
	}
	if st.failed >= srtpMaxFailures {
		return false
	}
	// New stream, or the keys changed (re-INVITE): try all the call keys
	for _, c := range callCryptos(call) {
		if c != st.crypto && try(c) {
			st.crypto = c
			st.failed = 0
			pkt.Decrypted = true
			return true
		}
	}
	st.failed++
	return false
}

// Decrypted tells if the packets of the stream are decrypted
func (s *Stream) Decrypted() bool { return s != nil && s.srtp != nil && s.srtp.crypto != nil }
