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

package capture

// TLS decryption with key log files (sngrep #364, #439), session
// resumption (#280) and connections whose TCP handshake was not captured
// (#221). The captures are made by testdata/gen_testdata.py.

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

const td = "../../testdata/"

// tlsDialog checks the INVITE dialog of testdata/golden/tls.txt was decrypted
func tlsDialog(t *testing.T, name string, files ...string) {
	t.Helper()
	calls := runFiles(t, "", files...)
	if len(calls) != 1 || calls[0].MsgCount() != 7 {
		n := 0
		if len(calls) > 0 {
			n = calls[0].MsgCount()
		}
		t.Fatalf("%s: %d calls, %d messages; want 1 call with 7 messages", name, len(calls), n)
	}
	if got := calls[0].Msgs[0].Payload(); !bytes.HasPrefix([]byte(got), []byte("INVITE sip:bob@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/TLS")) {
		t.Errorf("%s: first message %q", name, got)
	}
}

func useKeylog(t *testing.T, file string) {
	t.Helper()
	if err := TLSCheckKeylog(file); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetKeylog("") })
}

// (EC)DHE and TLS 1.3 connections can't be decrypted with the private key
// but can with the key log
func TestTLSKeylog(t *testing.T) {
	for _, name := range []string{
		"tls12_ecdhe_gcm", "tls12_ecdhe_cbc", "tls12_ecdhe_chacha", "tls12_dhe_gcm",
		"tls13_aes128", "tls13_aes256", "tls13_chacha",
	} {
		t.Run(name, func(t *testing.T) {
			SetKeyfile(td + "tls.key")
			defer SetKeyfile("")
			if calls := runFiles(t, "", td+name+".pcap"); len(calls) != 0 {
				t.Fatalf("decrypted without key log: %d calls", len(calls))
			}
			Close()
			SetKeyfile("")
			useKeylog(t, td+name+".keylog")
			tlsDialog(t, name, td+name+".pcap")
		})
	}
}

// Key log lines embedded in a pcapng Decryption Secrets Block
func TestTLSPcapngSecrets(t *testing.T) {
	defer SetKeylog("")
	tlsDialog(t, "tls13_dsb", td+"tls13_dsb.pcapng")
}

// Resumed TLS 1.2 sessions (session ID and session ticket) have no
// ClientKeyExchange: the master secret comes from the first connection
func TestTLSResumedRSA(t *testing.T) {
	for _, name := range []string{"tls_resume_id", "tls_resume_ticket"} {
		t.Run(name, func(t *testing.T) {
			SetKeyfile(td + "tls.key")
			defer SetKeyfile("")
			tlsDialog(t, name, td+name+".pcap")
		})
	}
}

// resegment rewrites a capture without the TCP handshake and with the
// TCP payloads split in small segments, each one pushed
func resegment(t *testing.T, in string, size int) string {
	t.Helper()
	f, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var frames []testFrame
	id := uint16(1)
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			break
		}
		p := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
		ip, _ := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp, _ := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
		if ip == nil || tcp == nil || len(tcp.Payload) == 0 {
			continue
		}
		for i := 0; i < len(tcp.Payload); i += size {
			end := i + size
			if end > len(tcp.Payload) {
				end = len(tcp.Payload)
			}
			seg := tcpBytes(uint16(tcp.SrcPort), uint16(tcp.DstPort), tcp.Seq+uint32(i), tcp.Payload[i:end])
			frames = append(frames, testFrame{ci.Timestamp, ethIPv4(t, ip.SrcIP.String(), ip.DstIP.String(), id, 0, 0, layers.IPProtocolTCP, seg)})
			id++
		}
	}
	return writePcap(t, frames)
}

// TLS records split in several TCP segments, in a connection whose TCP
// handshake was not captured (sngrep #221)
func TestTLSSplitRecordsNoSyn(t *testing.T) {
	for _, name := range []string{"tls13_aes128", "tls12_ecdhe_cbc"} {
		t.Run(name, func(t *testing.T) {
			useKeylog(t, td+name+".keylog")
			tlsDialog(t, name, resegment(t, td+name+".pcap", 97))
		})
	}
	t.Run("rsa", func(t *testing.T) {
		SetKeyfile(td + "tls.key")
		defer SetKeyfile("")
		tlsDialog(t, "tls", resegment(t, td+"tls.pcap", 97))
	})
}

// Applications append to the key log while capturing: lines written after
// the file was opened are read when needed, partial lines later
func TestTLSKeylogAppended(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	useKeylog(t, path)
	cr, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if tlsKeyLog.lookup(klClientRandom, cr) != nil {
		t.Fatal("key in empty file")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString("# comment\nCLIENT_RANDOM " + hex.EncodeToString(cr) + " aabb")
	if tlsKeyLog.lookup(klClientRandom, cr) != nil {
		t.Fatal("partial line read")
	}
	f.WriteString("cc\n")
	if s := tlsKeyLog.lookup(klClientRandom, cr); hex.EncodeToString(s) != "aabbcc" {
		t.Fatalf("secret %x", s)
	}
	// A key log that does not exist yet is accepted (the application
	// creates it on its first connection) and read once it appears; one in
	// a missing directory is refused
	if err := TLSCheckKeylog(filepath.Join(t.TempDir(), "nodir", "keys.log")); err == nil {
		t.Error("key log in a missing directory accepted")
	}
	later := filepath.Join(t.TempDir(), "later.log")
	if err := TLSCheckKeylog(later); err != nil {
		t.Fatalf("key log not created yet: %v", err)
	}
	cr2 := bytes.Repeat([]byte{7}, 32)
	if tlsKeyLog.lookup(klClientRandom, cr2) != nil {
		t.Fatal("secret before the key log exists")
	}
	if err := os.WriteFile(later, []byte("CLIENT_RANDOM "+hex.EncodeToString(cr2)+" ddee\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := tlsKeyLog.lookup(klClientRandom, cr2); hex.EncodeToString(s) != "ddee" {
		t.Fatalf("secret %x after the key log was created", s)
	}
}

// HKDF-Expand-Label with the server handshake traffic secret of RFC 8448
// section 3 (simple 1-RTT handshake)
func TestTLS13KeyDerivation(t *testing.T) {
	secret, _ := hex.DecodeString("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
	c := &tlsConn{cipher: &tlsCiphers[len(tlsCiphers)-3]} // TLS_AES_128_GCM_SHA256
	var d tlsDir
	if !c.setSecret13(&d, secret) {
		t.Fatal("setSecret13")
	}
	if k := hex.EncodeToString(d.key); k != "3fce516009c21727d0f2e4e86ee403bc" {
		t.Errorf("key %s", k)
	}
	if iv := hex.EncodeToString(d.iv); iv != "5d313eb2671276ee13000b30" {
		t.Errorf("iv %s", iv)
	}
}
