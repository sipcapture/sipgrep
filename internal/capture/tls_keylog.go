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

// TLS key log (SSLKEYLOGFILE) support.
//
// The NSS key log format is written by browsers, OpenSSL (SSL_CTX_set_keylog_callback),
// GnuTLS, Go crypto/tls (KeyLogWriter), Python ssl (keylog_filename) and many
// SIP stacks (Asterisk, FreeSWITCH, Kamailio, PJSIP when built with OpenSSL
// and SSLKEYLOGFILE). Each line is
//
//	<label> <client random hex> <secret hex>
//
// CLIENT_RANDOM gives the TLS 1.0-1.2 master secret, the *_TRAFFIC_SECRET
// labels give the TLS 1.3 secrets, and RSA lines map the first 8 bytes of
// an encrypted premaster secret to the premaster secret. With these
// secrets connections using (EC)DHE key exchange and TLS 1.3 can be
// decrypted, which the RSA private key alone can't do.
//
// The same lines may be embedded in pcapng files (Decryption Secrets Block,
// written by `editcap --inject-secrets tls,keys.txt`); they are read while
// the file is read.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	klClientRandom    = "CLIENT_RANDOM"
	klClientHandshake = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
	klServerHandshake = "SERVER_HANDSHAKE_TRAFFIC_SECRET"
	klClientTraffic0  = "CLIENT_TRAFFIC_SECRET_0"
	klServerTraffic0  = "SERVER_TRAFFIC_SECRET_0"
	klRSA             = "RSA"
)

type keyLog struct {
	mu   sync.Mutex
	path string
	// off is the size of the file already read
	off  int64
	keys map[string][]byte // label + " " + hex(client random) -> secret
}

var tlsKeyLog = &keyLog{keys: map[string][]byte{}}

func keyLogKey(label string, id []byte) string {
	return label + " " + hex.EncodeToString(id)
}

// parse adds the key log lines in data. Returns the number of lines with
// a known label.
func (k *keyLog) parse(data []byte) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch f[0] {
		case klClientRandom, klClientHandshake, klServerHandshake, klClientTraffic0, klServerTraffic0, klRSA:
		default:
			continue
		}
		id, err1 := hex.DecodeString(f[1])
		secret, err2 := hex.DecodeString(f[2])
		if err1 != nil || err2 != nil || len(secret) == 0 {
			continue
		}
		k.keys[keyLogKey(f[0], id)] = secret
		n++
	}
	return n
}

// refresh reads the lines appended to the key log file since the last
// read. Applications write the key log while connections are made, so
// keys missing when a connection starts may appear later.
func (k *keyLog) refresh() {
	if k.path == "" {
		return
	}
	f, err := os.Open(k.path)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == k.off {
		return
	}
	if st.Size() < k.off {
		// truncated or replaced: read again from the start
		k.off = 0
	}
	if _, err := f.Seek(k.off, io.SeekStart); err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, st.Size()-k.off))
	if err != nil {
		return
	}
	// Only complete lines; a partial last line is read next time
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		return
	}
	k.parse(data[:end+1])
	k.off += int64(end + 1)
}

// lookup returns the secret of label for the client random (or encrypted
// premaster prefix for RSA lines), or nil
func (k *keyLog) lookup(label string, id []byte) []byte {
	if len(id) == 0 {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	key := keyLogKey(label, id)
	if s, ok := k.keys[key]; ok {
		return s
	}
	k.refresh()
	return k.keys[key]
}

// add adds key log lines read from other sources (pcapng secrets blocks)
func (k *keyLog) add(data []byte) {
	k.mu.Lock()
	k.parse(data)
	k.mu.Unlock()
}

func (k *keyLog) enabled() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.path != "" || len(k.keys) > 0
}

func (k *keyLog) reset() {
	k.mu.Lock()
	k.path, k.off, k.keys = "", 0, map[string][]byte{}
	k.mu.Unlock()
}

// TLSCheckKeylog opens the TLS key log file (SSLKEYLOGFILE format) used
// to decrypt TLS. The file may be empty or not exist yet: applications
// create it on their first TLS connection, and lines appended later, while
// capturing, are read when needed. Its directory must exist.
func TLSCheckKeylog(file string) error {
	st, err := os.Stat(file)
	if errors.Is(err, fs.ErrNotExist) {
		dir, derr := os.Stat(filepath.Dir(file))
		if derr != nil {
			return fmt.Errorf("Error loading keylog file: %v", derr)
		}
		if !dir.IsDir() {
			return fmt.Errorf("Error loading keylog file: %s is not a directory", filepath.Dir(file))
		}
		st, err = nil, nil
	}
	if err != nil {
		return fmt.Errorf("Error loading keylog file: %v", err)
	}
	if st != nil && st.IsDir() {
		return errors.New("Error loading keylog file: is a directory")
	}
	tlsKeyLog.mu.Lock()
	tlsKeyLog.path, tlsKeyLog.off = file, 0
	tlsKeyLog.refresh()
	tlsKeyLog.mu.Unlock()
	return nil
}

// SetKeylog sets the TLS key log file (empty to disable)
func SetKeylog(file string) {
	if file == "" {
		tlsKeyLog.reset()
		return
	}
	tlsKeyLog.mu.Lock()
	tlsKeyLog.path, tlsKeyLog.off = file, 0
	tlsKeyLog.mu.Unlock()
}

// Keylog returns the TLS key log file
func Keylog() string {
	tlsKeyLog.mu.Lock()
	defer tlsKeyLog.mu.Unlock()
	return tlsKeyLog.path
}

// tlsEnabled tells if TLS connections must be followed for decryption
func tlsEnabled() bool {
	return cfg.keyfile != "" || tlsKeyLog.enabled()
}

// ngSecretsReader passes a pcapng stream through unchanged while it
// collects the TLS key log of Decryption Secrets Blocks and the link type of
// each interface (gopacket truncates link types above 255)
type ngSecretsReader struct {
	r     io.Reader
	order binary.ByteOrder
	hdr   []byte // pending block header (type + length)
	skip  int    // bytes of the current block body still to pass
	body  []byte // body of the current secrets block
	dsb   bool
	bad   bool
	// first is the link type of the first Interface Description Block, -1
	// before one is read
	first int
	// wide are the link types above 255 of the interfaces read so far, by
	// their lower byte (what gopacket keeps)
	wide  map[int]int
	idb   []byte // first bytes of the current IDB body
	inIDB bool
}

const (
	ngBlockSHB     = 0x0A0D0D0A
	ngBlockIDB     = 0x00000001
	ngBlockDSB     = 0x0000000A
	ngSecretsTLSKL = 0x544c534b // "TLSK"
)

func newNgSecretsReader(r io.Reader) *ngSecretsReader {
	return &ngSecretsReader{r: r, order: binary.LittleEndian, first: -1}
}

func (s *ngSecretsReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if !s.bad {
		s.feed(p[:n])
	}
	return n, err
}

func (s *ngSecretsReader) feed(b []byte) {
	for len(b) > 0 {
		if s.skip == 0 {
			// collecting the 8 bytes block header (+4 byte order magic of SHB)
			need := 8
			if len(s.hdr) >= 4 && binary.LittleEndian.Uint32(s.hdr) == ngBlockSHB {
				need = 12
			}
			take := need - len(s.hdr)
			if take > len(b) {
				take = len(b)
			}
			s.hdr = append(s.hdr, b[:take]...)
			b = b[take:]
			if len(s.hdr) < need {
				continue
			}
			if len(s.hdr) == 8 && binary.LittleEndian.Uint32(s.hdr) == ngBlockSHB {
				continue // read the byte order magic too
			}
			typ := s.order.Uint32(s.hdr)
			if typ == ngBlockSHB {
				if bytes.Equal(s.hdr[8:12], []byte{0x4d, 0x3c, 0x2b, 0x1a}) {
					s.order = binary.LittleEndian
				} else {
					s.order = binary.BigEndian
				}
			}
			total := int(s.order.Uint32(s.hdr[4:]))
			if total < len(s.hdr)+4 || total%4 != 0 || total > 1<<28 {
				s.bad = true
				return
			}
			s.skip = total - len(s.hdr)
			s.dsb = typ == ngBlockDSB
			s.inIDB = typ == ngBlockIDB
			s.idb = s.idb[:0]
			s.body = s.body[:0]
			s.hdr = s.hdr[:0]
			continue
		}
		take := s.skip
		if take > len(b) {
			take = len(b)
		}
		if s.dsb && len(s.body)+take <= 1<<24 {
			s.body = append(s.body, b[:take]...)
		}
		if s.inIDB && len(s.idb) < 2 {
			n := 2 - len(s.idb)
			if n > take {
				n = take
			}
			s.idb = append(s.idb, b[:n]...)
		}
		b = b[take:]
		s.skip -= take
		if s.skip == 0 && s.dsb {
			s.secretsBlock(s.body)
		}
		if s.skip == 0 && s.inIDB && len(s.idb) == 2 {
			link := int(s.order.Uint16(s.idb))
			if s.first < 0 {
				s.first = link
			}
			if link > 0xff {
				if s.wide == nil {
					s.wide = map[int]int{}
				}
				s.wide[link&0xff] = link
			}
		}
	}
}

// linkType returns the link type of an interface from the one gopacket
// truncated to a byte
func (s *ngSecretsReader) linkType(truncated int) int {
	if s != nil {
		if l, ok := s.wide[truncated]; ok {
			return l
		}
	}
	return untruncLinkType(truncated)
}

// secretsBlock handles a Decryption Secrets Block body (without the
// block header): type, length, data, padding, options, trailing length
func (s *ngSecretsReader) secretsBlock(b []byte) {
	if len(b) < 8 || s.order.Uint32(b) != ngSecretsTLSKL {
		return
	}
	l := int(s.order.Uint32(b[4:]))
	if l > len(b)-8 {
		return
	}
	tlsKeyLog.add(b[8 : 8+l])
}
