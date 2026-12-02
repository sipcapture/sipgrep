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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// identityRegex matches the SIP Identity header (RFC 8224, compact form y)
var identityRegex = headerRegex("Identity|y")

// Identity is a decoded SIP Identity header: a PASSporT JWT (RFC 8225) with
// the SHAKEN extension (RFC 8588). The signature is not verified.
type Identity struct {
	// Raw header value
	Raw string
	// JWT header claims
	Alg, Typ, Ppt, X5U string
	// JWT payload claims
	Attest  string
	OrigTN  string
	OrigURI string
	DestTN  []string
	DestURI []string
	IAT     int64
	OrigID  string
	// Header parameters (info, alg, ppt)
	Params map[string]string
	// HeaderJSON and PayloadJSON are the decoded JWT parts
	HeaderJSON, PayloadJSON string
	// Compact is true for the compact form (RFC 8224 section 7.2.1) that
	// does not carry the payload
	Compact bool
}

type passportHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Ppt string `json:"ppt"`
	X5U string `json:"x5u"`
}

type passportTN struct {
	TN  json.RawMessage `json:"tn"`
	URI json.RawMessage `json:"uri"`
}

type passportPayload struct {
	Attest string      `json:"attest"`
	Orig   *passportTN `json:"orig"`
	Dest   *passportTN `json:"dest"`
	IAT    int64       `json:"iat"`
	OrigID string      `json:"origid"`
}

// stringList decodes a JSON string or array of strings
func stringList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		if one == "" {
			return nil
		}
		return []string{one}
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	return nil
}

func decodeB64URL(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	return base64.RawURLEncoding.DecodeString(s)
}

// ParseIdentity decodes the value of a SIP Identity header
func ParseIdentity(value string) (*Identity, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("empty Identity header")
	}
	id := &Identity{Raw: value, Params: map[string]string{}}
	token := value
	if i := strings.IndexByte(value, ';'); i >= 0 {
		token = value[:i]
		for _, p := range strings.Split(value[i+1:], ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
			v = strings.Trim(strings.TrimSpace(v), `"<>`)
			if k != "" {
				id.Params[strings.ToLower(k)] = v
			}
		}
	}
	// Old RFC 4474 Identity headers are a quoted base64 signature
	token = strings.Trim(strings.TrimSpace(token), `"`)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return id, errors.New("Identity is not a JWT")
	}
	hdr, err := decodeB64URL(parts[0])
	if err != nil {
		return id, fmt.Errorf("invalid JWT header: %w", err)
	}
	id.HeaderJSON = string(hdr)
	var h passportHeader
	if err := json.Unmarshal(hdr, &h); err != nil {
		return id, fmt.Errorf("invalid JWT header: %w", err)
	}
	id.Alg, id.Typ, id.Ppt, id.X5U = h.Alg, h.Typ, h.Ppt, h.X5U
	if id.Ppt == "" {
		id.Ppt = id.Params["ppt"]
	}
	if parts[1] == "" {
		id.Compact = true
		return id, nil
	}
	pl, err := decodeB64URL(parts[1])
	if err != nil {
		return id, fmt.Errorf("invalid JWT payload: %w", err)
	}
	id.PayloadJSON = string(pl)
	var p passportPayload
	if err := json.Unmarshal(pl, &p); err != nil {
		return id, fmt.Errorf("invalid JWT payload: %w", err)
	}
	id.Attest, id.IAT, id.OrigID = p.Attest, p.IAT, p.OrigID
	if p.Orig != nil {
		if tn := stringList(p.Orig.TN); len(tn) > 0 {
			id.OrigTN = tn[0]
		}
		if uri := stringList(p.Orig.URI); len(uri) > 0 {
			id.OrigURI = uri[0]
		}
	}
	if p.Dest != nil {
		id.DestTN = stringList(p.Dest.TN)
		id.DestURI = stringList(p.Dest.URI)
	}
	return id, nil
}

// Identity returns the decoded Identity header of the message or nil
func (m *Msg) Identity() *Identity {
	if m == nil || m.Packet == nil {
		return nil
	}
	v := headerMatchFull(identityRegex, m.Payload())
	if v == "" {
		return nil
	}
	id, _ := ParseIdentity(v)
	return id
}

// headerMatchFull returns the whole value of the first matching header
func headerMatchFull(re *regexp.Regexp, payload string) string {
	m := re.FindStringSubmatch(payload)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// Lines returns a human readable description of the Identity header
func (id *Identity) Lines() []string {
	if id == nil {
		return nil
	}
	var l []string
	add := func(name, v string) {
		if v != "" {
			l = append(l, fmt.Sprintf("%-12s %s", name+":", v))
		}
	}
	add("Attestation", id.Attest)
	add("Orig TN", id.OrigTN)
	add("Orig URI", id.OrigURI)
	add("Dest TN", strings.Join(id.DestTN, ", "))
	add("Dest URI", strings.Join(id.DestURI, ", "))
	if id.IAT != 0 {
		add("Issued at", time.Unix(id.IAT, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	add("Orig ID", id.OrigID)
	add("Algorithm", id.Alg)
	add("PASSporT", id.Ppt)
	add("Cert URL", id.X5U)
	if id.X5U == "" {
		add("Cert URL", id.Params["info"])
	}
	if id.Compact {
		l = append(l, "Compact form: claims are not in the header")
	}
	return l
}
