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

package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// jsonWriter streams structured records. In NDJSON mode every record is one
// line; in JSON mode the records are the elements of one array, still written
// as they arrive so long captures do not buffer in memory.
type jsonWriter struct {
	w     *bufio.Writer
	array bool
	n     int
}

func newJSONWriter(w io.Writer, array bool) *jsonWriter {
	return &jsonWriter{w: bufio.NewWriter(w), array: array}
}

func (j *jsonWriter) write(v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep <sip:...> readable
	if err := enc.Encode(v); err != nil {
		return
	}
	line := bytes.TrimRight(buf.Bytes(), "\n")
	if j.array {
		if j.n == 0 {
			j.w.WriteString("[\n")
		} else {
			j.w.WriteString(",\n")
		}
	}
	j.w.Write(line)
	if !j.array {
		j.w.WriteByte('\n')
	}
	j.n++
	// Flush per record so `sipgrep cli --json | jq` streams live.
	j.w.Flush()
}

func (j *jsonWriter) close() {
	if j.array {
		if j.n == 0 {
			j.w.WriteString("[]\n")
		} else {
			j.w.WriteString("\n]\n")
		}
	}
	j.w.Flush()
}

// messageRecord is one matched SIP message (type "message").
type messageRecord struct {
	Type       string `json:"type"`
	TS         string `json:"ts"`
	TSUs       int64  `json:"ts_us"`
	Transport  string `json:"transport"`
	IPVersion  uint8  `json:"ip_version,omitempty"`
	SrcIP      string `json:"src_ip"`
	SrcPort    uint16 `json:"src_port,omitempty"`
	DstIP      string `json:"dst_ip"`
	DstPort    uint16 `json:"dst_port,omitempty"`
	Request    bool   `json:"request"`
	Method     string `json:"method,omitempty"`
	RURI       string `json:"ruri,omitempty"`
	Status     int    `json:"status,omitempty"`
	Reason     string `json:"reason,omitempty"`
	CallID     string `json:"call_id,omitempty"`
	CSeq       uint32 `json:"cseq,omitempty"`
	CSeqMethod string `json:"cseq_method,omitempty"`
	From       string `json:"from,omitempty"`
	FromUser   string `json:"from_user,omitempty"`
	FromTag    string `json:"from_tag,omitempty"`
	To         string `json:"to,omitempty"`
	ToUser     string `json:"to_user,omitempty"`
	ToTag      string `json:"to_tag,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	Context    bool   `json:"context,omitempty"` // -A trailing packet, not a match
	Size       int    `json:"size"`
	Payload    string `json:"payload"`
}

// dialogRecord is one dialog CDR of -G mode (type "dialog").
type dialogRecord struct {
	Type       string   `json:"type"`
	CallID     string   `json:"call_id"`
	Kind       string   `json:"kind"`
	From       string   `json:"from,omitempty"`
	FromUser   string   `json:"from_user,omitempty"`
	To         string   `json:"to,omitempty"`
	ToUser     string   `json:"to_user,omitempty"`
	UserAgent  string   `json:"user_agent,omitempty"`
	InitTS     string   `json:"init_ts"`
	RingTS     string   `json:"ring_ts,omitempty"`
	AnswerTS   string   `json:"answer_ts,omitempty"`
	EndTS      string   `json:"end_ts,omitempty"`
	LastTS     string   `json:"last_ts"`
	PDD        *float64 `json:"pdd_sec,omitempty"`
	WTA        *float64 `json:"wta_sec,omitempty"`
	Duration   *float64 `json:"duration_sec,omitempty"`
	SDT        *float64 `json:"sdt_sec,omitempty"`
	Connected  bool     `json:"connected"`
	Registered bool     `json:"registered"`
	Terminated bool     `json:"terminated"`
	Reason     string   `json:"reason"`
	Status     int      `json:"status,omitempty"`
}

// statsRecord is one -z statistics row (type "stats").
type statsRecord struct {
	Type       string `json:"type"`
	Start      int64  `json:"start"`
	Stop       int64  `json:"stop"`
	Key        string `json:"key"`
	Method     string `json:"method"`
	CSeqMethod string `json:"cseq_method"`
	Request    bool   `json:"request"`
	Count      int    `json:"count"`
}

// emitMessage prints one SIP message in the selected output format.
func (st *state) emitMessage(pkt *packet.Packet, msg []byte, context bool) {
	if st.json == nil {
		st.printMessage(pkt, msg)
		return
	}
	st.json.write(messageJSON(pkt, msg, context))
}

func messageJSON(pkt *packet.Packet, msg []byte, context bool) messageRecord {
	p := parseSIP(msg)
	t := pkt.Time()
	r := messageRecord{
		Type:       "message",
		TS:         tsString(t),
		TSUs:       t.UnixMicro(),
		Transport:  transportName(pkt.Proto),
		IPVersion:  pkt.IPVersion,
		SrcIP:      pkt.Src.IP,
		DstIP:      pkt.Dst.IP,
		Request:    p.isRequest,
		Method:     p.method,
		RURI:       p.ruri,
		Reason:     p.reason,
		CallID:     p.callID,
		CSeq:       p.cseqNum,
		CSeqMethod: p.cseqMethod,
		From:       p.from,
		FromUser:   uriUser(p.from),
		FromTag:    headerTag(p.from),
		To:         p.to,
		ToUser:     uriUser(p.to),
		ToTag:      headerTag(p.to),
		UserAgent:  p.ua,
		Context:    context,
		Size:       len(msg),
		Payload:    string(msg),
	}
	if !p.isRequest {
		r.Status = p.reply
	}
	if hasPorts(pkt.Proto) {
		r.SrcPort, r.DstPort = pkt.Src.Port, pkt.Dst.Port
	}
	return r
}

func dialogJSON(d *dialog) dialogRecord {
	r := dialogRecord{
		Type:       "dialog",
		CallID:     d.callID,
		Kind:       d.kind,
		From:       d.from,
		FromUser:   uriUser(d.from),
		To:         d.to,
		ToUser:     uriUser(d.to),
		UserAgent:  d.ua,
		InitTS:     tsString(d.cdrInit),
		RingTS:     optTS(d.cdrRing),
		AnswerTS:   optTS(d.cdrConn),
		EndTS:      optTS(d.cdrDisc),
		LastTS:     tsString(d.lastSeen),
		Connected:  !d.cdrConn.IsZero(),
		Registered: d.registered,
		Terminated: d.term != termNone,
		Reason:     reasonText(d),
	}
	if d.term != termNone && d.term != termBye {
		r.Status = d.termCode
	}
	// End of the dialog: its termination, or the last message seen when it
	// is still open (deterministic for offline captures, unlike "now").
	end := d.cdrDisc
	if end.IsZero() {
		end = d.lastSeen
	}
	switch d.kind {
	case "Call":
		if !d.cdrRing.IsZero() {
			r.PDD = secs(d.cdrRing.Sub(d.cdrInit))
		}
		if !d.cdrConn.IsZero() {
			r.WTA = secs(d.cdrConn.Sub(d.cdrInit))
			r.Duration = secs(end.Sub(d.cdrConn))
		} else {
			r.SDT = secs(end.Sub(d.cdrInit))
		}
	case "Registration":
		if d.registered {
			r.SDT = secs(d.cdrConn.Sub(d.cdrInit))
		} else {
			r.SDT = secs(end.Sub(d.cdrInit))
		}
	}
	return r
}

func statsJSON(last, now int64, row *statRow) statsRecord {
	return statsRecord{
		Type:       "stats",
		Start:      last,
		Stop:       now,
		Key:        row.key,
		Method:     row.orig,
		CSeqMethod: row.cseq,
		Request:    row.req,
		Count:      row.count,
	}
}

func tsString(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000Z07:00")
}

func optTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return tsString(t)
}

// secs returns a duration in seconds with millisecond precision.
func secs(d time.Duration) *float64 {
	if d < 0 {
		d = 0
	}
	v := float64(d.Milliseconds()) / 1000
	return &v
}

func transportName(proto uint8) string {
	switch proto {
	case packet.ProtoUDP:
		return "udp"
	case packet.ProtoTCP:
		return "tcp"
	case packet.ProtoSCTP:
		return "sctp"
	default:
		return "ip"
	}
}

// uriUser extracts the user part of the SIP/TEL URI in a From/To value.
func uriUser(v string) string {
	if i := strings.IndexByte(v, '<'); i >= 0 {
		v = v[i+1:]
		if j := strings.IndexByte(v, '>'); j >= 0 {
			v = v[:j]
		}
	} else if j := strings.IndexByte(v, ';'); j >= 0 {
		v = v[:j]
	}
	v = strings.TrimSpace(v)
	if k := strings.IndexByte(v, ':'); k >= 0 {
		v = v[k+1:]
	} else {
		return ""
	}
	if at := strings.IndexByte(v, '@'); at >= 0 {
		v = v[:at]
	} else if strings.HasPrefix(strings.ToLower(v), "+") || isDigits(v) {
		// tel: URI or a user-only URI
	} else {
		return ""
	}
	if k := strings.IndexAny(v, ";?:"); k >= 0 {
		v = v[:k]
	}
	return v
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// headerTag returns the ;tag= parameter of a From/To value.
func headerTag(v string) string {
	i := strings.Index(strings.ToLower(v), ";tag=")
	if i < 0 {
		return ""
	}
	t := v[i+5:]
	if j := strings.IndexAny(t, "; \t>"); j >= 0 {
		t = t[:j]
	}
	return t
}
