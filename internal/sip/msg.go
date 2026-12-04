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

package sip

import (
	"strings"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
)

// Msg is a SIP message (request or response) belonging to a call
type Msg struct {
	// mem is the memory accounted for the message (see msgMemSize)
	mem int64
	// ReqResp is the request method or response code
	ReqResp int
	// MethodStr is the request method text when not a known method
	MethodStr string
	// RespStr is the response text when it is not the standard one
	RespStr string
	// CSeq number
	CSeq uint32
	// From, To and Contact header URIs (parsed lazily, see Parse)
	From, To, Contact string
	parsed            bool
	// Medias contains the SDP media descriptions
	Medias []*Media
	// Packet is the captured packet of this message
	Packet *packet.Packet
	// Index of this message in its call
	Index int
	// Call owning this message
	Call *Call
	// Retrans points to the original message if this is a retransmission
	Retrans *Msg
}

// IsRequest returns true for SIP requests
func (m *Msg) IsRequest() bool { return m.ReqResp < 100 }

// HasSDP returns true if the message contains SDP media
func (m *Msg) HasSDP() bool { return len(m.Medias) > 0 }

// MediaCount returns the number of SDP medias in message
func (m *Msg) MediaCount() int { return len(m.Medias) }

// AddMedia adds a SDP media to the message
func (m *Msg) AddMedia(media *Media) {
	m.Medias = append(m.Medias, media)
	m.mem += mediaOverhead
	if m.Call != nil {
		m.Call.addMem(mediaOverhead)
	}
}

// Payload returns the message payload as text
func (m *Msg) Payload() string { return string(m.Packet.Payload) }

// Time returns the capture time of the message
func (m *Msg) Time() time.Time {
	if m == nil || m.Packet == nil {
		return time.Time{}
	}
	return m.Packet.Time()
}

// IsOlder returns true if this message is newer or equal than other one
// (mimics sngrep msg_is_older semantics)
func (m *Msg) IsOlder(two *Msg) bool {
	if two == nil {
		return true
	}
	if m == two {
		return false
	}
	return TimeIsOlder(m.Time(), two.Time())
}

// ReqRespString returns the method or response text of this message
func (m *Msg) ReqRespString() string {
	if m.MethodStr != "" {
		return m.MethodStr
	}
	if m.RespStr != "" {
		return m.RespStr
	}
	return MethodString(m.ReqResp)
}

// Parse parses the message headers (From/To/Contact) if not done yet
func (m *Msg) Parse() *Msg {
	if m != nil && !m.parsed {
		parseMsgPayload(m, m.Payload())
	}
	return m
}

func truncAttr(s string) string {
	if len(s) > AttrMaxLen-1 {
		return s[:AttrMaxLen-1]
	}
	return s
}

func userPart(uri string) string {
	if i := strings.IndexByte(uri, '@'); i >= 0 {
		if i > AttrMaxLen-1 {
			i = AttrMaxLen - 1
		}
		return uri[:i]
	}
	return ""
}

// Attribute returns the value of a message attribute
func (m *Msg) Attribute(id AttrID) string {
	if m == nil {
		return ""
	}
	switch id {
	case AttrSrc:
		return m.Packet.Src.String()
	case AttrDst:
		return m.Packet.Dst.String()
	case AttrMethod:
		return truncAttr(m.ReqRespString())
	case AttrSIPFrom:
		return truncAttr(m.Parse().From)
	case AttrSIPTo:
		return truncAttr(m.Parse().To)
	case AttrSIPFromUser:
		return userPart(m.Parse().From)
	case AttrSIPToUser:
		return userPart(m.Parse().To)
	case AttrDate:
		return TimeToDate(m.Time())
	case AttrTime:
		return TimeToTime(m.Time())
	case AttrContact:
		return truncAttr(m.Parse().Contact)
	}
	return ""
}

// Header returns the message header line: date time src -> dst
func (m *Msg) Header() string {
	from := m.Attribute(AttrSrc)
	to := m.Attribute(AttrDst)
	if setting.Enabled(setting.DisplayAlias) {
		from = setting.AliasValue(from)
		to = setting.AliasValue(to)
	}
	return m.Attribute(AttrDate) + " " + m.Attribute(AttrTime) + " " + from + " -> " + to
}

// TextDump returns the message in sngrep text export format
func (m *Msg) TextDump() string {
	return m.Attribute(AttrDate) + " " + m.Attribute(AttrTime) + " " +
		m.Attribute(AttrSrc) + " -> " + m.Attribute(AttrDst) + "\n" + cstr(m.Packet.Payload) + "\n\n"
}
