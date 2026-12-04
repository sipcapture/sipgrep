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

	"github.com/sipcapture/sipgrep/internal/packet"
)

// MediaTypeLen is the max length of a SDP media type
const MediaTypeLen = 15

// MediaFormat is a SDP rtpmap entry
type MediaFormat struct {
	ID     uint32
	Format string
}

// Media is a SDP media description (m= line)
type Media struct {
	Address packet.Address
	Type    string
	// Proto is the media transport protocol (RTP/AVP, udptl...)
	Proto   string
	FmtCode uint32
	// FmtName is the format of media that does not use RTP payload types
	// (t38 for m=image udptl)
	FmtName string
	Formats []MediaFormat
	Msg     *Msg
	// Crypto are the SDES keys of the media (a=crypto)
	Crypto []*Crypto
}

// Secure returns true for SRTP media (RTP/SAVP, RTP/SAVPF, UDP/TLS/RTP/SAVP)
// or media with SDES keys
func (m *Media) Secure() bool {
	return m != nil && (len(m.Crypto) > 0 || strings.Contains(strings.ToUpper(m.Proto), "SAVP"))
}

// IsUDPTL returns true for T.38 fax media sent over UDPTL (m=image)
func (m *Media) IsUDPTL() bool { return m != nil && strings.EqualFold(m.Proto, "udptl") }

// NewMedia creates a new SDP media for the given message
func NewMedia(msg *Msg) *Media {
	return &Media{Msg: msg}
}

// AddFormat adds a rtpmap format
func (m *Media) AddFormat(code uint32, format string) {
	if len(format) > 49 {
		format = format[:49]
	}
	m.Formats = append(m.Formats, MediaFormat{code, format})
}

// Format returns the format name for the given payload code
func (m *Media) Format(code uint32) string {
	for _, f := range m.Formats {
		if f.ID == code {
			return f.Format
		}
	}
	return "Unassigned"
}

// PreferedFormat returns the format name of the preferred payload
func (m *Media) PreferedFormat() string {
	if m.FmtName != "" {
		return m.FmtName
	}
	if f := RTPStandardFormat(m.FmtCode); f != "" {
		return f
	}
	return m.Format(m.FmtCode)
}
