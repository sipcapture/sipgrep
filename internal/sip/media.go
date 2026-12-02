package sip

import "github.com/sipcapture/sipgrep/internal/packet"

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
	FmtCode uint32
	Formats []MediaFormat
	Msg     *Msg
}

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
	if f := RTPStandardFormat(m.FmtCode); f != "" {
		return f
	}
	return m.Format(m.FmtCode)
}
