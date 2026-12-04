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
	"regexp"
	"strings"
	"sync"

	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/theme"
)

// AttrMaxLen is the max length of an attribute value
const AttrMaxLen = 255

// AttrID identifies a call/message attribute
type AttrID int

// Available attributes
const (
	AttrCallIndex AttrID = iota
	AttrSIPFrom
	AttrSIPFromUser
	AttrSIPTo
	AttrSIPToUser
	AttrSrc
	AttrDst
	AttrCallID
	AttrXCallID
	AttrDate
	AttrTime
	AttrMethod
	AttrTransport
	AttrMsgCnt
	AttrCallState
	AttrConvDur
	AttrTotalDur
	AttrReasonTxt
	AttrWarning
	AttrContact
	AttrCodec
	AttrAttest
	AttrIdentityOrig
	AttrIdentityDest
	// AttrCount is the number of builtin attributes. Attributes with an id
	// equal or greater are custom SIP header attributes (see
	// AttrRegisterHeader).
	AttrCount
)

// AttrHeaderPrefix is the prefix of custom header attribute names, for
// example "hdr:X-Customer-ID" in "set cl.column8 hdr:X-Customer-ID"
const AttrHeaderPrefix = "hdr:"

// AttrHeader describes an attribute
type AttrHeader struct {
	ID    AttrID
	Name  string
	Title string
	Desc  string
	Width int
	color func(value string) *theme.Color
	// Header is the SIP header name of custom header attributes
	Header string
	re     *regexp.Regexp
}

// attrMu protects attrs: custom header attributes can be registered by the
// user interface while capture goroutines read them
var attrMu sync.RWMutex

var attrs = []AttrHeader{
	mkAttr(AttrCallIndex, "index", "Idx", "Call Index", 4, nil),
	mkAttr(AttrSIPFrom, "sipfrom", "", "SIP From", 25, nil),
	mkAttr(AttrSIPFromUser, "sipfromuser", "", "SIP From User", 20, nil),
	mkAttr(AttrSIPTo, "sipto", "", "SIP To", 25, nil),
	mkAttr(AttrSIPToUser, "siptouser", "", "SIP To User", 20, nil),
	mkAttr(AttrSrc, "src", "", "Source", 22, nil),
	mkAttr(AttrDst, "dst", "", "Destination", 22, nil),
	mkAttr(AttrCallID, "callid", "", "Call-ID", 50, nil),
	mkAttr(AttrXCallID, "xcallid", "", "X-Call-ID", 50, nil),
	mkAttr(AttrDate, "date", "", "Date", 10, nil),
	mkAttr(AttrTime, "time", "", "Time", 8, nil),
	mkAttr(AttrMethod, "method", "", "Method", 10, attrColorMethod),
	mkAttr(AttrTransport, "transport", "Trans", "Transport", 3, nil),
	mkAttr(AttrMsgCnt, "msgcnt", "Msgs", "Message Count", 5, nil),
	mkAttr(AttrCallState, "state", "", "Call State", 10, attrColorState),
	mkAttr(AttrConvDur, "convdur", "ConvDur", "Conversation Duration", 7, nil),
	mkAttr(AttrTotalDur, "totaldur", "TotalDur", "Total Duration", 8, nil),
	mkAttr(AttrReasonTxt, "reason", "Reason Text", "Reason Text", 25, nil),
	mkAttr(AttrWarning, "warning", "Warning", "Warning code", 4, nil),
	mkAttr(AttrContact, "contact", "", "Contact", 30, nil),
	mkAttr(AttrCodec, "codec", "Codec", "Negotiated Audio Codec", 18, nil),
	mkAttr(AttrAttest, "attest", "Att", "STIR/SHAKEN Attestation", 3, nil),
	mkAttr(AttrIdentityOrig, "idorig", "Identity Orig", "STIR/SHAKEN Originating TN", 15, nil),
	mkAttr(AttrIdentityDest, "iddest", "Identity Dest", "STIR/SHAKEN Destination TN", 15, nil),
}

func mkAttr(id AttrID, name, title, desc string, width int, color func(string) *theme.Color) AttrHeader {
	return AttrHeader{ID: id, Name: name, Title: title, Desc: desc, Width: width, color: color}
}

func attrGet(id AttrID) AttrHeader {
	attrMu.RLock()
	defer attrMu.RUnlock()
	if id < 0 || int(id) >= len(attrs) {
		return AttrHeader{}
	}
	return attrs[id]
}

// AttrDescription returns the attribute description
func AttrDescription(id AttrID) string { return attrGet(id).Desc }

// AttrTitle returns the attribute column title
func AttrTitle(id AttrID) string {
	a := attrGet(id)
	if a.Title != "" {
		return a.Title
	}
	return a.Desc
}

// AttrName returns the attribute name
func AttrName(id AttrID) string { return attrGet(id).Name }

// AttrWidth returns the attribute default column width
func AttrWidth(id AttrID) int { return attrGet(id).Width }

// AttrFromName returns the attribute id from its name or -1. Names with
// the "hdr:" prefix register a custom header attribute when needed.
func AttrFromName(name string) AttrID {
	if len(name) > len(AttrHeaderPrefix) && strings.EqualFold(name[:len(AttrHeaderPrefix)], AttrHeaderPrefix) {
		return AttrRegisterHeader(name[len(AttrHeaderPrefix):])
	}
	attrMu.RLock()
	defer attrMu.RUnlock()
	for _, a := range attrs {
		if strings.EqualFold(name, a.Name) {
			return a.ID
		}
	}
	return -1
}

// AttrIDs returns the ids of all the attributes: builtin and custom headers
func AttrIDs() []AttrID {
	attrMu.RLock()
	defer attrMu.RUnlock()
	ids := make([]AttrID, len(attrs))
	for i := range attrs {
		ids[i] = attrs[i].ID
	}
	return ids
}

// AttrIsHeader returns true for custom header attributes
func AttrIsHeader(id AttrID) bool { return id >= AttrCount && attrGet(id).Header != "" }

// headerToken matches a valid SIP header name (RFC 3261 token)
var headerToken = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

func headerRegex(names string) *regexp.Regexp {
	return regexp.MustCompile(`(?im)^(?:` + names + `)[ \t]*:[ \t]*([^\r\n]*)`)
}

// AttrRegisterHeader registers a custom attribute that shows the value of a
// SIP header (the first message of the dialog having it). Returns the
// attribute id, or -1 if the header name is not valid.
func AttrRegisterHeader(header string) AttrID {
	header = strings.TrimSpace(header)
	if !headerToken.MatchString(header) || len(header) > 64 {
		return -1
	}
	attrMu.Lock()
	defer attrMu.Unlock()
	for _, a := range attrs[AttrCount:] {
		if strings.EqualFold(a.Header, header) {
			return a.ID
		}
	}
	width := len(header)
	if width < 15 {
		width = 15
	}
	id := AttrID(len(attrs))
	attrs = append(attrs, AttrHeader{
		ID:     id,
		Name:   AttrHeaderPrefix + header,
		Title:  header,
		Desc:   header + " header",
		Width:  width,
		Header: header,
		re:     headerRegex(regexp.QuoteMeta(header)),
	})
	return id
}

// AttrRegisterHeaders registers a comma or space separated list of custom
// header attributes (cl.headers setting)
func AttrRegisterHeaders(list string) {
	for _, h := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		h = strings.TrimPrefix(h, AttrHeaderPrefix)
		AttrRegisterHeader(h)
	}
}

// HeaderValue returns the value of the first header with the given name in
// payload ("" if not found)
func HeaderValue(payload, header string) string {
	if !headerToken.MatchString(header) {
		return ""
	}
	if id := findHeaderAttr(header); id >= 0 {
		return headerMatch(attrGet(id).re, payload)
	}
	return headerMatch(headerRegex(regexp.QuoteMeta(header)), payload)
}

func findHeaderAttr(header string) AttrID {
	attrMu.RLock()
	defer attrMu.RUnlock()
	for _, a := range attrs[AttrCount:] {
		if strings.EqualFold(a.Header, header) {
			return a.ID
		}
	}
	return -1
}

func headerMatch(re *regexp.Regexp, payload string) string {
	m := re.FindStringSubmatch(payload)
	if m == nil {
		return ""
	}
	return truncAttr(strings.TrimRight(m[1], " \t"))
}

// AttrColor returns the color to display an attribute value (nil if none)
func AttrColor(id AttrID, value string) *theme.Color {
	if !setting.Enabled(setting.CLColorAttr) {
		return nil
	}
	if a := attrGet(id); a.color != nil {
		return a.color(value)
	}
	return nil
}

func attrColorMethod(value string) *theme.Color {
	switch MethodFromString(value) {
	case MethodInvite:
		return &theme.Color{Pair: theme.RedOnDef, Bold: true}
	case MethodNotify, MethodOptions:
		return &theme.Color{Pair: theme.YellowOnDef}
	case MethodRegister:
		return &theme.Color{Pair: theme.MagentaOnDef}
	case MethodSubscribe:
		return &theme.Color{Pair: theme.BlueOnDef}
	case MethodKDMQ:
		return &theme.Color{Pair: theme.CyanOnDef, Bold: true}
	}
	return nil
}

func attrColorState(value string) *theme.Color {
	switch value {
	case StateString(CallStateCallSetup):
		return &theme.Color{Pair: theme.YellowOnDef}
	case StateString(CallStateInCall):
		return &theme.Color{Pair: theme.BlueOnDef}
	case StateString(CallStateCompleted):
		return &theme.Color{Pair: theme.GreenOnDef}
	case StateString(CallStateCancelled), StateString(CallStateRejected):
		return &theme.Color{Pair: theme.RedOnDef}
	case StateString(CallStateBusy):
		return &theme.Color{Pair: theme.MagentaOnDef}
	case StateString(CallStateDiverted):
		return &theme.Color{Pair: theme.CyanOnDef}
	}
	return nil
}
