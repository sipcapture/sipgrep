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
	AttrCount
)

// AttrHeader describes an attribute
type AttrHeader struct {
	ID    AttrID
	Name  string
	Title string
	Desc  string
	Width int
	color func(value string) *theme.Color
}

var attrs = []AttrHeader{
	{AttrCallIndex, "index", "Idx", "Call Index", 4, nil},
	{AttrSIPFrom, "sipfrom", "", "SIP From", 25, nil},
	{AttrSIPFromUser, "sipfromuser", "", "SIP From User", 20, nil},
	{AttrSIPTo, "sipto", "", "SIP To", 25, nil},
	{AttrSIPToUser, "siptouser", "", "SIP To User", 20, nil},
	{AttrSrc, "src", "", "Source", 22, nil},
	{AttrDst, "dst", "", "Destination", 22, nil},
	{AttrCallID, "callid", "", "Call-ID", 50, nil},
	{AttrXCallID, "xcallid", "", "X-Call-ID", 50, nil},
	{AttrDate, "date", "", "Date", 10, nil},
	{AttrTime, "time", "", "Time", 8, nil},
	{AttrMethod, "method", "", "Method", 10, attrColorMethod},
	{AttrTransport, "transport", "Trans", "Transport", 3, nil},
	{AttrMsgCnt, "msgcnt", "Msgs", "Message Count", 5, nil},
	{AttrCallState, "state", "", "Call State", 10, attrColorState},
	{AttrConvDur, "convdur", "ConvDur", "Conversation Duration", 7, nil},
	{AttrTotalDur, "totaldur", "TotalDur", "Total Duration", 8, nil},
	{AttrReasonTxt, "reason", "Reason Text", "Reason Text", 25, nil},
	{AttrWarning, "warning", "Warning", "Warning code", 4, nil},
	{AttrContact, "contact", "", "Contact", 30, nil},
	{AttrCodec, "codec", "Codec", "Negotiated Audio Codec", 18, nil},
}

// AttrDescription returns the attribute description
func AttrDescription(id AttrID) string { return attrs[id].Desc }

// AttrTitle returns the attribute column title
func AttrTitle(id AttrID) string {
	if attrs[id].Title != "" {
		return attrs[id].Title
	}
	return attrs[id].Desc
}

// AttrName returns the attribute name
func AttrName(id AttrID) string { return attrs[id].Name }

// AttrWidth returns the attribute default column width
func AttrWidth(id AttrID) int { return attrs[id].Width }

// AttrFromName returns the attribute id from its name or -1
func AttrFromName(name string) AttrID {
	for _, a := range attrs {
		if strings.EqualFold(name, a.Name) {
			return a.ID
		}
	}
	return -1
}

// AttrColor returns the color to display an attribute value (nil if none)
func AttrColor(id AttrID, value string) *theme.Color {
	if !setting.Enabled(setting.CLColorAttr) {
		return nil
	}
	if attrs[id].color != nil {
		return attrs[id].color(value)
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
