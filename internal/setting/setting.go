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

// Package setting manages sipgrep configurable settings, call list options,
// address aliases and resource (rc) files.
//
// Configuration is read from less to more priority, so the later will
// overwrite the previous:
//
//   - Initialization defaults
//   - /etc/sipgreprc, /usr/local/etc/sipgreprc (also /etc/sngreprc for compatibility)
//   - $HOME/.sipgreprc (or $HOME/.sngreprc if the former does not exist)
//   - $SIPGREPRC (or $SNGREPRC)
package setting

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// MaxSettingLen is the maximum length of a setting value
const MaxSettingLen = 1024

// Format of a setting value
type Format int

const (
	FmtString Format = iota
	FmtNumber
	FmtEnum
)

// Generic setting values
const (
	On     = "on"
	Off    = "off"
	Yes    = "yes"
	No     = "no"
	Active = "active"
)

var (
	enumOnOff      = []string{"on", "off"}
	enumBackground = []string{"dark", "default"}
	enumTheme      = []string{"classic", "modern", "professional", "simple"}
	enumColorMode  = []string{"request", "cseq", "callid"}
	enumHighlight  = []string{"bold", "reverse", "reversebold"}
	enumSDPInfo    = []string{"off", "first", "full", "compressed"}
	enumStorage    = []string{"none", "memory"}
	enumHEPVersion = []string{"2", "3"}
	enumHEPProto   = []string{"udp", "tcp"}
	enumMedia      = []string{"off", "on", "active"}
	enumMode       = []string{"sn", "cli"}
)

// ID identifies a setting
type ID int

// Available setting ids
const (
	Background ID = iota
	Theme
	ColorMode
	Syntax
	SyntaxTag
	SyntaxBranch
	AltKeyHint
	ExitPrompt
	Mouse
	CaptureLimit
	CaptureDevice
	CaptureOutfile
	CaptureBuffer
	CaptureKeyfile
	CaptureTLSServer
	CaptureEEP
	CaptureRTP
	CaptureESP
	CaptureStorage
	CaptureRotate
	CaptureDedup
	SIPNoIncomplete
	SIPHeaderXCID
	SIPCalls
	SavePath
	SavePathEditable
	DisplayAlias
	AliasPort
	CLScrollStep
	CLColorAttr
	CLAutoScroll
	CLSortField
	CLSortOrder
	CFForceRaw
	CFRawMinWidth
	CFRawFixedWidth
	CFSplitCallID
	CFHighlight
	CFScrollStep
	CFLocalHighlight
	CFSDPInfo
	CFMedia
	CFOnlyMedia
	CFDelta
	CRScrollStep
	CRNonASCII
	FilterPayload
	FilterMethods
	FilterCallStates
	TelephoneEvent
	EEPSend
	EEPSendVer
	EEPSendProto
	EEPSendAddr
	EEPSendPort
	EEPSendPass
	EEPSendID
	EEPListen
	EEPListenVer
	EEPListenProto
	EEPListenAddr
	EEPListenPort
	EEPListenPass
	EEPListenUUID
	CaptureKeylog
	CLHeaders
	SIPMaxTransactions
	RTPParse
	RTPPortMatch
	CFReinvite
	CFHideTCPRetrans
	CFMergeAlias
	CRUTF8
	CaptureOutSize
	CaptureOutFiles
	ThemeFg
	ThemeBg
	ThemeBarFg
	ThemeAccent
	ThemeBar
	CaptureUploadCmd
	CaptureMemLimit
	Mode
	MetricsListen
	Count
)

// Setting is a configurable setting entry
type Setting struct {
	ID     ID
	Name   string
	Format Format
	Value  string
	Values []string
}

var mu sync.RWMutex

var settings = []Setting{
	{Background, "background", FmtEnum, "dark", enumBackground},
	{Theme, "theme", FmtEnum, "classic", enumTheme},
	{ColorMode, "colormode", FmtEnum, "request", enumColorMode},
	{Syntax, "syntax", FmtEnum, On, enumOnOff},
	{SyntaxTag, "syntax.tag", FmtEnum, Off, enumOnOff},
	{SyntaxBranch, "syntax.branch", FmtEnum, Off, enumOnOff},
	{AltKeyHint, "hintkeyalt", FmtEnum, Off, enumOnOff},
	{ExitPrompt, "exitprompt", FmtEnum, On, enumOnOff},
	{Mouse, "mouse", FmtEnum, On, enumOnOff},
	{CaptureLimit, "capture.limit", FmtNumber, "20000", nil},
	{CaptureDevice, "capture.device", FmtString, "any", nil},
	{CaptureOutfile, "capture.outfile", FmtString, "", nil},
	{CaptureBuffer, "capture.buffer", FmtNumber, "2", nil},
	{CaptureKeyfile, "capture.keyfile", FmtString, "", nil},
	{CaptureTLSServer, "capture.tlsserver", FmtString, "", nil},
	{CaptureEEP, "capture.eep", FmtEnum, Off, enumOnOff},
	{CaptureRTP, "capture.rtp", FmtEnum, Off, enumOnOff},
	{CaptureESP, "capture.esp", FmtEnum, Off, enumOnOff},
	{CaptureStorage, "capture.storage", FmtEnum, "memory", enumStorage},
	{CaptureRotate, "capture.rotate", FmtEnum, Off, enumOnOff},
	{CaptureDedup, "capture.dedup", FmtEnum, On, enumOnOff},
	{SIPNoIncomplete, "sip.noincomplete", FmtEnum, On, enumOnOff},
	{SIPHeaderXCID, "sip.xcid", FmtString, "X-Call-ID|X-CID", nil},
	{SIPCalls, "sip.calls", FmtEnum, Off, enumOnOff},
	{SavePath, "savepath", FmtString, "", nil},
	{SavePathEditable, "savepatheditable", FmtEnum, On, enumOnOff},
	{DisplayAlias, "displayalias", FmtEnum, Off, enumOnOff},
	{AliasPort, "aliasport", FmtEnum, Off, enumOnOff},
	{CLScrollStep, "cl.scrollstep", FmtNumber, "4", nil},
	{CLColorAttr, "cl.colorattr", FmtEnum, On, enumOnOff},
	{CLAutoScroll, "cl.autoscroll", FmtEnum, Off, enumOnOff},
	{CLSortField, "cl.sortfield", FmtString, "index", nil},
	{CLSortOrder, "cl.sortorder", FmtString, "asc", nil},
	{CFForceRaw, "cf.forceraw", FmtEnum, On, enumOnOff},
	{CFRawMinWidth, "cf.rawminwidth", FmtNumber, "40", nil},
	{CFRawFixedWidth, "cf.rawfixedwidth", FmtNumber, "", nil},
	{CFSplitCallID, "cf.splitcallid", FmtEnum, Off, enumOnOff},
	{CFHighlight, "cf.highlight", FmtEnum, "bold", enumHighlight},
	{CFScrollStep, "cf.scrollstep", FmtNumber, "4", nil},
	{CFLocalHighlight, "cf.localhighlight", FmtEnum, On, enumOnOff},
	{CFSDPInfo, "cf.sdpinfo", FmtEnum, Off, enumSDPInfo},
	{CFMedia, "cf.media", FmtEnum, Off, enumMedia},
	{CFOnlyMedia, "cf.onlymedia", FmtEnum, Off, enumOnOff},
	{CFDelta, "cf.deltatime", FmtEnum, On, enumOnOff},
	{CRScrollStep, "cr.scrollstep", FmtNumber, "10", nil},
	{CRNonASCII, "cr.nonascii", FmtString, ".", nil},
	{FilterPayload, "filter.payload", FmtString, "", nil},
	{FilterMethods, "filter.methods", FmtString, "", nil},
	{FilterCallStates, "filter.callstates", FmtString, "", nil},
	{TelephoneEvent, "telephone_event", FmtEnum, Off, enumOnOff},
	{EEPSend, "eep.send", FmtEnum, Off, enumOnOff},
	{EEPSendVer, "eep.send.version", FmtEnum, "3", enumHEPVersion},
	{EEPSendProto, "eep.send.proto", FmtEnum, "udp", enumHEPProto},
	{EEPSendAddr, "eep.send.address", FmtString, "127.0.0.1", nil},
	{EEPSendPort, "eep.send.port", FmtNumber, "9060", nil},
	{EEPSendPass, "eep.send.pass", FmtString, "", nil},
	{EEPSendID, "eep.send.id", FmtNumber, "2002", nil},
	{EEPListen, "eep.listen", FmtEnum, Off, enumOnOff},
	{EEPListenVer, "eep.listen.version", FmtEnum, "3", enumHEPVersion},
	{EEPListenProto, "eep.listen.proto", FmtEnum, "udp", enumHEPProto},
	{EEPListenAddr, "eep.listen.address", FmtString, "0.0.0.0", nil},
	{EEPListenPort, "eep.listen.port", FmtNumber, "9060", nil},
	{EEPListenPass, "eep.listen.pass", FmtString, "", nil},
	{EEPListenUUID, "eep.listen.uuid", FmtEnum, Off, enumOnOff},
	{CaptureKeylog, "capture.keylog", FmtString, "", nil},
	{CLHeaders, "cl.headers", FmtString, "", nil},
	{SIPMaxTransactions, "sip.maxtransactions", FmtNumber, "0", nil},
	{RTPParse, "rtp.parse", FmtEnum, On, enumOnOff},
	{RTPPortMatch, "rtp.portmatch", FmtEnum, Off, enumOnOff},
	{CFReinvite, "cf.reinvite", FmtEnum, On, enumOnOff},
	{CFHideTCPRetrans, "cf.hidetcpretrans", FmtEnum, On, enumOnOff},
	{CFMergeAlias, "cf.mergealias", FmtEnum, Off, enumOnOff},
	{CRUTF8, "cr.utf8", FmtEnum, On, enumOnOff},
	{CaptureOutSize, "capture.outsize", FmtString, "", nil},
	{CaptureOutFiles, "capture.outfiles", FmtNumber, "0", nil},
	{ThemeFg, "theme.fg", FmtString, "", nil},
	{ThemeBg, "theme.bg", FmtString, "", nil},
	{ThemeBarFg, "theme.barfg", FmtString, "", nil},
	{ThemeAccent, "theme.accent", FmtString, "", nil},
	{ThemeBar, "theme.bar", FmtString, "", nil},
	{CaptureUploadCmd, "capture.uploadcmd", FmtString, "", nil},
	{CaptureMemLimit, "capture.memlimit", FmtString, "", nil},
	{Mode, "mode", FmtEnum, "sn", enumMode},
	{MetricsListen, "metrics.listen", FmtString, "", nil},
}

// ByID returns the setting with the given id (nil if not found)
func ByID(id ID) *Setting {
	if id < 0 || int(id) >= len(settings) {
		return nil
	}
	return &settings[id]
}

// ByName returns the setting with the given name (nil if not found)
func ByName(name string) *Setting {
	for i := range settings {
		if settings[i].Name == name {
			return &settings[i]
		}
	}
	return nil
}

// IDFromName returns setting id for the given name or -1
func IDFromName(name string) ID {
	if s := ByName(name); s != nil {
		return s.ID
	}
	return -1
}

// Name returns the name of a setting
func Name(id ID) string {
	if s := ByID(id); s != nil {
		return s.Name
	}
	return ""
}

// FormatOf returns the format of the setting
func FormatOf(id ID) Format {
	if s := ByID(id); s != nil {
		return s.Format
	}
	return -1
}

// ValidValues returns the valid values of an enum setting
func ValidValues(id ID) []string {
	if s := ByID(id); s != nil {
		return s.Values
	}
	return nil
}

// Value returns the value of a setting ("" when not set)
func Value(id ID) string {
	mu.RLock()
	defer mu.RUnlock()
	if s := ByID(id); s != nil {
		return s.Value
	}
	return ""
}

// IntValue returns the integer value of a setting or -1 when unset
func IntValue(id ID) int {
	v := Value(id)
	if v == "" {
		return -1
	}
	return atoi(v)
}

// atoi mimics C atoi: parse leading integer, 0 on failure
func atoi(s string) int {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && (s[end] == '-' || s[end] == '+' || (s[end] >= '0' && s[end] <= '9')) {
		if end > 0 && (s[end] == '-' || s[end] == '+') {
			break
		}
		end++
	}
	n, _ := strconv.Atoi(s[:end])
	return n
}

// Atoi is exported C-like atoi helper
func Atoi(s string) int { return atoi(s) }

// SetValue sets the value of a setting
func SetValue(id ID, value string) {
	mu.Lock()
	defer mu.Unlock()
	if s := ByID(id); s != nil {
		if len(value) >= MaxSettingLen {
			value = value[:MaxSettingLen-1]
		}
		s.Value = value
	}
}

// SetIntValue sets a numeric setting
func SetIntValue(id ID, value int) {
	SetValue(id, strconv.Itoa(value))
}

// Enabled returns true if setting is "on" or "yes"
func Enabled(id ID) bool {
	return HasValue(id, On) || HasValue(id, Yes)
}

// Disabled returns true if setting is "off" or "no"
func Disabled(id ID) bool {
	return HasValue(id, Off) || HasValue(id, No)
}

// HasValue checks if a setting has the given value
func HasValue(id ID, value string) bool {
	return Value(id) == value
}

// Toggle changes an enum setting to its next value
func Toggle(id ID) {
	s := ByID(id)
	if s == nil || s.Format != FmtEnum {
		return
	}
	SetValue(id, EnumNext(id, Value(id)))
}

// EnumNext returns the next valid value of an enum setting
func EnumNext(id ID, value string) string {
	s := ByID(id)
	if s == nil || s.Format != FmtEnum || len(s.Values) == 0 {
		return ""
	}
	for i, v := range s.Values {
		if v == value {
			if i+1 < len(s.Values) {
				return s.Values[i+1]
			}
			return s.Values[0]
		}
	}
	return s.Values[0]
}

// Dump prints all configuration settings
func Dump() {
	for i := range settings {
		fmt.Printf("SettingId: %d\t SettingName: %-20s Value: %s\n", i, settings[i].Name, Value(ID(i)))
	}
}
