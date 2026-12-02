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

package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

const methodMaxLen = 80

type arrowType int

const (
	arrowSIP arrowType = iota
	arrowRTP
	arrowRTCP
	arrowEvent
)

type arrowDir int

const (
	arrowRight arrowDir = iota
	arrowLeft
	arrowSpiral
)

type flowArrow struct {
	typ       arrowType
	dir       arrowDir
	line      int
	height    int
	msg       *sip.Msg
	stream    *sip.Stream
	event     *sip.Event
	scolumn   *flowColumn
	dcolumn   *flowColumn
	rtpCount  uint32
	rtpIndPos int
}

func (a *flowArrow) item() interface{} {
	switch a.typ {
	case arrowSIP:
		return a.msg
	case arrowEvent:
		return a.event
	default:
		return a.stream
	}
}

func (a *flowArrow) time() time.Time {
	if a == nil {
		return time.Time{}
	}
	switch a.typ {
	case arrowSIP:
		return a.msg.Packet.Time()
	case arrowRTP:
		return a.stream.Time
	case arrowEvent:
		return a.event.Time
	}
	return time.Time{}
}

// message returns the SIP message related to the arrow
func (a *flowArrow) message() *sip.Msg {
	if a == nil {
		return nil
	}
	switch a.typ {
	case arrowSIP:
		return a.msg
	case arrowRTP:
		if a.stream.Media != nil {
			return a.stream.Media.Msg
		}
	case arrowEvent:
		if a.event.Stream != nil && a.event.Stream.Media != nil {
			return a.event.Stream.Media.Msg
		}
	}
	return nil
}

type flowColumn struct {
	callids []string
	addr    packet.Address
	alias   string
	ipalias string // alias of the IP address (without port)
	colpos  int
}

func (c *flowColumn) hasCallID(callid string) bool {
	for _, id := range c.callids {
		if id == callid {
			return true
		}
	}
	return false
}

// callFlowUI is the call flow panel (ui_call_flow.c)
type callFlowUI struct {
	uiBase
	flowWin    *Window
	rawWin     *Window
	scroll     scrollbar
	group      *sip.CallGroup
	columns    []*flowColumn
	arrows     []*flowArrow
	firstArrow int
	curArrow   int
	selected   int
	maxcallids int
	arrowtime  bool
	// horizontal scroll: index of the first displayed column
	hoffset int
	// visible columns in the last drawn frame
	visCols int
	// keep current arrow columns visible on next draw
	follow bool
	// canvas and head are offscreen windows wide enough for all the
	// columns; the visible part is copied to flowWin and the header
	canvas, head *Window
	reinvite     map[*sip.Msg]bool
}

func (u *callFlowUI) create() {
	u.panelCreate(Lines(), Cols())
	u.arrowtime = true
	u.flowWin = u.win.DerWin(u.height-6, u.width-2, 4, 0)
	u.scroll = scrollbar{win: u.flowWin, dockLeft: true}
	u.columns = nil
	u.arrows = nil
	u.rawWin = nil
	u.firstArrow, u.curArrow, u.selected = 0, -1, -1
}

func (u *callFlowUI) destroy() {
	u.columns = nil
	u.arrows = nil
	u.rawWin = nil
	u.group = nil
}

// redraw: the call flow is always redrawn (RTP arrows are animated)
func (u *callFlowUI) redraw() bool { return true }

func (u *callFlowUI) resize() {
	u.resizeFull()
	u.flowWin = u.win.DerWin(u.height-6, u.width-2, 4, 0)
	u.scroll.win = u.flowWin
}

func (u *callFlowUI) draw() error {
	if u.group == nil {
		return nil
	}
	if Lines() != u.height || Cols() != u.width {
		u.resize()
	}
	u.win.Erase()
	var title string
	if u.group.CallID != "" {
		title = fmt.Sprintf("Extended Call flow for %s", truncate(u.group.CallID, 125))
	} else if u.group.Count() == 1 {
		title = fmt.Sprintf("Call flow for %s", truncate(u.group.Calls[0].CallID, 125))
	} else {
		title = fmt.Sprintf("Call flow for %d dialogs", u.group.Count())
	}
	switch {
	case setting.HasValue(setting.ColorMode, "request"):
		title += " (Color by Request/Response)"
	case setting.HasValue(setting.ColorMode, "callid"):
		title += " (Color by Call-Id)"
	case setting.HasValue(setting.ColorMode, "cseq"):
		title += " (Color by CSeq)"
	}
	u.setTitle(title)
	u.drawFooter()
	u.buildColumns()
	cw := 30*len(u.columns) + 60
	if cw < u.flowWin.Width() {
		cw = u.flowWin.Width()
	}
	u.canvas = NewWin(u.flowWin.Height(), cw, 0, 0)
	u.canvas.bkgd = u.flowWin.bkgd
	u.canvas.Erase()
	u.head = NewWin(2, cw, 0, 0)
	u.head.bkgd = u.win.bkgd
	u.head.Erase()
	u.drawColumns()
	u.drawArrows()
	u.updateHScroll()
	u.blitFlow()
	u.drawPreview()
	u.drawHScrollHints()

	u.scroll.max, u.scroll.pos = 0, 0
	for i, a := range u.arrows {
		if i == u.firstArrow {
			u.scroll.pos = u.scroll.max
		}
		u.scroll.max += u.arrowHeight(a)
	}
	u.scroll.draw()
	return nil
}

func (u *callFlowUI) drawFooter() {
	u.drawBindings([]string{
		keyStr(keys.ActionPrevScreen), "Calls List",
		keyStr(keys.ActionConfirm), "Raw",
		keyStr(keys.ActionSelect), "Compare",
		keyStr(keys.ActionShowHelp), "Help",
		keyStr(keys.ActionSDPInfo), "SDP",
		keyStr(keys.ActionToggleMedia), "RTP",
		keyStr(keys.ActionShowFlowEx), "Extended",
		keyStr(keys.ActionCompress), "Compressed",
		keyStr(keys.ActionShowRaw), "Raw",
		keyStr(keys.ActionCycleColor), "Colour by",
		keyStr(keys.ActionIncreaseRaw), "Increase Raw",
	})
}

// buildColumns adds the columns of all the messages and streams of the group
func (u *callFlowUI) buildColumns() {
	if u.group.CallID != "" {
		u.maxcallids = u.group.Count()
	} else {
		u.maxcallids = 2
	}
	for msg := u.group.NextMsg(nil); msg != nil; msg = u.group.NextMsg(msg) {
		u.columnAdd(msg.Call.CallID, msg.Packet.Src)
		u.columnAdd(msg.Call.CallID, msg.Packet.Dst)
	}
	if !setting.Disabled(setting.CFMedia) {
		for _, call := range u.group.Calls {
			for _, stream := range call.Streams {
				if stream.Type == packet.RTP && stream.Count() > 0 {
					u.columnAdd("", packet.Address{IP: stream.Src.IP})
					u.columnAdd("", packet.Address{IP: stream.Dst.IP})
				}
			}
		}
	}
}

// drawColumns draws the column lines and headers into the offscreen canvas
func (u *callFlowUI) drawColumns() {
	win := u.head
	for _, col := range u.columns {
		u.canvas.VLine(0, 20+30*col.colpos, ACSVLine, u.height-6)
		win.HLine(1, 10+30*col.colpos, ACSHLine, 20)
		win.MvAddCh(1, 20+30*col.colpos, ACSTTee)
		if setting.Enabled(setting.CFLocalHighlight) && isLocalAddress(col.addr) {
			win.AttrOn(ABold)
		}
		var coltext string
		if setting.Enabled(setting.CFSplitCallID) || col.addr.Port == 0 {
			coltext = col.alias
		} else if setting.Enabled(setting.DisplayAlias) ||
			(setting.Enabled(setting.CFMergeAlias) && col.ipalias != col.addr.IP) {
			if len(col.alias) > 15 {
				coltext = fmt.Sprintf("..%s:%d", col.alias[len(col.alias)-13:], col.addr.Port)
			} else {
				coltext = fmt.Sprintf("%s:%d", col.alias, col.addr.Port)
			}
		} else {
			if len(col.addr.IP) > 15 {
				coltext = fmt.Sprintf("..%s:%d", col.addr.IP[len(col.addr.IP)-13:], col.addr.Port)
			} else {
				coltext = fmt.Sprintf("%s:%d", col.addr.IP, col.addr.Port)
			}
		}
		x := 10 + 30*col.colpos
		if len(coltext) <= 22 {
			x += (22 - len(coltext)) / 2
		}
		win.MvPrint(0, x, coltext)
		win.AttrOff(ABold)
	}
}

// flowVisibleWidth returns the width of the flow not covered by the preview
func (u *callFlowUI) flowVisibleWidth() int {
	if !setting.Disabled(setting.CFForceRaw) && u.rawWin != nil && u.arrowAt(u.curArrow) != nil {
		return u.width - u.rawWin.Width() - 2
	}
	return u.flowWin.Width()
}

// updateHScroll clamps the horizontal scroll and, after the current arrow
// changed, scrolls so that both of its columns are visible
func (u *callFlowUI) updateHScroll() {
	u.visCols = (u.flowVisibleWidth()-21)/30 + 1
	if u.visCols < 1 {
		u.visCols = 1
	}
	if u.follow {
		u.follow = false
		if a := u.arrowAt(u.curArrow); a != nil && a.scolumn != nil && a.dcolumn != nil {
			lo, hi := a.scolumn.colpos, a.dcolumn.colpos
			if lo > hi {
				lo, hi = hi, lo
			}
			if lo < u.hoffset || hi-lo+1 > u.visCols {
				u.hoffset = lo
			} else if hi >= u.hoffset+u.visCols {
				u.hoffset = hi - u.visCols + 1
			}
		}
	}
	if u.hoffset > len(u.columns)-1 {
		u.hoffset = len(u.columns) - 1
	}
	if u.hoffset < 0 {
		u.hoffset = 0
	}
}

// blitFlow copies the visible part of the canvas to the flow window. The
// left gutter (arrow times) is never scrolled.
func (u *callFlowUI) blitFlow() {
	off := 30 * u.hoffset
	fw := u.flowWin
	for y := 0; y < fw.Height(); y++ {
		for x := 0; x < fw.Width(); x++ {
			sx := x
			if off > 0 && x >= 18 {
				sx += off
			}
			c := u.canvas.get(y, sx)
			fw.set(y, x, c.r, c.a)
		}
	}
	for y := 0; y < 2; y++ {
		for x := 0; x < u.width; x++ {
			c := u.head.get(y, x+off)
			u.win.set(2+y, x, c.r, c.a)
		}
	}
}

// drawHScrollHints shows markers when there are hidden columns
func (u *callFlowUI) drawHScrollHints() {
	visW := u.flowVisibleWidth()
	u.win.AttrOn(ColorPair(theme.CyanOnDef) | ABold)
	if u.hoffset > 0 {
		u.win.MvPrint(3, 1, "<<")
	}
	if n := len(u.columns); n > 0 && 20+30*(n-1-u.hoffset) >= visW-1 {
		u.win.MvPrint(3, visW-3, ">>")
	}
	u.win.AttrOff(ColorPair(theme.CyanOnDef) | ABold)
}

// arrowFind returns the arrow of a given item (message, stream, event)
func (u *callFlowUI) arrowFind(item interface{}) *flowArrow {
	if item == nil {
		return nil
	}
	for _, a := range u.arrows {
		if a.item() == item {
			return a
		}
	}
	return nil
}

// arrowAdd inserts an arrow keeping the list sorted by time
func (u *callFlowUI) arrowAdd(a *flowArrow) {
	ts := a.time()
	i := len(u.arrows)
	for i > 0 && sip.TimeIsOlder(u.arrows[i-1].time(), ts) {
		i--
	}
	u.arrows = append(u.arrows, nil)
	copy(u.arrows[i+1:], u.arrows[i:])
	u.arrows[i] = a
}

func (u *callFlowUI) drawArrows() {
	for msg := u.group.NextMsg(nil); msg != nil; msg = u.group.NextMsg(msg) {
		if u.arrowFind(msg) == nil {
			u.arrowAdd(&flowArrow{typ: arrowSIP, msg: msg})
		}
	}
	for stream := u.group.NextStream(nil); stream != nil; stream = u.group.NextStream(stream) {
		if stream.TelephoneEvent && setting.Enabled(setting.TelephoneEvent) {
			for _, ev := range stream.Events {
				if u.arrowFind(ev) == nil {
					u.arrowAdd(&flowArrow{typ: arrowEvent, event: ev, stream: stream})
				}
			}
		} else if u.arrowFind(stream) == nil {
			u.arrowAdd(&flowArrow{typ: arrowRTP, stream: stream})
		}
	}
	if u.curArrow == -1 && len(u.arrows) > 0 {
		u.curArrow, u.firstArrow = 0, 0
	}
	cline := 0
	for i := u.nextArrow(u.firstArrow - 1); i >= 0; i = u.nextArrow(i) {
		if cline >= u.flowWin.Height() {
			break
		}
		cline += u.drawArrow(u.arrows[i], cline)
	}
}

// nextArrow returns the index of the next displayed arrow after i (or -1)
func (u *callFlowUI) nextArrow(i int) int {
	for i++; i < len(u.arrows); i++ {
		if i >= 0 && u.arrowFilter(u.arrows[i]) {
			return i
		}
	}
	return -1
}

// prevArrow returns the index of the previous displayed arrow before i
func (u *callFlowUI) prevArrow(i int) int {
	if i > len(u.arrows) {
		i = len(u.arrows)
	}
	for i--; i >= 0; i-- {
		if u.arrowFilter(u.arrows[i]) {
			return i
		}
	}
	return -1
}

// hiddenRetrans reports if msg is a retransmission over a reliable
// transport that should not be displayed. SIP over TCP is never
// retransmitted by the endpoints, so these are TCP level retransmissions
// or duplicated captures (sngrep #102).
func hiddenRetrans(msg *sip.Msg) bool {
	if msg == nil || msg.Retrans == nil || !setting.Enabled(setting.CFHideTCPRetrans) {
		return false
	}
	switch msg.Packet.Type {
	case packet.SIPTCP, packet.SIPTLS, packet.SIPWS, packet.SIPWSS:
		return true
	}
	return false
}

func (u *callFlowUI) arrowFilter(a *flowArrow) bool {
	if a.typ == arrowSIP && hiddenRetrans(a.msg) {
		return false
	}
	if a.typ == arrowSIP && setting.Disabled(setting.CFOnlyMedia) {
		return true
	}
	if a.typ == arrowRTP || a.typ == arrowEvent {
		if setting.Enabled(setting.CFMedia) {
			return true
		}
		if setting.HasValue(setting.CFMedia, setting.Active) {
			return a.stream.IsActive()
		}
	}
	return false
}

func (u *callFlowUI) arrowHeight(a *flowArrow) int {
	compressed := setting.HasValue(setting.CFSDPInfo, "compressed")
	switch a.typ {
	case arrowSIP:
		if setting.Enabled(setting.CFOnlyMedia) || hiddenRetrans(a.msg) {
			return 0
		}
		if compressed {
			return 1
		}
		if !a.msg.HasSDP() {
			return 2
		}
		if setting.HasValue(setting.CFSDPInfo, "full") {
			return a.msg.MediaCount() + 2
		}
		return 2
	default:
		if compressed {
			return 1
		}
		if setting.Disabled(setting.CFMedia) {
			return 0
		}
		return 2
	}
}

func (u *callFlowUI) arrowAt(i int) *flowArrow {
	if i < 0 || i >= len(u.arrows) {
		return nil
	}
	return u.arrows[i]
}

func (u *callFlowUI) arrowSelected() *flowArrow {
	if u.selected == -1 {
		return nil
	}
	return u.arrowAt(u.selected)
}

func (u *callFlowUI) drawArrow(a *flowArrow, line int) int {
	switch a.typ {
	case arrowSIP:
		return u.drawMessage(a, line)
	default:
		return u.drawStream(a, line)
	}
}

func (u *callFlowUI) highlightOn(win *Window) {
	switch {
	case setting.HasValue(setting.CFHighlight, "reverse"):
		win.AttrOn(AReverse)
	case setting.HasValue(setting.CFHighlight, "bold"):
		win.AttrOn(ABold)
	case setting.HasValue(setting.CFHighlight, "reversebold"):
		win.AttrOn(AReverse | ABold)
	}
}

// isReinvite reports if msg is an INVITE sent inside a dialog (the To
// header has a tag), cached by message
func (u *callFlowUI) isReinvite(msg *sip.Msg) bool {
	if msg.ReqResp != sip.MethodInvite {
		return false
	}
	if v, ok := u.reinvite[msg]; ok {
		return v
	}
	v := toHasTag(msg.Payload())
	if u.reinvite == nil {
		u.reinvite = map[*sip.Msg]bool{}
	}
	u.reinvite[msg] = v
	return v
}

// toHasTag reports if the To header of a SIP payload has a tag parameter
func toHasTag(payload string) bool {
	for _, line := range strings.Split(payload, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if !strings.EqualFold(name, "To") && !strings.EqualFold(name, "t") {
			continue
		}
		value := strings.ToLower(line[colon+1:])
		if gt := strings.LastIndexByte(value, '>'); gt >= 0 {
			value = value[gt:]
		}
		for _, param := range strings.Split(value, ";")[1:] {
			if name, _, _ := strings.Cut(param, "="); strings.TrimSpace(name) == "tag" {
				return true
			}
		}
		return false
	}
	return false
}

func (u *callFlowUI) drawMessage(a *flowArrow, cline int) int {
	win := u.canvas
	msg := a.msg
	a.line = cline
	a.height = u.arrowHeight(a)
	if cline > win.Width()+a.height {
		return 0
	}
	aline := cline + 1
	callid := msg.Call.CallID
	src, dst := msg.Packet.Src, msg.Packet.Dst
	msgMethod := msg.Attribute(sip.AttrMethod)
	shortMethod := truncate(msgMethod, 3)
	if setting.Enabled(setting.CFReinvite) && msg.IsRequest() && u.isReinvite(msg) {
		msgMethod, shortMethod = "RE-INVITE", "reINV"
	}
	msgTime := sip.TimeToTime(msg.Time())
	method := truncate(msgMethod, methodMaxLen-1)
	hasSDP := msg.HasSDP()
	if hasSDP && setting.HasValue(setting.CFSDPInfo, "off") {
		method = truncate(msgMethod, methodMaxLen-7) + " (SDP)"
	}
	compressed := setting.HasValue(setting.CFSDPInfo, "compressed")
	if compressed {
		if hasSDP {
			method = truncate(msgMethod, 12) + " (SDP)"
		} else {
			method = truncate(msgMethod, 17)
		}
	}
	if hasSDP && setting.HasValue(setting.CFSDPInfo, "first") {
		m := msg.Medias[0]
		method = fmt.Sprintf("%s (%s:%d)", shortMethod, m.Address.IP, m.Address.Port)
	}
	if hasSDP && setting.HasValue(setting.CFSDPInfo, "full") {
		method = fmt.Sprintf("%s (%s)", shortMethod, msg.Medias[0].Address.IP)
	}
	method = truncate(method, methodMaxLen)
	msglen := len(method)
	if msglen > 24 {
		msglen = 24
	}
	a.scolumn = u.columnGet(callid, src)
	a.dcolumn = u.columnGet(callid, dst)
	if a.scolumn == nil || a.dcolumn == nil {
		return a.height
	}
	var startpos, endpos int
	if a.scolumn == a.dcolumn {
		a.dir = arrowSpiral
		startpos = 19 + 30*a.dcolumn.colpos
		endpos = 20 + 30*a.scolumn.colpos
	} else if a.scolumn.colpos < a.dcolumn.colpos {
		a.dir = arrowRight
		startpos = 20 + 30*a.scolumn.colpos
		endpos = 20 + 30*a.dcolumn.colpos
	} else {
		a.dir = arrowLeft
		startpos = 20 + 30*a.dcolumn.colpos
		endpos = 20 + 30*a.scolumn.colpos
	}
	distance := endpos - startpos
	if distance < 0 {
		distance = -distance
	}
	distance -= 3

	if a == u.arrowAt(u.curArrow) {
		u.highlightOn(win)
	}
	color := theme.Pair(0)
	switch {
	case setting.HasValue(setting.ColorMode, "request"):
		if msg.IsRequest() {
			color = theme.RedOnDef
		} else {
			color = theme.GreenOnDef
		}
	case setting.HasValue(setting.ColorMode, "callid"):
		color = theme.Pair(u.group.CallColor(msg.Call))
	case setting.HasValue(setting.ColorMode, "cseq"):
		color = theme.Pair(msg.CSeq%7 + 1)
	}
	if compressed {
		aline = cline
	}
	win.AttrOn(ColorPair(color))
	if distance > 0 {
		win.MvPrintf(cline, startpos+2, "%*s", distance, "")
	}
	if a.dir == arrowSpiral {
		win.MvPrint(cline, startpos+5, truncate(method, 26))
	} else {
		win.MvPrint(cline, startpos+distance/2-msglen/2+2, truncate(method, 26))
	}
	if hasSDP && setting.HasValue(setting.CFSDPInfo, "full") {
		for _, media := range msg.Medias {
			mediastr := fmt.Sprintf("%s %d (%s)", media.Type, media.Address.Port, media.PreferedFormat())
			if a.dir == arrowSpiral {
				win.MvPrint(cline+1, startpos+5, mediastr)
			} else {
				win.MvPrint(cline+1, startpos+distance/2-len(mediastr)/2+2, mediastr)
			}
			cline++
			aline++
		}
	}
	if a.dir != arrowSpiral {
		if a == u.arrowSelected() {
			win.HLine(aline, startpos+2, '=', distance)
		} else {
			win.HLine(aline, startpos+2, ACSHLine, distance)
		}
	}
	switch a.dir {
	case arrowSpiral:
		win.MvAddCh(aline, startpos+2, '<')
		if msg.Retrans != nil {
			win.MvAddCh(aline, startpos+3, '<')
			win.MvAddCh(aline, startpos+4, '<')
		}
		if aline != cline {
			win.MvAddCh(aline, startpos+3, ACSLRCorner)
			win.MvAddCh(aline-1, startpos+3, ACSURCorner)
			win.MvAddCh(aline-1, startpos+2, ACSHLine)
		}
	case arrowRight:
		win.MvAddCh(aline, endpos-2, '>')
		if msg.Retrans != nil {
			win.MvAddCh(aline, endpos-3, '>')
			win.MvAddCh(aline, endpos-4, '>')
		}
	default:
		win.MvAddCh(aline, startpos+2, '<')
		if msg.Retrans != nil {
			win.MvAddCh(aline, startpos+3, '<')
			win.MvAddCh(aline, startpos+4, '<')
		}
	}
	if compressed {
		win.MvPrintf(cline, startpos+distance/2-msglen/2+2, " %s ", truncate(method, 26))
	} else if setting.Enabled(setting.CFSplitCallID) {
		u.drawArrowPorts(win, a, aline, startpos, endpos, distance)
	}
	win.AttrSet(ANormal)

	if u.arrowtime {
		if a == u.arrowSelected() {
			win.AttrOn(ColorPair(theme.CyanOnDef))
		}
		if a == u.arrowAt(u.curArrow) {
			win.AttrOn(ABold)
			win.MvPrint(cline, 2, msgTime)
			win.AttrOff(ABold)
		} else {
			win.MvPrint(cline, 2, msgTime)
		}
		if !compressed {
			delta := ""
			if u.selected == -1 {
				if setting.Enabled(setting.CFDelta) {
					prev := u.group.PrevMsg(msg)
					for prev != nil && hiddenRetrans(prev) {
						prev = u.group.PrevMsg(prev)
					}
					if prev != nil {
						delta = sip.TimeToDelta(prev.Time(), msg.Time())
					}
				}
			} else if a == u.arrowAt(u.curArrow) {
				if sel := u.arrowSelected().message(); sel != nil {
					delta = sip.TimeToDelta(sel.Time(), msg.Time())
				}
			}
			if delta != "" {
				win.AttrOn(ColorPair(theme.CyanOnDef))
				win.MvPrintf(cline-1, 2, "%15s", delta)
			}
		}
	}
	win.AttrSet(ANormal)
	return a.height
}

// drawArrowPorts prints the source and destination ports on a SIP arrow.
// Used when columns are merged by address and the ports are not shown in the
// column header (sngrep #244, #504).
func (u *callFlowUI) drawArrowPorts(win *Window, a *flowArrow, aline, startpos, endpos, distance int) {
	src := fmt.Sprintf(" %d ", a.msg.Packet.Src.Port)
	dst := fmt.Sprintf(" %d ", a.msg.Packet.Dst.Port)
	head := 1
	if a.msg.Retrans != nil {
		head = 3
	}
	switch a.dir {
	case arrowSpiral:
		win.MvPrintf(aline, startpos+5, "%d > %d", a.msg.Packet.Src.Port, a.msg.Packet.Dst.Port)
	case arrowRight:
		if len(src)+len(dst)+head+4 > distance {
			return
		}
		win.MvPrint(aline, startpos+3, src)
		win.MvPrint(aline, endpos-2-head-len(dst), dst)
	case arrowLeft:
		if len(src)+len(dst)+head+4 > distance {
			return
		}
		win.MvPrint(aline, startpos+2+head+1, dst)
		win.MvPrint(aline, endpos-3-len(src), src)
	}
}

// streamColumns finds the source and destination columns of a RTP arrow
func (u *callFlowUI) streamColumns(a *flowArrow, stream *sip.Stream) {
	a.scolumn, a.dcolumn = nil, nil
	if stream.Media == nil || stream.Media.Msg == nil {
		return
	}
	msg := stream.Media.Msg
	call := msg.Call
	if msg.Packet.Src.Equals(stream.Dst) && u.arrowFind(msg) != nil {
		a.dcolumn = u.columnGet(msg.Call.CallID, msg.Packet.Src)
	}
	if a.dcolumn == nil {
		a.dcolumn = u.columnGet("", packet.Address{IP: stream.Dst.IP})
	}
	if m := call.MsgWithMedia(stream.Src); m != nil && m.Packet.Src.Equals(stream.Src) {
		if u.arrowFind(m) != nil {
			a.scolumn = u.columnGet(m.Call.CallID, m.Packet.Src)
		}
	}
	if a.scolumn == nil {
		if msg.Packet.Dst.Equals(stream.Src) && u.arrowFind(msg) != nil {
			a.scolumn = u.columnGet(msg.Call.CallID, msg.Packet.Dst)
		}
	}
	if a.scolumn == nil {
		a.scolumn = u.columnGet("", packet.Address{IP: stream.Src.IP})
	}
}

// drawStream draws a RTP stream or a RFC4733 event arrow
func (u *callFlowUI) drawStream(a *flowArrow, cline int) int {
	win := u.canvas
	stream := a.stream
	a.line = cline
	a.height = u.arrowHeight(a)
	if cline > win.Height()+a.height {
		return 0
	}
	var text string
	var ts time.Time
	if a.typ == arrowEvent {
		ev := a.event
		ts = ev.Time
		switch {
		case ev.Error == sip.TelEventShort:
			text = "TelEvt (pkt too short)"
		case ev.Error == sip.TelEventWrongVersion:
			text = "TelEvt (wrong RTP version)"
		case ev.Error == sip.TelEventUnknown:
			text = "TelEvt (unknown)"
		case ev.End:
			text = fmt.Sprintf("TelEvt DTMF:%c (end)", ev.DTMF)
		default:
			text = fmt.Sprintf("TelEvt DTMF:%c", ev.DTMF)
		}
	} else {
		ts = stream.Time
		text = fmt.Sprintf("RTP (%s) %d", stream.Format(), stream.Count())
	}
	u.streamColumns(a, stream)
	if a.scolumn == nil || a.dcolumn == nil {
		return a.height
	}
	compressed := setting.HasValue(setting.CFSDPInfo, "compressed")
	var startpos, endpos int
	if a.scolumn.colpos < a.dcolumn.colpos {
		a.dir = arrowRight
		startpos = 20 + 30*a.scolumn.colpos
		endpos = 20 + 30*a.dcolumn.colpos
	} else {
		a.dir = arrowLeft
		startpos = 20 + 30*a.dcolumn.colpos
		endpos = 20 + 30*a.scolumn.colpos
	}
	distance := 0
	if startpos != endpos {
		if !compressed {
			startpos += 5
			endpos -= 5
		}
		distance = endpos - startpos
		if distance < 0 {
			distance = -distance
		}
		distance = distance - 4 + 1
	} else {
		startpos -= 2
		endpos += 2
		distance = 1
		if stream.Src.Port < stream.Dst.Port {
			a.dir = arrowRight
		} else {
			a.dir = arrowLeft
		}
	}
	if distance < 1 {
		distance = 1
	}
	if a == u.arrowAt(u.curArrow) {
		u.highlightOn(win)
	}
	active := stream.IsActive()
	win.MvPrintf(cline, startpos+2, "%*s", distance, "")
	win.MvPrint(cline, startpos+distance/2-len(text)/2+2, text)
	if !compressed {
		cline++
	}
	if active {
		win.HLine(cline, startpos+2, '-', distance)
	} else {
		win.HLine(cline, startpos+2, ACSHLine, distance)
	}
	if a.dir == arrowRight {
		if !compressed {
			win.MvPrintf(cline, startpos-4, "%d", stream.Src.Port)
			win.MvPrintf(cline, endpos, "%d", stream.Dst.Port)
		}
		win.MvAddCh(cline, endpos-2, '>')
		if active {
			a.rtpCount = stream.Count()
			a.rtpIndPos = (a.rtpIndPos + 1) % distance
			win.MvAddCh(cline, startpos+a.rtpIndPos+2, '>')
		}
	} else {
		if !compressed {
			win.MvPrintf(cline, endpos, "%d", stream.Src.Port)
			win.MvPrintf(cline, startpos-4, "%d", stream.Dst.Port)
		}
		win.MvAddCh(cline, startpos+2, '<')
		if active {
			a.rtpCount = stream.Count()
			a.rtpIndPos = (a.rtpIndPos + 1) % distance
			win.MvAddCh(cline, endpos-a.rtpIndPos-2, '<')
		}
	}
	if compressed {
		win.MvPrintf(cline, startpos+distance/2-len(text)/2+2, " %s ", text)
	}
	win.AttrOff(ABold | AReverse)
	if u.arrowtime {
		tm := sip.TimeToTime(ts)
		if a == u.arrowAt(u.curArrow) {
			win.AttrOn(ABold)
			win.MvPrint(cline, 2, tm)
			win.AttrOff(ABold)
		} else {
			win.MvPrint(cline, 2, tm)
		}
	}
	return a.height
}

// prepareRaw creates the raw preview window and draws the separator
func (u *callFlowUI) prepareRaw(spiralAdjust bool) *Window {
	minw := setting.IntValue(setting.CFRawMinWidth)
	fixedw := setting.IntValue(setting.CFRawFixedWidth)
	rawWidth := u.width - 30*(len(u.columns)-u.hoffset) - 2
	if spiralAdjust && len(u.columns) > 0 {
		last := u.columns[len(u.columns)-1]
		for _, a := range u.arrows {
			if a.dir == arrowSpiral && a.scolumn == last {
				rawWidth -= 15
				break
			}
		}
	}
	if rawWidth < minw {
		rawWidth = minw
	}
	if fixedw > 0 {
		rawWidth = fixedw
	}
	if rawWidth < 1 {
		rawWidth = 1
	}
	rawHeight := u.height - 3
	if u.rawWin == nil || u.rawWin.Width() != rawWidth || u.rawWin.Height() != rawHeight {
		u.rawWin = NewWin(rawHeight, rawWidth, 0, 0)
	} else {
		u.rawWin.Erase()
	}
	u.win.AttrOn(ColorPair(theme.BlueOnDef))
	u.win.VLine(1, u.width-rawWidth-2, ACSVLine, u.height-2)
	u.win.AttrOff(ColorPair(theme.BlueOnDef))
	return u.rawWin
}

func (u *callFlowUI) copyRaw() {
	rw := u.rawWin.Width()
	CopyWin(u.rawWin, u.win, 0, 0, 1, u.width-rw-1, u.rawWin.Height(), u.width-2)
}

func (u *callFlowUI) drawPreview() {
	if setting.Disabled(setting.CFForceRaw) {
		return
	}
	a := u.arrowAt(u.curArrow)
	if a == nil {
		return
	}
	switch a.typ {
	case arrowSIP:
		raw := u.prepareRaw(true)
		drawMessage(raw, a.msg)
	case arrowEvent:
		raw := u.prepareRaw(false)
		ev := a.event
		raw.MvPrint(0, 0, "============ RFC4733 (telephone-event) Information ============")
		raw.MvPrintf(2, 0, "DTMF: %c", ev.DTMF)
		end := "no"
		if ev.End {
			end = "yes"
		}
		raw.MvPrintf(3, 0, "End: %s", end)
		raw.MvPrintf(4, 0, "Volume: %d", ev.Volume)
		raw.MvPrintf(5, 0, "Duration: %d", ev.Duration)
	default:
		raw := u.prepareRaw(false)
		drawStreamInfo(raw, a.stream)
	}
	u.copyRaw()
}

// drawStreamInfo prints RTP stream analysis and RTCP information
func drawStreamInfo(raw *Window, stream *sip.Stream) {
	stats := &stream.Stats
	expected := stream.ExpectedCount()
	lost := stream.LostCount()
	duration := stream.DurationMs()
	clock := stream.ClockRate()
	format := stream.Format()
	if format == "" {
		format = "unknown"
	}
	var lostpct, oospct float64
	if expected > 0 {
		lostpct = float64(lost) * 100 / float64(expected)
	}
	if stats.Received > 0 {
		oospct = float64(stats.OutOfOrder) * 100 / float64(stats.Received)
	}
	line := 0
	raw.MvPrint(line, 0, "============ RTP Stream Analysis ============")
	line++
	p := func(f string, args ...interface{}) {
		line++
		raw.MvPrintf(line, 0, f, args...)
	}
	p("Source:      %s:%d", stream.Src.IP, stream.Src.Port)
	p("Destination: %s:%d", stream.Dst.IP, stream.Dst.Port)
	p("Codec:       %s", format)
	p("Payload:     %d", stats.PayloadType)
	p("SSRC:        0x%08x", stats.SSRC)
	if clock > 0 {
		p("Clock rate:  %d Hz", clock)
	} else {
		p("Clock rate:  unknown")
	}
	line++
	p("Packets:     %d / %d", stats.Received, expected)
	p("Lost:        %d (%.1f%%)", lost, lostpct)
	p("Out of seq:  %d (%.1f%%)", stats.OutOfOrder, oospct)
	p("Duplicates:  %d", stats.Duplicates)
	p("Timestamp err:%d", stats.WrongTimestamp)
	p("Max Delta:   %.2f ms", stats.MaxDelta)
	p("Mean Delta:  %.2f ms", stats.MeanDelta)
	p("Max Jitter:  %.2f ms", stats.MaxJitter)
	p("Min Jitter:  %.2f ms", stats.MinJitter)
	p("Mean Jitter: %.2f ms", stats.MeanJitter)
	problems := "No"
	if lost > 0 || stats.OutOfOrder > 0 || stats.Duplicates > 0 || stats.WrongTimestamp > 0 {
		problems = "Yes"
	}
	p("Problems:    %s", problems)
	p("Seq range:   %d -> %d", stats.FirstSeq, stats.LastSeq)
	p("RTP ts:      %d -> %d", stats.FirstTS, stats.LastTS)
	p("Excluded:    marker %d, CN %d, event %d", stats.Marker, stats.ComfortNoise, stats.TelephoneEvent)
	p("Duration:    %d.%03d s", duration/1000, duration%1000)
	p("RFC jitter:  %.1f ts units", stats.Jitter)
	if clock > 0 {
		raw.MvPrintf(line, 30, "(%.3f ms)", stats.JitterMs)
	}
	active := "no"
	if stream.IsActive() {
		active = "yes"
	}
	p("Active:      %s", active)
	rtcp := sip.RelatedRTCPStream(stream)
	if rtcp != nil && (rtcp.RTCP.Reported || rtcp.RTCP.SPC > 0 || rtcp.RTCP.FLost > 0 ||
		rtcp.RTCP.FDiscard > 0 || rtcp.RTCP.MOSL > 0 || rtcp.RTCP.MOSC > 0) {
		info := &rtcp.RTCP
		line += 2
		raw.MvPrint(line, 0, "============ RTCP Information ============")
		line++
		p("Sender packets:      %d", info.SPC)
		p("Fraction lost:       %d / 256", info.FLost)
		if info.Reported {
			p("Cumulative lost:     %d", info.Lost)
			p("Highest sequence:    %d", info.HSeq)
			p("RTCP jitter:         %d", info.Jitter)
		}
		p("Fraction discarded:  %d / 256", info.FDiscard)
		if info.MOSL > 0 || info.MOSC > 0 {
			p("MOS Listening:       %.1f", float64(info.MOSL)/10)
			p("MOS Conversational:  %.1f", float64(info.MOSC)/10)
		}
	} else {
		line += 2
		raw.MvPrint(line, 0, "No RTCP information available for this stream")
	}
}

func (u *callFlowUI) handleMouse(key int) int {
	y, _, ok := mousePos(u.flowWin)
	if !ok {
		return keyHandled
	}
	line := 0
	for i := u.nextArrow(u.firstArrow - 1); i >= 0; i = u.nextArrow(i) {
		line += u.arrowHeight(u.arrows[i])
		if y < line {
			u.move(i)
			if lastMouse.doubleClick {
				return u.handleKey(keys.ActionKey(keys.ActionConfirm))
			}
			break
		}
	}
	return keyHandled
}

func (u *callFlowUI) handleKey(key int) int {
	steps := setting.IntValue(setting.CFScrollStep)
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionLeft, keys.ActionRight:
			if keys.FindAction(key, action) != keys.ERR {
				// key is also bound to another action (h is help)
				continue
			}
			if action == keys.ActionLeft {
				if u.hoffset > 0 {
					u.hoffset--
				}
			} else if u.hoffset < len(u.columns)-1 {
				u.hoffset++
			}
		case keys.ActionDown:
			u.move(u.curArrow + 1)
		case keys.ActionUp:
			u.move(u.curArrow - 1)
		case keys.ActionHNPage:
			u.move(u.curArrow + steps/2)
		case keys.ActionNPage:
			u.move(u.curArrow + steps)
		case keys.ActionHPPage:
			u.move(u.curArrow - steps/2)
		case keys.ActionPPage:
			u.move(u.curArrow - steps)
		case keys.ActionBegin:
			u.move(0)
		case keys.ActionEnd:
			u.move(len(u.arrows))
		case keys.ActionShowFlowEx:
			u.win.Erase()
			if u.group.Count() == 1 {
				call := u.group.Calls[0]
				if related, root, ok := sip.RelatedCalls(call); ok {
					u.group.Del(call)
					for _, c := range related {
						u.group.Add(c)
					}
					u.group.CallID = root.CallID
				}
			} else if u.group.Count() > 0 {
				call := u.group.Calls[0]
				for _, c := range append([]*sip.Call(nil), u.group.Calls...) {
					u.group.Del(c)
				}
				u.group.Add(call)
				u.group.CallID = ""
			}
			u.setGroup(u.group)
		case keys.ActionShowRaw:
			createPanel(panelCallRaw)
			panelPool[panelCallRaw].(*callRawUI).setGroup(u.group)
		case keys.ActionDecreaseRaw:
			if u.rawWin != nil && u.rawWin.Width()-2 > 1 {
				setting.SetIntValue(setting.CFRawFixedWidth, u.rawWin.Width()-2)
			}
		case keys.ActionIncreaseRaw:
			if u.rawWin != nil && u.rawWin.Width()+2 < Cols()-1 {
				setting.SetIntValue(setting.CFRawFixedWidth, u.rawWin.Width()+2)
			}
		case keys.ActionResetRaw:
			setting.SetIntValue(setting.CFRawFixedWidth, -1)
		case keys.ActionOnlySDP:
			u.group.SDPOnly = !u.group.SDPOnly
			if u.group.MsgCount() == 0 {
				u.group.SDPOnly = false
			}
			u.setGroup(u.group)
		case keys.ActionSDPInfo:
			setting.Toggle(setting.CFSDPInfo)
		case keys.ActionOnlyMedia:
			setting.Toggle(setting.CFOnlyMedia)
			u.setGroup(u.group)
		case keys.ActionToggleMedia:
			setting.Toggle(setting.CFMedia)
			u.setGroup(u.group)
		case keys.ActionToggleRaw:
			setting.Toggle(setting.CFForceRaw)
		case keys.ActionCompress:
			setting.Toggle(setting.CFSplitCallID)
			u.setGroup(u.group)
		case keys.ActionSave:
			if capture.SourcesCount() > 1 {
				dialogRun("Saving is not possible when multiple input sources are specified.")
				break
			}
			next := createPanel(panelSave).(*saveUI)
			next.setGroup(u.group)
			next.setMsg(u.arrowAt(u.curArrow).message())
		case keys.ActionToggleTime:
			u.arrowtime = !u.arrowtime
		case keys.ActionSelect:
			if u.selected == -1 {
				u.selected = u.curArrow
			} else if u.selected == u.curArrow {
				u.selected = -1
			} else {
				one := u.arrowSelected().message()
				two := u.arrowAt(u.curArrow).message()
				if one != nil && two != nil {
					next := createPanel(panelMsgDiff).(*msgDiffUI)
					next.setMsgs(one, two)
				}
			}
		case keys.ActionClear:
			u.selected = -1
		case keys.ActionConfirm:
			createPanel(panelCallRaw)
			raw := panelPool[panelCallRaw].(*callRawUI)
			raw.setGroup(u.group)
			raw.setMsg(u.arrowAt(u.curArrow).message())
		case keys.ActionClearCalls, keys.ActionClearCallsSoft:
			return keyPropagated
		default:
			continue
		}
		break
	}
	if action == keys.ERR {
		return keyNotHandled
	}
	return keyHandled
}

func (u *callFlowUI) help() {
	height, width := 30, 65
	helpWindow(height, width, func(w *Window) {
		w.MvPrint(1, 18, "Call Flow Help")
		w.AttrOn(ColorPair(theme.BlueOnDef))
		w.Box()
		for _, y := range []int{2, 7, height - 3} {
			w.HLine(y, 1, ACSHLine, 63)
			w.MvAddCh(y, 0, ACSLTee)
			w.MvAddCh(y, 64, ACSRTee)
		}
		w.MvPrint(height-2, 20, "Press any key to continue")
		w.AttrOn(ColorPair(theme.CyanOnDef))
		w.MvPrint(3, 2, "This window shows the messages from a call and its relative")
		w.MvPrint(4, 2, "ordered by sent or received time.")
		w.MvPrint(5, 2, "This panel is mosly used when capturing at proxy systems that")
		w.MvPrint(6, 2, "manages incoming and outgoing request between calls.")
		w.AttrSet(ANormal)
		lines := []string{
			"Available keys:",
			"Esc/Q       Go back to Call list window",
			"F5/Ctrl-L   Leave screen and clear call list",
			"Enter       Show current message Raw",
			"F1/h        Show this screen",
			"F2/d        Toggle SDP Address:Port info",
			"F3/m        Toggle RTP arrows display",
			"F4/X        Show call-flow with X-CID/X-Call-ID dialog",
			"F5/s        Toggle compressed view (One address <=> one column",
			"R           Show original call messages in raw mode",
			"F7/c        Cycle between available color modes",
			"F8/C        Turn on/off message syntax highlighting",
			"F9/l        Turn on/off resolved addresses",
			"9/0         Increase/Decrease raw preview size",
			"t           Toggle raw preview display",
			"T           Restore raw preview size",
			"D           Only show SDP messages",
			"F6/v        Open Media Inspector (RTP streams)",
			"Left/Right  Scroll columns horizontally",
		}
		for i, l := range lines {
			w.MvPrint(8+i, 2, l)
		}
	})
}

// setGroup sets the group of calls displayed in the flow
func (u *callFlowUI) setGroup(group *sip.CallGroup) {
	u.columns = nil
	u.arrows = nil
	u.group = group
	u.curArrow, u.selected = -1, -1
	u.firstArrow = 0
	u.hoffset = 0
	u.reinvite = nil
}

func (u *callFlowUI) columnAdd(callid string, addr packet.Address) {
	if u.columnGet(callid, addr) != nil {
		return
	}
	for _, col := range u.columns {
		if u.columnAddrEquals(col, addr, true) && col.colpos != 0 && len(col.callids) < u.maxcallids {
			col.callids = append(col.callids, callid)
			return
		}
	}
	col := &flowColumn{callids: []string{callid}, addr: addr, colpos: len(u.columns),
		ipalias: setting.AliasValue(addr.IP)}
	if setting.Enabled(setting.AliasPort) {
		col.alias = setting.AliasValueVsPort(addr.IP, addr.Port)
	} else {
		col.alias = setting.AliasValue(addr.IP)
	}
	u.columns = append(u.columns, col)
}

func (u *callFlowUI) columnGet(callid string, addr packet.Address) *flowColumn {
	matchPort := addr.Port != 0
	var alias string
	if setting.Enabled(setting.AliasPort) && matchPort {
		alias = setting.AliasValueVsPort(addr.IP, addr.Port)
	} else {
		alias = setting.AliasValue(addr.IP)
	}
	for _, col := range u.columns {
		if setting.Enabled(setting.CFSplitCallID) {
			if col.alias == alias {
				return col
			}
		} else if matchPort {
			if u.columnAddrEquals(col, addr, true) && col.hasCallID(callid) {
				return col
			}
		} else if u.columnAddrEquals(col, addr, false) {
			return col
		}
	}
	return nil
}

// columnAddrEquals compares the column address with addr. With
// cf.mergealias, all the IP addresses sharing an alias are the same column
// (sngrep #182, #504) but different ports are still kept apart.
func (u *callFlowUI) columnAddrEquals(col *flowColumn, addr packet.Address, port bool) bool {
	if port && col.addr.Port != addr.Port {
		return false
	}
	if col.addr.IPEquals(addr) {
		return true
	}
	return setting.Enabled(setting.CFMergeAlias) && col.ipalias != col.addr.IP &&
		col.ipalias == setting.AliasValue(addr.IP)
}

// move sets the current arrow, scrolling the flow if required
func (u *callFlowUI) move(index int) {
	if u.curArrow == index {
		return
	}
	flowh := u.flowWin.Height()
	u.follow = true
	if u.curArrow < index {
		for i := u.nextArrow(u.curArrow); i >= 0; i = u.nextArrow(i) {
			u.curArrow = i
			if i >= index {
				break
			}
		}
	} else {
		for i := u.prevArrow(u.curArrow); i >= 0; i = u.prevArrow(i) {
			u.curArrow = i
			if i <= index {
				break
			}
		}
	}
	if u.curArrow <= u.firstArrow {
		u.firstArrow = u.curArrow
		if u.firstArrow < 0 {
			u.firstArrow = 0
		}
		return
	}
	curh := 0
	for i := u.nextArrow(u.firstArrow - 1); i >= 0; {
		curh += u.arrowHeight(u.arrows[i])
		if i == u.curArrow {
			if curh > flowh {
				u.firstArrow++
				curh = 0
				i = u.nextArrow(u.firstArrow - 1)
				continue
			}
			break
		}
		i = u.nextArrow(i)
	}
}
