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
	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

const rawPadStep = 500

// callRawUI shows the raw payload of all messages of a group (ui_call_raw.c)
type callRawUI struct {
	uiBase
	pad     *Window
	padline int
	scroll  int
	group   *sip.CallGroup
	msg     *sip.Msg
	last    *sip.Msg
}

func (u *callRawUI) create() {
	u.panelCreate(Lines(), Cols())
	u.pad = NewWin(rawPadStep, Cols(), 0, 0)
	u.padline, u.scroll = 0, 0
	u.group, u.msg, u.last = nil, nil, nil
}

func (u *callRawUI) destroy() {
	u.pad = nil
	u.group, u.msg, u.last = nil, nil, nil
}

func (u *callRawUI) redraw() bool { return u.group.HasChanged() }

func (u *callRawUI) resize() {
	u.resizeFull()
	u.reset()
}

func (u *callRawUI) draw() error {
	if u.group != nil {
		for msg := u.group.NextMsg(u.last); msg != nil; msg = u.group.NextMsg(u.last) {
			if hiddenRetrans(msg) {
				u.last = msg
				continue
			}
			u.printMsg(msg)
		}
	} else if u.msg != nil {
		u.setMsg(u.msg)
	}
	u.win.Erase()
	CopyWin(u.pad, u.win, u.scroll, 0, 0, 0, u.height-1, u.width-1)
	return nil
}

func (u *callRawUI) printMsg(msg *sip.Msg) {
	height, width := u.pad.MaxYX()
	lines, column := 0, 0
	for _, c := range msg.Packet.Payload {
		if column == width || c == '\n' {
			lines++
			column = 0
			continue
		}
		column++
	}
	if u.padline+lines+2 > height {
		pad := NewWin(u.padline+lines+2+rawPadStep, Cols(), 0, 0)
		CopyWin(u.pad, pad, 0, 0, 0, 0, height-1, width-1)
		u.pad = pad
	}
	color := theme.Pair(0)
	switch {
	case setting.HasValue(setting.ColorMode, "request"):
		if msg.IsRequest() {
			color = theme.RedOnDef
		} else {
			color = theme.GreenOnDef
		}
	case u.group != nil && setting.HasValue(setting.ColorMode, "callid"):
		color = theme.Pair(u.group.CallColor(msg.Call))
	case setting.HasValue(setting.ColorMode, "cseq"):
		color = theme.Pair(msg.CSeq%7 + 1)
	}
	u.pad.AttrSet(ColorPair(color) | ABold)
	u.pad.MvPrint(u.padline, 0, msg.Header())
	u.padline++
	u.pad.AttrSet(ColorPair(color))
	u.padline += drawMessagePos(u.pad, msg, u.padline)
	u.pad.AttrSet(ANormal)
	u.padline++
	u.last = msg
}

// reset rebuilds the pad contents (after syntax/color/alias change)
func (u *callRawUI) reset() {
	u.pad = NewWin(rawPadStep, Cols(), 0, 0)
	u.last = nil
	if u.group != nil {
		u.setGroup(u.group)
	} else {
		u.setMsg(u.msg)
	}
}

func (u *callRawUI) handleKey(key int) int {
	steps := setting.IntValue(setting.CRScrollStep)
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionDown:
			u.scroll++
		case keys.ActionUp:
			u.scroll--
		case keys.ActionHNPage:
			u.scroll += steps / 2
		case keys.ActionNPage:
			u.scroll += steps
		case keys.ActionHPPage:
			u.scroll -= steps / 2
		case keys.ActionPPage:
			u.scroll -= steps
		case keys.ActionBegin:
			u.scroll = 0
		case keys.ActionEnd:
			u.scroll = u.padline
		case keys.ActionSave:
			if capture.SourcesCount() > 1 {
				dialogRun("Saving is not possible when multiple input sources are specified.")
				break
			}
			if u.group != nil {
				createPanel(panelSave).(*saveUI).setGroup(u.group)
			} else if u.msg != nil {
				s := createPanel(panelSave).(*saveUI)
				g := sip.NewCallGroup()
				g.Add(u.msg.Call)
				s.setGroup(g)
				s.setMsg(u.msg)
			}
		case keys.ActionToggleSyntax, keys.ActionCycleColor:
			defaultHandleKey(u, key)
			u.reset()
		case keys.ActionClearCalls, keys.ActionClearCallsSoft:
			return keyPropagated
		case keys.ActionShowAlias:
			setting.Toggle(setting.DisplayAlias)
			u.reset()
		default:
			continue
		}
		break
	}
	if u.scroll < 0 || u.padline < Lines() {
		u.scroll = 0
	} else if u.scroll+Lines()/2 > u.padline {
		u.scroll = u.padline - Lines()/2
	}
	if action == keys.ERR {
		return keyNotHandled
	}
	return keyHandled
}

func (u *callRawUI) handleMouse(key int) int { return keyNotHandled }

func (u *callRawUI) help() {}

// setGroup shows all messages of a group
func (u *callRawUI) setGroup(group *sip.CallGroup) {
	if group == nil {
		return
	}
	u.group = group
	u.msg = nil
	u.last = nil
	u.padline = 0
	if u.pad != nil {
		u.pad.Erase()
	}
}

// setMsg shows a single message
func (u *callRawUI) setMsg(msg *sip.Msg) {
	if msg == nil || u.pad == nil {
		return
	}
	u.group = nil
	u.msg = msg
	u.padline = 0
	u.pad.Erase()
	u.printMsg(msg)
}
