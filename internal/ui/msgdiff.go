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
	"strings"

	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

// msgDiffUI compares two SIP messages side by side (ui_msg_diff.c)
type msgDiffUI struct {
	uiBase
	oneWin, twoWin *Window
	one, two       *sip.Msg
}

func (u *msgDiffUI) create() {
	u.panelCreate(Lines(), Cols())
	u.layout()
}

func (u *msgDiffUI) layout() {
	hwidth := u.width/2 - 1
	u.oneWin = u.win.DerWin(u.height-2, hwidth, 1, 0)
	u.twoWin = u.win.DerWin(u.height-2, hwidth, 1, hwidth+1)
}

func (u *msgDiffUI) destroy() { u.one, u.two = nil, nil }

func (u *msgDiffUI) redraw() bool { return false }

func (u *msgDiffUI) resize() {
	u.resizeFull()
	u.layout()
}

func (u *msgDiffUI) draw() error {
	if u.one == nil || u.two == nil {
		return nil
	}
	u.win.Erase()
	u.win.VLine(0, u.width/2-1, ACSVLine, u.height)
	u.setTitle("sipgrep - SIP messages flow viewer")
	p1, p2 := u.one.Payload(), u.two.Payload()
	drawDiffMessage(u.oneWin, u.one, diffHighlight(p1, p2))
	drawDiffMessage(u.twoWin, u.two, diffHighlight(p2, p1))
	u.drawBindings([]string{
		keyStr(keys.ActionPrevScreen), "Calls Flow",
		keyStr(keys.ActionShowHelp), "Help",
	})
	return nil
}

// diffHighlight marks the bytes of lines of payload1 not found in payload2
func diffHighlight(payload1, payload2 string) []bool {
	hl := make([]bool, len(payload1))
	start := 0
	for i := 0; i < len(payload1); i++ {
		if payload1[i] == '\n' {
			if !strings.Contains(payload2, payload1[start:i+1]) {
				for j := start; j <= i; j++ {
					hl[j] = true
				}
			}
			start = i + 1
		}
	}
	return hl
}

func drawDiffMessage(win *Window, msg *sip.Msg, hl []bool) {
	payload := msg.Payload()
	win.Erase()
	height, width := win.MaxYX()
	win.AttrSet(ABold)
	win.MvPrint(0, 0, msg.Header())
	win.AttrSet(ANormal)
	line, column := 2, 0
	utf8ok := setting.Enabled(setting.CRUTF8)
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		if c == '\r' {
			continue
		}
		if c == '\n' {
			line++
			column = 0
			continue
		}
		if column == width {
			line++
			column = 0
		}
		if line == height {
			break
		}
		if hl[i] {
			win.AttrSet(ColorPair(theme.YellowOnDef))
		} else {
			win.AttrSet(ANormal)
		}
		if r, size, w := printableRune(payload[i:], utf8ok); c >= 0x80 && size > 1 {
			i += size - 1
			if w == 0 {
				continue
			}
			if column+w > width {
				line++
				column = 0
				if line == height {
					break
				}
			}
			win.MvAddCh(line, column, r)
			column += w
			continue
		}
		if c < 0x20 || c >= 0x7f {
			c = '.'
		}
		win.MvAddCh(line, column, rune(c))
		column++
	}
	win.AttrSet(ANormal)
}

func (u *msgDiffUI) handleKey(key int) int   { return keyNotHandled }
func (u *msgDiffUI) handleMouse(key int) int { return keyNotHandled }
func (u *msgDiffUI) help()                   {}

func (u *msgDiffUI) setMsgs(one, two *sip.Msg) {
	u.one, u.two = one, two
}
