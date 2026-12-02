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
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

// statsUI shows capture statistics (ui_stats.c)
type statsUI struct {
	uiBase
}

func (u *statsUI) create()                 { u.panelCreate(25, 60) }
func (u *statsUI) destroy()                {}
func (u *statsUI) redraw() bool            { return false }
func (u *statsUI) resize()                 { u.recenter() }
func (u *statsUI) help()                   {}
func (u *statsUI) handleMouse(key int) int { return keyNotHandled }

// handleKey: any key that is not a global action closes the panel
func (u *statsUI) handleKey(key int) int {
	if keys.FindAction(key, -1) == keys.ERR {
		uiDestroy(u)
		return keyHandled
	}
	return keyNotHandled
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) * 100 / float64(total)
}

func (u *statsUI) draw() error {
	win := u.win
	win.Erase()
	win.MvPrint(1, u.width/2-9, "Stats Information")
	win.AttrSet(ColorPair(theme.BlueOnDef))
	titleFootBox(win)
	win.HLine(10, 1, ACSHLine, u.width-1)
	win.MvAddCh(10, 0, ACSLTee)
	win.MvAddCh(10, u.width-1, ACSRTee)
	win.MvPrint(u.height-2, u.width/2-9, "Press ESC to leave")
	win.AttrSet(ANormal)

	calls := sip.Calls()
	dtotal := len(calls)
	if dtotal == 0 {
		win.MvPrint(3, 3, "No information to display")
		return nil
	}
	dcalls, mtotal := 0, 0
	states := map[int]int{}
	methods := map[int]int{}
	var resp [9]int
	for _, c := range calls {
		if c.State != 0 {
			dcalls++
			states[c.State]++
		}
		for _, m := range c.Msgs {
			mtotal++
			if m.ReqResp < 100 {
				methods[m.ReqResp]++
			} else if m.ReqResp/100 <= 8 {
				resp[m.ReqResp/100]++
			} else {
				resp[8]++
			}
		}
	}
	win.MvPrintf(3, 3, "Dialogs: %d", dtotal)
	win.MvPrintf(4, 3, "Calls: %d (%.1f%%)", dcalls, pct(dcalls, dtotal))
	win.MvPrintf(5, 3, "Messages: %d", mtotal)
	if dcalls > 0 {
		st := []struct {
			label string
			state int
		}{
			{"COMPLETED:  ", sip.CallStateCompleted},
			{"CANCELLED:  ", sip.CallStateCancelled},
			{"IN CALL:    ", sip.CallStateInCall},
			{"REJECTED:   ", sip.CallStateRejected},
			{"BUSY:       ", sip.CallStateBusy},
			{"DIVERTED:   ", sip.CallStateDiverted},
			{"CALL SETUP: ", sip.CallStateCallSetup},
		}
		for i, s := range st {
			win.MvPrintf(3+i, 33, "%s%d (%.1f%%)", s.label, states[s.state], pct(states[s.state], dcalls))
		}
	}
	ms := []struct {
		label  string
		method int
	}{
		{"INVITE:    ", sip.MethodInvite},
		{"REGISTER:  ", sip.MethodRegister},
		{"SUBSCRIBE: ", sip.MethodSubscribe},
		{"UPDATE:    ", sip.MethodUpdate},
		{"NOTIFY:    ", sip.MethodNotify},
		{"OPTIONS:   ", sip.MethodOptions},
		{"PUBLISH:   ", sip.MethodPublish},
		{"MESSAGE:   ", sip.MethodMessage},
		{"INFO:      ", sip.MethodInfo},
		{"BYE:       ", sip.MethodBye},
		{"CANCEL:    ", sip.MethodCancel},
	}
	for i, m := range ms {
		win.MvPrintf(11+i, 3, "%s%d (%.1f%%)", m.label, methods[m.method], pct(methods[m.method], mtotal))
	}
	for i := 1; i <= 8; i++ {
		win.MvPrintf(10+i, 33, "%dXX: %d (%.1f%%)", i, resp[i], pct(resp[i], mtotal))
	}
	return nil
}
