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

	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/theme"
)

const (
	btnSettingsAccept = iota
	btnSettingsSave
	btnSettingsCancel
	btnSettingsCount
)

type settingsEntry struct {
	cat   int
	id    setting.ID
	label string
	field *Field
}

var settingsCategories = []string{"Interface", "Capture", "Call Flow", "EEP/HEP Homer"}

func settingsEntries() []*settingsEntry {
	e := func(cat int, id setting.ID, label string) *settingsEntry {
		return &settingsEntry{cat: cat, id: id, label: label}
	}
	return []*settingsEntry{
		e(0, setting.Background, "Background ................................"),
		e(0, setting.Theme, "Color theme ..............................."),
		e(0, setting.Syntax, "SIP message syntax ........................"),
		e(0, setting.SyntaxTag, "SIP tag syntax ............................"),
		e(0, setting.SyntaxBranch, "SIP branch syntax ........................."),
		e(0, setting.AltKeyHint, "Alternative keybinding hints .............."),
		e(0, setting.ColorMode, "Default message color mode ................"),
		e(0, setting.ExitPrompt, "Always prompt on quit ....................."),
		e(0, setting.CLScrollStep, "Call list steps for PgUp/PgDown ..........."),
		e(0, setting.Mouse, "Mouse support (Shift selects text) ........"),
		e(0, setting.DisplayAlias, "Replace addresses with alias .............."),
		e(1, setting.CaptureLimit, "Max dialogs * ............................."),
		e(1, setting.CaptureDevice, "Capture device * .........................."),
		e(1, setting.SIPNoIncomplete, "Capture full transactions ................."),
		e(1, setting.CaptureDedup, "Drop duplicated packets ..................."),
		e(1, setting.SavePath, "Default Save path ........................."),
		e(2, setting.CFForceRaw, "Show message preview panel ................"),
		e(2, setting.CFHighlight, "Selected message highlight ................"),
		e(2, setting.CFLocalHighlight, "Highlight local addresses ................."),
		e(2, setting.CFSplitCallID, "Merge columns with same address ..........."),
		e(2, setting.CFSDPInfo, "Show SDP information in messages .........."),
		e(2, setting.CFDelta, "Show delta time between messages .........."),
		e(2, setting.CFMedia, "Show RTP media streams ...................."),
		e(2, setting.CFScrollStep, "Call flow steps for PgUp/PgDown ..........."),
		e(3, setting.EEPSend, "Send all captured SIP packets ............."),
		e(3, setting.EEPSendVer, "Send EEP version .........................."),
		e(3, setting.EEPSendProto, "Send EEP protocol ........................."),
		e(3, setting.EEPSendAddr, "Send EEP packet address ..................."),
		e(3, setting.EEPSendPort, "Send EEP packet port ......................"),
		e(3, setting.EEPSendPass, "EEP send password ........................."),
		e(3, setting.EEPSendID, "EEP send capture id ......................."),
		e(3, setting.EEPListen, "Listen for eep packets ...................."),
		e(3, setting.EEPListenVer, "Listen EEP version  ......................."),
		e(3, setting.EEPListenProto, "Listen EEP protocol ......................."),
		e(3, setting.EEPListenAddr, "Listen EEP packet address ................."),
		e(3, setting.EEPListenPort, "Listen EEP packet port ...................."),
		e(3, setting.EEPListenPass, "EEP server password ......................."),
		e(3, setting.EEPListenUUID, "EEP server expects UUID (Asterisk) ........"),
		e(1, setting.RTPParse, "Parse RTP and RTCP ........................"),
		e(1, setting.RTPPortMatch, "Match RTP by port only (NAT/DMZ) .........."),
		e(1, setting.SIPMaxTransactions, "Max transactions per dialog (0 = all) ....."),
		e(2, setting.CFReinvite, "Show in-dialog INVITE as RE-INVITE ........"),
		e(2, setting.CFHideTCPRetrans, "Hide TCP retransmissions .................."),
		e(2, setting.CFMergeAlias, "Merge addresses with same alias ..........."),
		e(0, setting.CRUTF8, "Show UTF-8 characters in messages ........."),
	}
}

// settingsUI is the settings dialog (ui_settings.c)
type settingsUI struct {
	uiBase
	formWin     *Window
	entries     []*settingsEntry
	current     int
	category    int
	buttons     []*Field
	buttonsForm *Form
	buttonsOn   bool
}

func (u *settingsUI) create() {
	u.panelCreate(26, 70)
	u.formWin = u.win.DerWin(u.height-11, u.width-2, 8, 1)
	u.buttons = []*Field{
		NewField(1, 10, u.height-2, 12),
		NewField(1, 10, u.height-2, 29),
		NewField(1, 10, u.height-2, 46),
	}
	u.buttons[btnSettingsAccept].SetValue("[ Accept ]")
	u.buttons[btnSettingsSave].SetValue("[  Save  ]")
	u.buttons[btnSettingsCancel].SetValue("[ Cancel ]")
	u.buttonsForm = NewForm(u.buttons)
	u.buttonsForm.Win = u.win
	u.buttonsForm.Current = -1

	u.entries = settingsEntries()
	line := map[int]int{}
	for _, e := range u.entries {
		row := line[e.cat]
		line[e.cat]++
		switch setting.FormatOf(e.id) {
		case setting.FmtEnum:
			e.field = NewField(1, 12, row, 48)
			e.field.Choices = setting.ValidValues(e.id)
		default:
			e.field = NewField(1, 18, row, 48)
			e.field.Back = AUnderline
		}
		e.field.Page = e.cat
		e.field.SetValue(setting.Value(e.id))
	}
	u.current, u.category = 0, 0
	u.buttonsOn = false
}

func (u *settingsUI) destroy() { HideCursor() }

func (u *settingsUI) redraw() bool { return false }

func (u *settingsUI) resize() { u.recenter() }

func (u *settingsUI) cur() *settingsEntry { return u.entries[u.current] }

func (u *settingsUI) draw() error {
	win := u.win
	win.Erase()
	win.MvPrint(1, u.width/2-5, "Settings")
	win.AttrSet(ColorPair(theme.BlueOnDef))
	titleFootBox(win)
	win.HLine(6, 1, ACSHLine, u.width-1)
	win.MvAddCh(6, 0, ACSLTee)
	win.MvAddCh(6, u.width-1, ACSRTee)
	win.AttrSet(ColorPair(theme.CyanOnDef))
	win.MvPrint(3, 1, " Use arrow keys, PgUp, PgDown and Tab to move around settings.")
	win.MvPrint(4, 1, " Settings with (*) requires restart.")
	win.AttrSet(ANormal)

	colpos := 2
	for i, title := range settingsCategories {
		if i != u.category {
			win.AttrSet(ColorPair(theme.BlueOnDef))
		}
		win.MvPrintf(6, colpos, "[ %s ]", title)
		win.AttrSet(ANormal)
		colpos += len(title) + 5
	}
	for i, e := range u.entries {
		if e.cat != u.category {
			continue
		}
		fl := e.field
		if i == u.current && !u.buttonsOn {
			u.formWin.AttrSet(ABold)
		}
		u.formWin.MvPrint(fl.Row, 3, e.label)
		u.formWin.AttrSet(ANormal)
		fl.Fore = ANormal
		switch fl.Value() {
		case "on":
			fl.Fore = ColorPair(theme.GreenOnDef)
		case "off":
			fl.Fore = ColorPair(theme.RedOnDef)
		}
		fl.Draw(u.formWin)
	}
	for i, b := range u.buttons {
		b.Back = ANormal
		if u.buttonsOn && i == u.buttonsForm.Current {
			b.Back = AReverse
		}
		b.Draw(win)
	}
	if !u.buttonsOn && setting.FormatOf(u.cur().id) != setting.FmtEnum {
		y, x := u.cur().field.CursorPos()
		ShowCursor(u.formWin.y+y, u.formWin.x+x)
	} else {
		HideCursor()
	}
	return nil
}

// moveEntry moves to the next/previous entry of the current category
func (u *settingsUI) moveEntry(delta int) {
	n := len(u.entries)
	i := u.current
	for k := 0; k < n; k++ {
		i = (i + delta + n) % n
		if u.entries[i].cat == u.category {
			u.current = i
			break
		}
	}
	u.cur().field.EndLine()
}

func (u *settingsUI) setCategory(cat int) {
	n := len(settingsCategories)
	u.category = (cat + n) % n
	for i, e := range u.entries {
		if e.cat == u.category {
			u.current = i
			break
		}
	}
	u.cur().field.EndLine()
}

func (u *settingsUI) cycleChoice(delta int) {
	fl := u.cur().field
	if len(fl.Choices) == 0 {
		return
	}
	idx := 0
	for i, c := range fl.Choices {
		if c == fl.Value() {
			idx = i
			break
		}
	}
	n := len(fl.Choices)
	fl.SetValue(fl.Choices[(idx+delta+n)%n])
}

func (u *settingsUI) handleMouse(key int) int {
	y, x, ok := mousePos(u.win)
	if !ok || !lastMouse.click {
		return keyHandled
	}
	if y == 6 {
		colpos := 2
		for i, title := range settingsCategories {
			l := len(title) + 4
			if x >= colpos && x < colpos+l {
				u.buttonsOn = false
				u.setCategory(i)
				return keyHandled
			}
			colpos += l + 1
		}
		return keyHandled
	}
	if y == u.height-2 {
		for i, b := range u.buttons {
			if x >= b.Col && x < b.Col+b.Width {
				u.buttonsOn = true
				u.buttonsForm.Current = i
				return u.handleKey(keys.ActionKey(keys.ActionConfirm))
			}
		}
		return keyHandled
	}
	if fy, fx, ok := mousePos(u.formWin); ok {
		for i, e := range u.entries {
			if e.cat == u.category && e.field.Row == fy {
				u.buttonsOn = false
				u.current = i
				exact := fx >= e.field.Col && fx < e.field.Col+e.field.Width
				if exact && setting.FormatOf(e.id) == setting.FmtEnum {
					return u.handleKey(keys.ActionKey(keys.ActionSelect))
				}
				e.field.EndLine()
				return keyHandled
			}
		}
	}
	return keyHandled
}

func (u *settingsUI) handleKey(key int) int {
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		if !u.buttonsOn {
			e := u.cur()
			fl := e.field
			editable := setting.FormatOf(e.id) != setting.FmtEnum
			number := setting.FormatOf(e.id) == setting.FmtNumber
			switch action {
			case keys.ActionPrintable:
				if !editable || (number && (key < '0' || key > '9')) {
					continue
				}
				fl.Insert(rune(key))
			case keys.ActionUp, keys.ActionHPPage:
				u.moveEntry(-1)
			case keys.ActionDown, keys.ActionHNPage:
				u.moveEntry(1)
			case keys.ActionSelect, keys.ActionRight:
				if editable {
					fl.Right()
				} else {
					u.cycleChoice(1)
				}
			case keys.ActionLeft:
				if editable {
					fl.Left()
				} else {
					u.cycleChoice(-1)
				}
			case keys.ActionNPage:
				u.setCategory(u.category + 1)
			case keys.ActionPPage:
				u.setCategory(u.category - 1)
			case keys.ActionBegin:
				fl.BegLine()
			case keys.ActionEnd:
				fl.EndLine()
			case keys.ActionNextField:
				u.buttonsOn = true
				u.buttonsForm.Current = btnSettingsAccept
			case keys.ActionClear:
				if editable {
					fl.Clear()
				}
			case keys.ActionDelete:
				if editable {
					fl.DelChar()
				}
			case keys.ActionBackspace:
				if editable {
					fl.DelPrev()
				}
			case keys.ActionConfirm:
				u.updateSettings()
				uiDestroy(u)
				return keyHandled
			default:
				continue
			}
		} else {
			idx := u.buttonsForm.Current
			switch action {
			case keys.ActionRight, keys.ActionDown, keys.ActionNextField:
				if idx == btnSettingsCancel {
					u.buttonsOn = false
				} else {
					u.buttonsForm.Current++
				}
			case keys.ActionLeft, keys.ActionUp, keys.ActionPrevField:
				if idx == btnSettingsAccept {
					u.buttonsOn = false
				} else {
					u.buttonsForm.Current--
				}
			case keys.ActionSelect, keys.ActionConfirm:
				if idx != btnSettingsCancel {
					if idx == btnSettingsSave {
						u.save()
					}
					u.updateSettings()
				}
				uiDestroy(u)
				return keyHandled
			default:
				continue
			}
		}
		break
	}
	if action == keys.ERR {
		return keyNotHandled
	}
	return keyHandled
}

func (u *settingsUI) updateSettings() {
	for _, e := range u.entries {
		setting.SetValue(e.id, strings.TrimSpace(e.field.Value()))
	}
	initColors()
}

// save writes the dialog settings in the user configuration file, keeping
// any other line of the file
func (u *settingsUI) save() {
	names := map[string]bool{}
	var extra []string
	for _, e := range u.entries {
		name := setting.Name(e.id)
		names[name] = true
		extra = append(extra, fmt.Sprintf("set %s %s", name, strings.TrimSpace(e.field.Value())))
	}
	keep := func(line string) bool {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "set" && names[f[1]] {
			return false
		}
		return true
	}
	file, err := setting.SaveUserConfig(keep, extra)
	if err != nil {
		dialogRun("Unable to save configuration: %s", err)
		return
	}
	dialogRun("Settings successfully saved to %s", file)
}

func (u *settingsUI) help() {}
