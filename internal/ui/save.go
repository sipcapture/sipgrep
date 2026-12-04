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
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

const (
	saveAll = iota
	saveSelected
	saveDisplayed
	saveMessage
)

const (
	savePCAP = iota
	savePCAPRTP
	saveTXT
	saveCSV
)

const (
	fldSavePath = iota
	fldSaveFile
	fldSaveAll
	fldSaveSelected
	fldSaveDisplayed
	fldSaveMessage
	fldSavePCAP
	fldSavePCAPRTP
	fldSaveTXT
	fldSaveCSV
	fldSaveSave
	fldSaveCancel
	fldSaveCount
)

// saveUI is the save capture dialog (ui_save.c)
type saveUI struct {
	uiBase
	fields     []*Field
	form       *Form
	savemode   int
	saveformat int
	group      *sip.CallGroup
	msg        *sip.Msg
}

func (u *saveUI) create() {
	capture.SetPaused(true)
	u.panelCreate(15, 68)
	f := make([]*Field, fldSaveCount)
	f[fldSavePath] = NewField(1, 52, 3, 13)
	f[fldSaveFile] = NewField(1, 47, 4, 13)
	f[fldSaveAll] = NewField(1, 1, 7, 4)
	f[fldSaveSelected] = NewField(1, 1, 8, 4)
	f[fldSaveDisplayed] = NewField(1, 1, 9, 4)
	f[fldSaveMessage] = NewField(1, 1, 10, 4)
	f[fldSavePCAP] = NewField(1, 1, 7, 36)
	f[fldSavePCAPRTP] = NewField(1, 1, 8, 36)
	f[fldSaveTXT] = NewField(1, 1, 9, 36)
	f[fldSaveCSV] = NewField(1, 1, 10, 36)
	f[fldSaveSave] = NewField(1, 10, u.height-2, 20)
	f[fldSaveCancel] = NewField(1, 10, u.height-2, 40)
	f[fldSaveMessage].Visible = false
	if !setting.Enabled(setting.SavePathEditable) {
		f[fldSavePath].Active = false
	}
	f[fldSavePath].Back = AUnderline
	f[fldSaveFile].Back = AUnderline
	if !setting.Enabled(setting.CaptureRTP) {
		f[fldSavePCAPRTP].Active = false
	}
	u.fields = f
	u.form = NewForm(f)
	u.form.Win = u.win
	f[fldSavePath].SetValue(setting.Value(setting.SavePath))
	f[fldSaveSave].SetValue("[  Save  ]")
	f[fldSaveCancel].SetValue("[ Cancel ]")
	u.form.SetCurrent(f[fldSaveFile])
	f[fldSaveFile].EndLine()
	u.group, u.msg = nil, nil
	stats := sip.CallsStats()
	if stats.Displayed == stats.Total {
		u.savemode = saveAll
	} else {
		u.savemode = saveDisplayed
	}
	if setting.Enabled(setting.CaptureRTP) {
		u.saveformat = savePCAPRTP
	} else {
		u.saveformat = savePCAP
	}
}

func (u *saveUI) destroy() {
	capture.SetPaused(false)
	HideCursor()
	u.group, u.msg = nil, nil
}

func (u *saveUI) redraw() bool { return false }

func (u *saveUI) resize() { u.recenter() }

func (u *saveUI) drawFrame() {
	win := u.win
	win.Erase()
	win.AttrSet(ColorPair(theme.BlueOnDef))
	titleFootBox(win)
	for _, x := range []int{2, 34} {
		win.MvAddCh(6, x, ACSULCorner)
		win.HLine(6, x+1, ACSHLine, 30)
		win.MvAddCh(6, x+30, ACSURCorner)
		win.VLine(7, x, ACSVLine, 4)
		win.VLine(7, x+30, ACSVLine, 4)
		win.MvAddCh(11, x, ACSLLCorner)
		win.HLine(11, x+1, ACSHLine, 30)
		win.MvAddCh(11, x+30, ACSLRCorner)
	}
	win.AttrSet(ANormal)
	win.MvPrint(1, 27, "Save capture")
	win.MvPrint(3, 3, "Path:")
	win.MvPrint(4, 3, "Filename:")
	win.AttrSet(ColorPair(theme.BlueOnDef))
	win.MvPrint(6, 4, " Dialogs ")
	win.MvPrint(6, 36, " Format ")
	win.AttrSet(ANormal)
}

func mark(b bool) string {
	if b {
		return "*"
	}
	return " "
}

func (u *saveUI) draw() error {
	win := u.win
	u.drawFrame()
	stats := sip.CallsStats()
	win.MvPrint(7, 3, "( ) all dialogs ")
	win.MvPrintf(8, 3, "( ) selected dialogs [%d]", u.group.Count())
	win.MvPrintf(9, 3, "( ) filtered dialogs [%d]", stats.Displayed)
	if u.msg != nil {
		win.MvPrint(10, 3, "( ) current SIP message")
	}
	win.MvPrint(7, 35, "( ) .pcap (SIP)")
	win.MvPrint(8, 35, "( ) .pcap (SIP + RTP)")
	win.MvPrint(9, 35, "( ) .txt")
	win.MvPrint(10, 35, "( ) .csv (call list)")

	value := u.fields[fldSaveFile].Value()
	win.MvPrint(4, 60, "     ")
	switch {
	case strings.Contains(value, ".pcap"):
		if setting.Enabled(setting.CaptureRTP) {
			u.saveformat = savePCAPRTP
		} else {
			u.saveformat = savePCAP
		}
	case strings.Contains(value, ".txt"):
		u.saveformat = saveTXT
	case strings.Contains(value, ".csv"):
		u.saveformat = saveCSV
	default:
		switch u.saveformat {
		case savePCAP, savePCAPRTP:
			win.MvPrint(4, 60, ".pcap")
		case saveCSV:
			win.MvPrint(4, 60, ".csv ")
		default:
			win.MvPrint(4, 60, ".txt ")
		}
	}
	f := u.fields
	f[fldSaveAll].SetValue(mark(u.savemode == saveAll))
	f[fldSaveSelected].SetValue(mark(u.savemode == saveSelected))
	f[fldSaveDisplayed].SetValue(mark(u.savemode == saveDisplayed))
	f[fldSaveMessage].SetValue(mark(u.savemode == saveMessage))
	f[fldSavePCAP].SetValue(mark(u.saveformat == savePCAP))
	f[fldSavePCAPRTP].SetValue(mark(u.saveformat == savePCAPRTP))
	f[fldSaveTXT].SetValue(mark(u.saveformat == saveTXT))
	f[fldSaveCSV].SetValue(mark(u.saveformat == saveCSV))
	if !setting.Enabled(setting.CaptureRTP) {
		f[fldSavePCAPRTP].SetValue("-")
	}
	if u.savemode == saveMessage {
		f[fldSaveCSV].SetValue("-")
	}
	f[fldSaveSave].Back = ANormal
	f[fldSaveCancel].Back = ANormal
	cur := u.form.Current
	if cur == fldSaveSave || cur == fldSaveCancel {
		f[cur].Back = AReverse
	}
	u.form.Draw()
	if fl := u.form.CurrentField(); fl != nil && cur != fldSaveSave && cur != fldSaveCancel {
		y, x := fl.CursorPos()
		ShowCursor(u.win.y+y, u.win.x+x)
	} else {
		HideCursor()
	}
	return nil
}

func (u *saveUI) handleMouse(key int) int {
	y, x, ok := mousePos(u.win)
	if !ok || !lastMouse.click {
		return keyHandled
	}
	field, _ := u.form.FieldAt(y, x)
	if field == nil {
		return keyHandled
	}
	u.form.SetCurrent(field)
	switch u.form.Index(field) {
	case fldSavePath, fldSaveFile:
		return u.handleKey(keys.ActionKey(keys.ActionEnd))
	case fldSaveSave, fldSaveCancel:
		return u.handleKey(keys.ActionKey(keys.ActionConfirm))
	default:
		return u.handleKey(keys.ActionKey(keys.ActionSelect))
	}
}

func (u *saveUI) handleKey(key int) int {
	idx := u.form.Current
	fl := u.form.CurrentField()
	editable := idx == fldSavePath || idx == fldSaveFile
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionPrintable:
			if editable {
				fl.Insert(rune(key))
				break
			}
			continue
		case keys.ActionNextField:
			u.form.Next()
			u.form.CurrentField().EndLine()
		case keys.ActionPrevField:
			u.form.Prev()
			u.form.CurrentField().EndLine()
		case keys.ActionRight:
			fl.Right()
		case keys.ActionLeft:
			fl.Left()
		case keys.ActionBegin:
			fl.BegLine()
		case keys.ActionEnd:
			fl.EndLine()
		case keys.ActionDelete:
			if editable {
				fl.DelChar()
			}
		case keys.ActionBackspace:
			if editable {
				fl.DelPrev()
			}
		case keys.ActionClear:
			if editable {
				fl.Clear()
			}
		case keys.ActionSelect:
			switch idx {
			case fldSaveAll:
				u.savemode = saveAll
			case fldSaveSelected:
				u.savemode = saveSelected
			case fldSaveDisplayed:
				u.savemode = saveDisplayed
			case fldSaveMessage:
				u.savemode = saveMessage
			case fldSavePCAP:
				u.saveformat = savePCAP
			case fldSavePCAPRTP:
				u.saveformat = savePCAPRTP
			case fldSaveTXT:
				u.saveformat = saveTXT
			case fldSaveCSV:
				u.saveformat = saveCSV
			case fldSaveFile, fldSavePath:
				fl.Insert(rune(key))
			}
		case keys.ActionConfirm:
			if idx != fldSaveCancel {
				if u.saveToFile() != 0 {
					// keep the dialog open to fix the problem
					return keyHandled
				}
			}
			uiDestroy(u)
			return keyHandled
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

func (u *saveUI) help() {}

func (u *saveUI) setGroup(group *sip.CallGroup) {
	u.group = group
	if group.Count() > 0 {
		u.savemode = saveSelected
	}
}

func (u *saveUI) setMsg(msg *sip.Msg) {
	if msg == nil {
		return
	}
	u.msg = msg
	u.fields[fldSaveMessage].Visible = true
}

// csvField quotes a CSV value (and escapes spreadsheet formulas)
func csvField(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	if s != "" && strings.IndexByte("=+-@\r\n\t", s[0]) >= 0 {
		b.WriteByte('\'')
	}
	b.WriteString(strings.ReplaceAll(s, `"`, `""`))
	b.WriteByte('"')
	return b.String()
}

// saveToFile writes the selected dialogs; returns 0 on success
func (u *saveUI) saveToFile() int {
	savepath := u.fields[fldSavePath].Value()
	if savepath != "" && !strings.HasSuffix(savepath, "/") {
		savepath += "/"
	}
	savefile := u.fields[fldSaveFile].Value()
	if savefile == "" {
		dialogRun("Please enter a valid filename")
		return 1
	}
	switch u.saveformat {
	case savePCAP, savePCAPRTP:
		if !strings.Contains(savefile, ".pcap") {
			savefile += ".pcap"
		}
	case saveCSV:
		if !strings.Contains(savefile, ".csv") {
			savefile += ".csv"
		}
	default:
		if !strings.Contains(savefile, ".txt") {
			savefile += ".txt"
		}
	}
	if u.saveformat == saveCSV && u.savemode == saveMessage {
		dialogRun("CSV export supports call list entries, not a SIP message.")
		return 1
	}
	fullfile := savepath + savefile
	if _, err := os.Stat(fullfile); err == nil {
		if dialogConfirm("Overwrite confirmation", "Selected file already exists.\n Do you want to overwrite it?", "Yes,No") != 0 {
			return 1
		}
	}
	if u.savemode == saveSelected && u.group.MsgCount() == 0 {
		dialogRun("Unable to save: No selected dialogs.")
		return 1
	}

	var calls []*sip.Call
	switch u.savemode {
	case saveAll:
		calls = sip.Calls()
	case saveSelected:
		calls = append(calls, u.group.Calls...)
	case saveDisplayed:
		for _, c := range sip.Calls() {
			if sip.FilterCheckCall(c) {
				calls = append(calls, c)
			}
		}
	}

	if u.saveformat == savePCAP || u.saveformat == savePCAPRTP {
		d, err := capture.OpenDumper(fullfile, capture.LinkType())
		if err != nil {
			dialogRun("Error: %s", err)
			return 1
		}
		if u.savemode == saveMessage {
			d.WritePacket(u.msg.Packet)
		} else {
			total := 0
			for _, c := range calls {
				total += len(c.Msgs)
				if u.saveformat == savePCAPRTP {
					total += len(c.RTPPackets)
				}
			}
			progress := dialogProgressRun("Saving packets...")
			progress.setValue(0)
			var pkts []*packet.Packet
			cur := 0
			step := func() {
				cur++
				if total > 0 && (cur%100 == 0 || cur == total) {
					progress.setValue(cur * 100 / total)
				}
			}
			for _, c := range calls {
				for _, m := range c.Msgs {
					step()
					pkts = append(pkts, m.Packet)
				}
				if u.saveformat == savePCAPRTP {
					for _, p := range c.RTPPackets {
						step()
						pkts = append(pkts, p)
					}
				}
			}
			capture.PacketTimeSort(pkts)
			for _, p := range pkts {
				d.WritePacket(p)
			}
			progress.destroy()
		}
		d.Close()
	} else {
		f, err := os.Create(fullfile)
		if err != nil {
			dialogRun("Error: %s", err)
			return 1
		}
		w := bufio.NewWriter(f)
		switch {
		case u.saveformat == saveCSV:
			list := panelPool[panelCallList].(*callListUI)
			for i, col := range list.columns {
				if i > 0 {
					w.WriteByte(',')
				}
				w.WriteString(csvField(col.title))
			}
			w.WriteString("\r\n")
			for _, c := range calls {
				if c.MsgCount() == 0 {
					continue
				}
				for i, col := range list.columns {
					if i > 0 {
						w.WriteByte(',')
					}
					w.WriteString(csvField(c.Attribute(col.id)))
				}
				w.WriteString("\r\n")
			}
		case u.savemode == saveMessage:
			w.WriteString(u.msg.TextDump())
		default:
			for _, c := range calls {
				for _, m := range c.Msgs {
					w.WriteString(m.TextDump())
				}
			}
		}
		w.Flush()
		if err := f.Close(); err != nil {
			dialogRun("Error: %s", err)
			return 1
		}
	}
	saved := fmt.Sprintf("Successfully saved %d dialogs to %s", len(calls), savefile)
	if u.savemode == saveMessage {
		saved = fmt.Sprintf("Successfully saved selected SIP message to %s", savefile)
	}
	if cmd := capture.UploadCommand(); cmd != "" {
		progress := dialogProgressRun("Uploading %s...", savefile)
		out, err := capture.UploadFile(cmd, fullfile)
		progress.destroy()
		if err != nil {
			dialogRun("%s, but %s", saved, err)
			return 1
		}
		if out != "" {
			dialogRun("%s and uploaded: %s", saved, out)
		} else {
			dialogRun("%s and uploaded it", saved)
		}
		return 0
	}
	dialogRun("%s", saved)
	return 0
}
