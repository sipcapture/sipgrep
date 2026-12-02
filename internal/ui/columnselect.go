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
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

const (
	fldColumnsAccept = iota
	fldColumnsSave
	fldColumnsCancel
	fldColumnsHeader
	fldColumnsCount
)

// headerLabel is the label of the custom header column field
const headerLabel = "Add header column:"

type columnItem struct {
	id      sip.AttrID
	enabled bool
}

// columnSelectUI selects the columns of the call list (ui_column_select.c)
type columnSelectUI struct {
	uiBase
	fields     []*Field
	form       *Form
	items      []columnItem
	menu       *Menu
	menuWin    *Window
	scroll     scrollbar
	formActive bool
	// headerActive is true while typing a custom header name
	headerActive bool
}

func (u *columnSelectUI) create() {
	u.panelCreate(20, 60)
	f := make([]*Field, fldColumnsCount)
	f[fldColumnsAccept] = NewField(1, 10, u.height-2, 13)
	f[fldColumnsSave] = NewField(1, 10, u.height-2, 25)
	f[fldColumnsCancel] = NewField(1, 10, u.height-2, 37)
	f[fldColumnsAccept].SetValue("[ Accept ]")
	f[fldColumnsSave].SetValue("[  Save  ]")
	f[fldColumnsCancel].SetValue("[ Cancel ]")
	f[fldColumnsHeader] = NewField(1, u.width-len(headerLabel)-5, u.height-4, len(headerLabel)+3)
	f[fldColumnsHeader].MaxLen = 64
	u.fields = f
	u.form = NewForm(f[:fldColumnsHeader])
	u.form.Win = u.win
	u.form.Current = -1

	u.items = nil
	for _, id := range sip.AttrIDs() {
		u.items = append(u.items, columnItem{id: id})
	}
	list := panelPool[panelCallList].(*callListUI)
	for pos, col := range list.columns {
		for i := range u.items {
			if u.items[i].id == col.id {
				u.items[i].enabled = true
				u.moveItem(i, pos)
				break
			}
		}
	}
	u.menuWin = u.win.DerWin(9, u.width-2, 7, 0)
	u.menu = &Menu{Win: u.win.DerWin(9, u.width-5, 7, 2), Rows: 9, Fore: ColorPair(theme.DefOnBlue)}
	u.scroll = scrollbar{win: u.menuWin}
	u.formActive = false
	u.headerActive = false
}

func (u *columnSelectUI) destroy() { HideCursor() }

func (u *columnSelectUI) redraw() bool { return false }

func (u *columnSelectUI) resize() { u.recenter() }

func (u *columnSelectUI) moveItem(from, to int) {
	if to < 0 || to >= len(u.items) || from < 0 || from >= len(u.items) {
		return
	}
	u.items[from], u.items[to] = u.items[to], u.items[from]
}

func (u *columnSelectUI) draw() error {
	win := u.win
	win.Erase()
	win.MvPrint(1, u.width/2-14, "Call List columns selection")
	win.AttrSet(ColorPair(theme.BlueOnDef))
	titleFootBox(win)
	win.HLine(6, 1, ACSHLine, u.width-1)
	win.MvAddCh(6, 0, ACSLTee)
	win.MvAddCh(6, u.width-1, ACSRTee)
	win.AttrSet(ColorPair(theme.CyanOnDef))
	win.MvPrint(3, 2, "This windows show the list of columns displayed on Call")
	win.MvPrint(4, 2, "List. You can enable/disable using Space Bar and reorder")
	win.MvPrint(5, 2, "them using + and - keys. Tab adds a SIP header column.")
	win.AttrSet(ANormal)

	u.menu.Items = u.menu.Items[:0]
	u.menu.Desc = u.menu.Desc[:0]
	for _, it := range u.items {
		name := "[ ]"
		if it.enabled {
			name = "[*]"
		}
		u.menu.Items = append(u.menu.Items, name)
		u.menu.Desc = append(u.menu.Desc, sip.AttrDescription(it.id))
	}
	if u.formActive {
		u.menu.Fore = ColorPair(theme.Default)
	} else {
		u.menu.Fore = ColorPair(theme.DefOnBlue)
	}
	u.drawMenu()
	u.scroll.pos = u.menu.Top
	u.scroll.max = len(u.items) - 1
	u.scroll.draw()

	for i, fl := range u.fields {
		fl.Back = ANormal
		if u.formActive && i == u.form.Current {
			fl.Back = AReverse
		}
	}
	u.form.Draw()

	hdr := u.fields[fldColumnsHeader]
	win.MvPrint(hdr.Row, 2, headerLabel)
	hdr.Back = ColorPair(theme.DefOnBlue)
	if !u.headerActive {
		hdr.Back = AUnderline
	}
	hdr.Draw(win)
	if u.headerActive {
		y, x := hdr.CursorPos()
		ShowCursor(win.y+y, win.x+x)
	} else {
		HideCursor()
	}
	return nil
}

// addHeaderColumn registers the typed header as a column and enables it
func (u *columnSelectUI) addHeaderColumn() {
	hdr := u.fields[fldColumnsHeader]
	name := strings.TrimPrefix(strings.TrimSpace(hdr.Value()), sip.AttrHeaderPrefix)
	if name == "" {
		return
	}
	id := sip.AttrRegisterHeader(name)
	if id < 0 {
		dialogRun("Invalid SIP header name: %s", name)
		return
	}
	hdr.Clear()
	for i := range u.items {
		if u.items[i].id == id {
			u.items[i].enabled = true
			u.menu.Current = i
			u.menu.fix()
			return
		}
	}
	u.items = append(u.items, columnItem{id: id, enabled: true})
	u.menu.Items = append(u.menu.Items, "")
	u.menu.Current = len(u.items) - 1
	u.menu.fix()
}

func (u *columnSelectUI) handleKeyHeader(key int) int {
	fl := u.fields[fldColumnsHeader]
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionPrintable:
			if r := rune(key); r > ' ' && r < 127 {
				fl.Insert(r)
			}
		case keys.ActionRight:
			fl.Right()
		case keys.ActionLeft:
			fl.Left()
		case keys.ActionBegin:
			fl.BegLine()
		case keys.ActionEnd:
			fl.EndLine()
		case keys.ActionClear:
			fl.Clear()
		case keys.ActionDelete:
			fl.DelChar()
		case keys.ActionBackspace:
			fl.DelPrev()
		case keys.ActionNextField:
			u.headerActive = false
			u.formActive = true
			u.form.Current = fldColumnsAccept
		case keys.ActionPrevField:
			u.headerActive = false
		case keys.ActionConfirm:
			u.addHeaderColumn()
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

// drawMenu draws "[*] description" rows (ncurses menu name + description)
func (u *columnSelectUI) drawMenu() {
	m := u.menu
	width := m.Win.Width()
	for i := 0; i < m.Rows; i++ {
		idx := m.Top + i
		m.Win.AttrSet(ANormal)
		if idx >= len(m.Items) {
			m.Win.MvPrint(i, 0, strings.Repeat(" ", width))
			continue
		}
		if idx == m.Current {
			m.Win.AttrSet(m.Fore)
		}
		m.Win.MvPrint(i, 0, padRight(m.Items[idx]+" "+m.Desc[idx], width))
	}
	m.Win.AttrSet(ANormal)
}

func (u *columnSelectUI) handleMouse(key int) int {
	y, x, ok := mousePos(u.win)
	if !ok || !lastMouse.click {
		return keyHandled
	}
	if y == u.height-4 {
		u.formActive = false
		u.headerActive = true
		return keyHandled
	}
	if y == u.height-2 {
		for i, fl := range u.fields[:fldColumnsHeader] {
			if x >= fl.Col && x < fl.Col+fl.Width {
				u.formActive = true
				u.form.Current = i
				return u.handleKeyForm(keys.ActionKey(keys.ActionConfirm))
			}
		}
		return keyHandled
	}
	if my, _, ok := mousePos(u.menu.Win); ok {
		row := u.menu.Top + my
		if row >= len(u.items) {
			return keyHandled
		}
		u.formActive = false
		u.headerActive = false
		u.menu.Current = row
		return u.handleKeyMenu(keys.ActionKey(keys.ActionSelect))
	}
	return keyHandled
}

func (u *columnSelectUI) handleKey(key int) int {
	if u.headerActive {
		return u.handleKeyHeader(key)
	}
	if u.formActive {
		return u.handleKeyForm(key)
	}
	return u.handleKeyMenu(key)
}

func (u *columnSelectUI) handleKeyMenu(key int) int {
	cur := u.menu.Current
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionDown:
			u.menu.Down()
		case keys.ActionUp:
			u.menu.Up()
		case keys.ActionNPage:
			u.menu.PageDown()
		case keys.ActionPPage:
			u.menu.PageUp()
		case keys.ActionSelect:
			u.items[cur].enabled = !u.items[cur].enabled
		case keys.ActionColumnMoveDown:
			if cur+1 < len(u.items) {
				u.moveItem(cur, cur+1)
				u.menu.Down()
			}
		case keys.ActionColumnMoveUp:
			if cur > 0 {
				u.moveItem(cur, cur-1)
				u.menu.Up()
			}
		case keys.ActionNextField:
			u.headerActive = true
		case keys.ActionConfirm:
			u.updateColumns()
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

func (u *columnSelectUI) handleKeyForm(key int) int {
	idx := u.form.Current
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionRight, keys.ActionNextField:
			if idx == fldColumnsCancel {
				// back to the column list
				u.formActive = false
				u.form.Current = -1
			} else {
				u.form.Next()
			}
		case keys.ActionLeft, keys.ActionPrevField:
			u.form.Prev()
		case keys.ActionSelect, keys.ActionConfirm:
			switch idx {
			case fldColumnsAccept:
				u.updateColumns()
				uiDestroy(u)
				return keyHandled
			case fldColumnsCancel:
				uiDestroy(u)
				return keyHandled
			case fldColumnsSave:
				u.updateColumns()
				u.saveColumns()
				uiDestroy(u)
				return keyHandled
			}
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

// updateColumns applies the selected columns to the call list
func (u *columnSelectUI) updateColumns() {
	list := panelPool[panelCallList].(*callListUI)
	widths := map[sip.AttrID]int{}
	for _, c := range list.columns {
		widths[c.id] = c.width
	}
	list.columns = nil
	setting.ClearColumnOptions()
	n := 0
	for _, it := range u.items {
		if !it.enabled {
			continue
		}
		width, ok := widths[it.id]
		if !ok {
			width = sip.AttrWidth(it.id)
		}
		list.addColumn(it.id, sip.AttrName(it.id), sip.AttrTitle(it.id), width)
		setting.SetOptionValue(fmt.Sprintf("cl.column%d", n), sip.AttrName(it.id))
		if width != sip.AttrWidth(it.id) {
			setting.SetOptionValue(fmt.Sprintf("cl.column%d.width", n), fmt.Sprint(width))
		}
		n++
	}
}

// saveColumns stores the column layout in the user configuration file
func (u *columnSelectUI) saveColumns() {
	var extra []string
	list := panelPool[panelCallList].(*callListUI)
	for i, c := range list.columns {
		extra = append(extra, fmt.Sprintf("set cl.column%d %s", i, c.attr))
		if c.width != sip.AttrWidth(c.id) {
			extra = append(extra, fmt.Sprintf("set cl.column%d.width %d", i, c.width))
		}
	}
	keep := func(line string) bool { return !strings.HasPrefix(line, "set cl.column") }
	file, err := setting.SaveUserConfig(keep, extra)
	if err != nil {
		dialogRun("Unable to save %s: %s", file, err)
		return
	}
	dialogRun("Column layout successfully saved to %s", file)
}

func (u *columnSelectUI) help() {}
