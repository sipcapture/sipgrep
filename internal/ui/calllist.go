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

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

type callListColumn struct {
	id    sip.AttrID
	attr  string
	title string
	width int
}

type callListUI struct {
	uiBase
	columns    []callListColumn
	dcalls     []*sip.Call
	curCall    int
	scroll     scrollbar
	listWin    *Window
	group      *sip.CallGroup
	filter     *Field
	form       *Form
	formActive bool
	menuActive bool
	menu       *Menu
	menuWin    *Window
	autoscroll bool
}

// filterMethodFromSetting builds the method filter from filter.methods
func filterMethodFromSetting(value string) {
	var parts []string
	for _, m := range strings.Split(value, ",") {
		if m = strings.TrimSpace(m); m != "" {
			parts = append(parts, m)
		}
	}
	if len(parts) == 0 {
		sip.FilterSet(sip.FilterMethod, "")
		return
	}
	sip.FilterSet(sip.FilterMethod, "("+strings.Join(parts, "|")+")")
}

func filterPayloadFromSetting(value string) {
	if value != "" {
		sip.FilterSet(sip.FilterPayload, value)
	}
}

// maxListColumns is the max number of cl.columnN options read: builtin
// attributes plus custom header columns (hdr:Name)
const maxListColumns = 64

func (u *callListUI) create() {
	u.panelCreate(Lines(), Cols())
	u.columns = nil
	for i := 0; i < maxListColumns; i++ {
		field, ok := setting.OptionValue(fmt.Sprintf("cl.column%d", i))
		if !ok || field == "" {
			continue
		}
		id := sip.AttrFromName(field)
		if id == -1 {
			continue
		}
		width := setting.OptionIntValue(fmt.Sprintf("cl.column%d.width", i))
		if width == -1 {
			width = sip.AttrWidth(id)
		}
		u.addColumn(id, field, sip.AttrTitle(id), width)
	}
	u.filter = NewField(1, u.width-19, 3, 18)
	u.form = NewForm([]*Field{u.filter})
	u.form.Win = u.win
	u.formActivate(false)
	u.menuActive = false
	u.listWin = u.win.DerWin(u.height-6, u.width, 5, 0)
	u.scroll = scrollbar{win: u.listWin, dockLeft: true}
	u.group = sip.NewCallGroup()
	u.curCall = -1
	u.autoscroll = setting.Enabled(setting.CLAutoScroll)
	filterMethodFromSetting(setting.Value(setting.FilterMethods))
	filterPayloadFromSetting(setting.Value(setting.FilterPayload))
	sip.FilterSetCallStates(sip.FilterCallStatesFromString(setting.Value(setting.FilterCallStates)))
}

func (u *callListUI) destroy() {
	u.dcalls = nil
}

func (u *callListUI) redraw() bool { return sip.HasChanged() }

func (u *callListUI) resize() {
	u.resizeFull()
	u.form.Win = u.win
	u.filter.Width = u.width - 19
	u.listWin = u.win.DerWin(u.height-6, u.width, 5, 0)
	u.scroll.win = u.listWin
	if u.menuActive {
		u.listWin = u.win.DerWin(u.height-6, u.width-12, 5, 12)
		u.scroll.win = u.listWin
		u.menuWin = u.win.DerWin(20, 15, 5, 0)
		u.menu.Win = u.menuWin
	}
	u.clear()
}

func (u *callListUI) drawHeader() {
	win := u.win
	u.setTitle("sipgrep - SIP messages flow viewer")
	u.clearLine(1)
	if !capture.IsOnline() {
		if infile := capture.InputFile(); infile != "" {
			win.MvPrintf(1, 77, "Filename: %s", infile)
		}
	}
	win.MvPrint(1, 2, "Current Mode: ")
	if capture.IsOnline() {
		win.AttrOn(ColorPair(theme.GreenOnDef))
	} else {
		win.AttrOn(ColorPair(theme.RedOnDef))
	}
	win.Printf("%s ", capture.StatusDesc())
	if dev := capture.Device(); dev != "" {
		win.Printf("[%s]", dev)
	}
	if p := capture.EEPSendPort(); p != "" {
		win.Printf("[H:%s]", p)
	}
	if p := capture.EEPListenPort(); p != "" {
		win.Printf("[L:%s]", p)
	}
	win.AttrOff(ColorPair(theme.GreenOnDef))
	win.MvPrint(3, 2, "Display Filter: ")
	win.MvPrint(2, 2, "Match Expression: ")
	win.AttrOn(ColorPair(theme.YellowOnDef))
	win.AddStr(sip.MatchExpression())
	win.AttrOff(ColorPair(theme.YellowOnDef))
	win.MvPrint(2, 45, "BPF Filter: ")
	win.AttrOn(ColorPair(theme.YellowOnDef))
	win.AddStr(capture.BPFFilter())
	win.AttrOff(ColorPair(theme.YellowOnDef))

	if !hasColors {
		win.AttrOn(AReverse)
	}
	sort := sip.SortOptions()
	win.AttrOn(ABold | ColorPair(theme.DefOnCyan))
	u.clearLine(4)
	colpos := 6
	if u.menuActive {
		colpos = 18
		win.MvPrint(4, 0, "Sort by")
		win.AttrOn(ABold | ColorPair(theme.CyanOnBlack))
		win.MvPrint(4, 11, " ")
		win.AttrOn(ABold | ColorPair(theme.DefOnCyan))
	}
	for _, col := range u.columns {
		desc := sip.AttrTitle(col.id)
		if colpos+len(desc) >= u.width {
			break
		}
		if col.id == sort.By {
			win.AttrOn(ABold | ColorPair(theme.YellowOnCyan))
			ind := 'v'
			if sort.Asc {
				ind = '^'
			}
			win.MvPrintf(4, colpos, "%c%s", ind, truncate(desc, col.width))
			win.AttrOn(ABold | ColorPair(theme.DefOnCyan))
		} else {
			win.MvPrint(4, colpos, truncate(desc, col.width))
		}
		colpos += col.width + 1
	}
	if u.autoscroll {
		win.MvPrint(4, 0, "A")
	}
	win.AttrOff(ABold | AReverse | ColorPair(theme.DefOnCyan))

	countlb := "Dialogs"
	if setting.Enabled(setting.SIPCalls) {
		countlb = "Calls"
	}
	stats := sip.CallsStats()
	win.MvPrint(1, 45, strings.Repeat(" ", 30))
	if stats.Total != stats.Displayed {
		win.MvPrintf(1, 45, "%s: %d (%d displayed)", countlb, stats.Total, stats.Displayed)
	} else {
		win.MvPrintf(1, 45, "%s: %d", countlb, stats.Total)
	}
}

func (u *callListUI) drawFooter() {
	u.drawBindings([]string{
		keyStr(keys.ActionPrevScreen), "Quit",
		keyStr(keys.ActionShowFlow), "Show",
		keyStr(keys.ActionSelect), "Select",
		keyStr(keys.ActionShowHelp), "Help",
		keyStr(keys.ActionSave), "Save",
		keyStr(keys.ActionDispFilter), "Search",
		keyStr(keys.ActionShowFlowEx), "Extended",
		keyStr(keys.ActionClearCalls), "Clear",
		keyStr(keys.ActionMediaDashboard), "Media",
		keyStr(keys.ActionShowFilters), "Filter",
		keyStr(keys.ActionShowSettings), "Settings",
		keyStr(keys.ActionClearCallsSoft), "Clear with Filter",
		keyStr(keys.ActionShowColumns), "Columns",
	})
}

func callIndex(list []*sip.Call, c *sip.Call) int {
	for i, x := range list {
		if x == c {
			return i
		}
	}
	return -1
}

func (u *callListUI) drawList() {
	lw := u.listWin
	listh, listw := lw.MaxYX()
	var call *sip.Call
	if u.curCall >= 0 && u.curCall < len(u.dcalls) {
		call = u.dcalls[u.curCall]
	}
	u.dcalls = u.dcalls[:0]
	for _, c := range sip.Calls() {
		if sip.FilterCheckCall(c) {
			u.dcalls = append(u.dcalls, c)
		}
	}
	if u.curCall == -1 && len(u.dcalls) > 0 {
		u.curCall, u.scroll.pos = 0, 0
	}
	if u.autoscroll {
		if sip.SortOptions().Asc {
			u.move(len(u.dcalls) - 1)
		} else {
			u.move(0)
		}
	} else if call != nil {
		u.move(callIndex(u.dcalls, call))
	}
	lw.Erase()
	cline := 0
	start := u.scroll.pos
	if start < 0 {
		start = 0
	}
	for idx := start; idx < len(u.dcalls); idx++ {
		call := u.dcalls[idx]
		if cline == listh {
			break
		}
		if call.MsgCount() == 0 {
			continue
		}
		selected := u.group.Exists(call)
		lw.AttrSet(ANormal)
		if selected {
			lw.AttrOn(ABold | ColorPair(theme.Default))
		}
		if u.curCall == idx {
			lw.AttrOn(ColorPair(theme.WhiteOnBlue))
			if !hasColors {
				lw.AttrOn(AReverse)
			}
		}
		lw.MvPrint(cline, 0, strings.Repeat(" ", listw))
		if selected {
			lw.MvPrint(cline, 2, "[*]")
		} else {
			lw.MvPrint(cline, 2, "[ ]")
		}
		colpos := 6
		for _, col := range u.columns {
			if colpos+col.width >= listw {
				break
			}
			text := call.Attribute(col.id)
			if text == "" {
				colpos += col.width + 1
				continue
			}
			saved := lw.Attrs()
			if u.curCall != idx {
				if c := sip.AttrColor(col.id, text); c != nil {
					lw.AttrOn(attrFromColor(c))
				}
			}
			lw.MvPrint(cline, colpos, truncate(text, col.width))
			colpos += col.width + 1
			lw.AttrSet(saved)
		}
		cline++
		lw.AttrSet(ANormal)
	}
	u.scroll.max = len(u.dcalls)
	u.scroll.draw()
}

func (u *callListUI) draw() error {
	cy, cx := u.win.GetYX()
	u.drawHeader()
	u.drawFooter()
	u.drawList()
	u.form.Draw()
	if u.menuActive {
		u.menu.Draw(12)
	}
	if u.formActive {
		y, x := u.filter.CursorPos()
		ShowCursor(u.win.y+y, u.win.x+x)
	} else {
		HideCursor()
	}
	u.win.Move(cy, cx)
	return nil
}

func (u *callListUI) formActivate(active bool) {
	u.formActive = active
	if active {
		u.form.SetCurrent(u.filter)
		u.filter.Back = AReverse
	} else {
		u.form.Current = -1
		u.filter.Back = ANormal
		HideCursor()
	}
	u.filter.EndLine()
}

// searchText returns the line displayed for a call (FilterCallList)
func (u *callListUI) searchText(c *sip.Call) string {
	var parts []string
	for _, col := range u.columns {
		if v := c.Attribute(col.id); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func (u *callListUI) handleMouse(key int) int {
	if u.menuActive {
		if y, _, ok := mousePos(u.menuWin); ok && lastMouse.click {
			row := u.menu.Top + y
			if row < len(u.menu.Items) {
				u.menu.Current = row
				return u.handleMenuKey(keys.ActionKey(keys.ActionConfirm))
			}
		}
		return keyHandled
	}
	y, x, ok := mousePos(u.win)
	if !ok || !lastMouse.click {
		return keyHandled
	}
	if y == 3 {
		if !u.formActive {
			u.formActivate(true)
		}
		return keyHandled
	}
	if u.formActive {
		u.formActivate(false)
	}
	if y == 4 {
		u.selectSortAttribute()
		return keyHandled
	}
	if ly, lx, ok := mousePos(u.listWin); ok {
		_ = x
		row := u.scroll.pos + ly
		if row >= len(u.dcalls) {
			return keyHandled
		}
		u.move(row)
		if lx >= 2 && lx <= 4 {
			return u.handleKey(keys.ActionKey(keys.ActionSelect))
		}
		if lastMouse.doubleClick {
			return u.handleKey(keys.ActionKey(keys.ActionShowFlow))
		}
	}
	return keyHandled
}

func (u *callListUI) handleKey(key int) int {
	steps := setting.IntValue(setting.CLScrollStep)
	if u.formActive {
		return u.handleFormKey(key)
	}
	if u.menuActive {
		return u.handleMenuKey(key)
	}
	action := keys.Action(-1)
loop:
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionDown:
			u.move(u.curCall + 1)
		case keys.ActionUp:
			u.move(u.curCall - 1)
		case keys.ActionHNPage:
			u.move(u.curCall + steps/2)
		case keys.ActionNPage:
			u.move(u.curCall + steps)
		case keys.ActionHPPage:
			u.move(u.curCall - steps/2)
		case keys.ActionPPage:
			u.move(u.curCall - steps)
		case keys.ActionBegin:
			u.move(0)
		case keys.ActionEnd:
			u.move(len(u.dcalls))
		case keys.ActionDispFilter:
			u.formActivate(true)
		case keys.ActionShowFlow, keys.ActionShowFlowEx, keys.ActionShowRaw:
			if u.curCall == -1 || u.curCall >= len(u.dcalls) {
				break loop
			}
			group := u.group.Clone()
			if u.group.Count() == 0 {
				group.Add(u.dcalls[u.curCall])
			}
			if action == keys.ActionShowFlowEx {
				call := u.dcalls[u.curCall]
				if related, root, ok := sip.RelatedCalls(call); ok {
					group.Del(call)
					for _, c := range related {
						group.Add(c)
					}
					group.CallID = root.CallID
				}
			}
			if action == keys.ActionShowRaw {
				createPanel(panelCallRaw)
				panelPool[panelCallRaw].(*callRawUI).setGroup(group)
			} else {
				createPanel(panelCallFlow)
				panelPool[panelCallFlow].(*callFlowUI).setGroup(group)
			}
		case keys.ActionShowFilters:
			createPanel(panelFilter)
		case keys.ActionShowColumns:
			createPanel(panelColumnSelect)
		case keys.ActionShowStats:
			createPanel(panelStats)
		case keys.ActionSave:
			if capture.SourcesCount() > 1 {
				dialogRun("Saving is not possible when multiple input sources are specified.")
				break loop
			}
			next := createPanel(panelSave)
			next.(*saveUI).setGroup(u.group)
		case keys.ActionClear:
			for _, c := range append([]*sip.Call(nil), u.group.Calls...) {
				u.group.Del(c)
			}
		case keys.ActionClearCalls:
			sip.Clear()
			u.clear()
		case keys.ActionClearCallsSoft:
			sip.ClearSoft()
			u.clear()
		case keys.ActionAutoscroll:
			u.autoscroll = !u.autoscroll
		case keys.ActionShowSettings:
			createPanel(panelSettings)
		case keys.ActionSelect:
			if u.curCall < 0 || u.curCall >= len(u.dcalls) {
				break loop
			}
			call := u.dcalls[u.curCall]
			if u.group.Exists(call) {
				u.group.Del(call)
			} else {
				u.group.Add(call)
			}
		case keys.ActionSortSwap:
			s := sip.SortOptions()
			s.Asc = !s.Asc
			sip.SetSortOptions(s)
		case keys.ActionSortNext, keys.ActionSortPrev:
			u.selectSortAttribute()
		case keys.ActionPrevScreen:
			if setting.Enabled(setting.ExitPrompt) {
				if dialogConfirm("Confirm exit", "Are you sure you want to quit?", "Yes,No") == 0 {
					uiDestroy(u)
				}
			} else {
				uiDestroy(u)
			}
			return keyHandled
		default:
			continue
		}
		break
	}
	switch action {
	case keys.ActionDown, keys.ActionUp, keys.ActionHNPage, keys.ActionHPPage,
		keys.ActionNPage, keys.ActionPPage, keys.ActionBegin, keys.ActionEnd, keys.ActionDispFilter:
		u.autoscroll = false
	}
	if action == keys.ERR {
		return keyNotHandled
	}
	return keyHandled
}

func (u *callListUI) handleFormKey(key int) int {
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionPrintable:
			u.filter.Insert(rune(key))
		case keys.ActionPrevScreen, keys.ActionNextField, keys.ActionConfirm,
			keys.ActionSelect, keys.ActionUp, keys.ActionDown:
			u.formActivate(false)
		case keys.ActionRight:
			u.filter.Right()
		case keys.ActionLeft:
			u.filter.Left()
		case keys.ActionBegin:
			u.filter.BegLine()
		case keys.ActionEnd:
			u.filter.EndLine()
		case keys.ActionClear:
			u.filter.BegLine()
			u.filter.ClrEol()
		case keys.ActionDelete:
			u.filter.DelChar()
		case keys.ActionBackspace:
			u.filter.DelPrev()
		default:
			continue
		}
		break
	}
	switch action {
	case keys.ActionPrintable, keys.ActionBackspace, keys.ActionDelete, keys.ActionClear:
		u.clear()
		sip.FilterResetCalls()
	}
	sip.FilterSet(sip.FilterCallList, strings.TrimSpace(u.filter.Value()))
	if action == keys.ERR {
		return keyNotHandled
	}
	return keyHandled
}

func (u *callListUI) handleMenuKey(key int) int {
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
		case keys.ActionConfirm, keys.ActionSelect:
			s := sip.SortOptions()
			id := sip.AttrFromName(u.menu.Items[u.menu.Current])
			if s.By == id {
				s.Asc = !s.Asc
			} else {
				s.By = id
			}
			sip.SetSortOptions(s)
			fallthrough
		case keys.ActionPrevScreen:
			u.menuActive = false
			u.menuWin.Erase()
			u.listWin = u.win.DerWin(u.height-6, u.width, 5, 0)
			u.scroll.win = u.listWin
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

func (u *callListUI) help() {
	helpWindow(28, 65, func(w *Window) {
		height := 28
		w.MvPrint(1, 25, "Call List Help")
		w.AttrOn(ColorPair(theme.BlueOnDef))
		w.Box()
		w.HLine(2, 1, ACSHLine, 63)
		w.HLine(7, 1, ACSHLine, 63)
		w.HLine(height-3, 1, ACSHLine, 63)
		w.MvAddCh(2, 0, ACSLTee)
		w.MvAddCh(7, 0, ACSLTee)
		w.MvAddCh(height-3, 0, ACSLTee)
		w.MvAddCh(2, 64, ACSRTee)
		w.MvAddCh(7, 64, ACSRTee)
		w.MvAddCh(height-3, 64, ACSRTee)
		w.MvPrint(height-2, 20, "Press any key to continue")
		w.AttrOn(ColorPair(theme.CyanOnDef))
		w.MvPrint(3, 2, "This windows show the list of parsed calls from a pcap file ")
		w.MvPrint(4, 2, "(Offline) or a live capture with libpcap functions (Online).")
		w.MvPrint(5, 2, "You can configure the columns shown in this screen and some")
		w.MvPrint(6, 2, "static filters using sipgreprc resource file.")
		w.AttrOff(ColorPair(theme.CyanOnDef))
		w.MvPrint(8, 2, "Available keys:")
		w.MvPrint(10, 2, "Esc/Q       Exit sipgrep.")
		w.MvPrint(11, 2, "Enter       Show selected calls message flow")
		w.MvPrint(12, 2, "Space       Select call")
		w.MvPrint(13, 2, "F1/h        Show this screen")
		w.MvPrint(14, 2, "F2/S        Save captured packages to a file")
		w.MvPrint(15, 2, "F3//        Display filtering (match string case insensitive)")
		w.MvPrint(16, 2, "F4/X        Show selected call-flow (Extended) if available")
		w.MvPrint(17, 2, "F5/Ctrl-L   Clear call list (can not be undone!)")
		w.MvPrint(18, 2, "R           Show selected call messages in raw mode")
		w.MvPrint(19, 2, "F7/F        Show filter options")
		w.MvPrint(20, 2, "F8/o        Show Settings")
		w.MvPrint(21, 2, "F10/t       Select displayed columns")
		w.MvPrint(22, 2, "i           Show capture statistics")
		w.MvPrint(23, 2, "p           Stop/Resume packet capture")
		w.MvPrint(24, 2, "F6/v        Open Media Inspector (RTP streams)")
	})
}

func (u *callListUI) addColumn(id sip.AttrID, attr, title string, width int) {
	u.columns = append(u.columns, callListColumn{id, attr, title, width})
}

func (u *callListUI) clear() {
	u.scroll.pos, u.curCall = -1, -1
	for _, c := range append([]*sip.Call(nil), u.group.Calls...) {
		u.group.Del(c)
	}
	if u.listWin != nil {
		u.listWin.Erase()
	}
}

func (u *callListUI) move(line int) {
	if u.curCall == line {
		return
	}
	listh := u.listWin.Height()
	if u.curCall < line {
		for u.curCall < line {
			if u.curCall+1 >= len(u.dcalls) {
				break
			}
			u.curCall++
			if u.curCall-u.scroll.pos == listh {
				u.scroll.pos++
			}
		}
	} else {
		for u.curCall > line {
			if u.curCall-1 < 0 {
				break
			}
			if u.curCall == u.scroll.pos {
				u.scroll.pos--
			}
			u.curCall--
		}
	}
}

func (u *callListUI) selectSortAttribute() {
	u.menuActive = true
	u.listWin = u.win.DerWin(u.height-6, u.width-12, 5, 12)
	u.scroll.win = u.listWin
	var items []string
	for _, c := range u.columns {
		items = append(items, sip.AttrName(c.id))
	}
	u.menuWin = u.win.DerWin(20, 15, 5, 0)
	u.menuWin.Erase()
	u.menu = &Menu{Items: items, Rows: u.menuWin.Height(), Win: u.menuWin,
		Fore: ColorPair(theme.DefOnBlue), Back: ANormal}
}
