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

const (
	fldFilterSIPFrom = iota
	fldFilterSIPTo
	fldFilterSrc
	fldFilterDst
	fldFilterCallID
	fldFilterXCallID
	fldFilterPayload
	fldFilterTransport
	fldFilterRegister
	fldFilterInvite
	fldFilterSubscribe
	fldFilterNotify
	fldFilterInfo
	fldFilterKDMQ
	fldFilterOptions
	fldFilterPublish
	fldFilterMessage
	fldFilterRefer
	fldFilterUpdate
	fldFilterCallSetup
	fldFilterInCall
	fldFilterCancelled
	fldFilterRejected
	fldFilterDiverted
	fldFilterBusy
	fldFilterCompleted
	fldFilterFilter
	fldFilterCancel
	fldFilterCount
)

// text fields and the filter they set
var filterTextFields = map[int]int{
	fldFilterSIPFrom:   sip.FilterSIPFrom,
	fldFilterSIPTo:     sip.FilterSIPTo,
	fldFilterSrc:       sip.FilterSource,
	fldFilterDst:       sip.FilterDestination,
	fldFilterCallID:    sip.FilterCallID,
	fldFilterXCallID:   sip.FilterXCallID,
	fldFilterPayload:   sip.FilterPayload,
	fldFilterTransport: sip.FilterTransport,
}

// checkbox fields: method fields and call state fields
var filterMethodFields = map[int]int{
	fldFilterRegister:  sip.MethodRegister,
	fldFilterInvite:    sip.MethodInvite,
	fldFilterSubscribe: sip.MethodSubscribe,
	fldFilterNotify:    sip.MethodNotify,
	fldFilterInfo:      sip.MethodInfo,
	fldFilterKDMQ:      sip.MethodKDMQ,
	fldFilterOptions:   sip.MethodOptions,
	fldFilterPublish:   sip.MethodPublish,
	fldFilterMessage:   sip.MethodMessage,
	fldFilterRefer:     sip.MethodRefer,
	fldFilterUpdate:    sip.MethodUpdate,
}

var filterStateFields = map[int]int{
	fldFilterCallSetup: sip.CallStateCallSetup,
	fldFilterInCall:    sip.CallStateInCall,
	fldFilterCancelled: sip.CallStateCancelled,
	fldFilterRejected:  sip.CallStateRejected,
	fldFilterDiverted:  sip.CallStateDiverted,
	fldFilterBusy:      sip.CallStateBusy,
	fldFilterCompleted: sip.CallStateCompleted,
}

// filterUI is the filter options dialog (ui_filter.c)
type filterUI struct {
	uiBase
	fields []*Field
	form   *Form
}

func (u *filterUI) create() {
	u.panelCreate(26, 50)
	f := make([]*Field, fldFilterCount)
	f[fldFilterSIPFrom] = NewField(1, 28, 3, 18)
	f[fldFilterSIPTo] = NewField(1, 28, 4, 18)
	f[fldFilterSrc] = NewField(1, 18, 5, 18)
	f[fldFilterDst] = NewField(1, 18, 6, 18)
	f[fldFilterCallID] = NewField(1, 28, 7, 18)
	f[fldFilterXCallID] = NewField(1, 28, 8, 18)
	f[fldFilterPayload] = NewField(1, 28, 9, 18)
	f[fldFilterTransport] = NewField(1, 28, 10, 18)
	left := []int{fldFilterRegister, fldFilterInvite, fldFilterSubscribe, fldFilterNotify, fldFilterInfo, fldFilterKDMQ}
	right := []int{fldFilterOptions, fldFilterPublish, fldFilterMessage, fldFilterRefer, fldFilterUpdate}
	for i, id := range left {
		f[id] = NewField(1, 1, 12+i, 15)
	}
	for i, id := range right {
		f[id] = NewField(1, 1, 12+i, 37)
	}
	sleft := []int{fldFilterCallSetup, fldFilterInCall, fldFilterCancelled, fldFilterRejected}
	sright := []int{fldFilterDiverted, fldFilterBusy, fldFilterCompleted}
	for i, id := range sleft {
		f[id] = NewField(1, 1, 19+i, 15)
	}
	for i, id := range sright {
		f[id] = NewField(1, 1, 19+i, 37)
	}
	f[fldFilterFilter] = NewField(1, 10, u.height-2, 11)
	f[fldFilterCancel] = NewField(1, 10, u.height-2, 30)
	for id := range filterTextFields {
		f[id].Back = AUnderline
	}
	f[fldFilterSrc].MaxLen = 46
	f[fldFilterDst].MaxLen = 46
	u.fields = f
	u.form = NewForm(f)
	u.form.Win = u.win

	method := sip.FilterGet(sip.FilterMethod)
	if method == "" {
		method = setting.Value(setting.FilterMethods)
	}
	callstates := sip.FilterGetCallStates()
	for id, typ := range filterTextFields {
		f[id].SetValue(sip.FilterGet(typ))
	}
	for id, m := range filterMethodFields {
		f[id].SetValue(mark(strings.Contains(strings.ToUpper(method), sip.MethodString(m))))
	}
	for id, st := range filterStateFields {
		f[id].SetValue(mark(callstates&sip.CallStateBit(st) != 0))
	}
	f[fldFilterFilter].SetValue("[ Filter ]")
	f[fldFilterCancel].SetValue("[ Cancel ]")
	u.form.SetCurrent(f[fldFilterSIPFrom])
	f[fldFilterSIPFrom].EndLine()
}

func (u *filterUI) destroy() { HideCursor() }

func (u *filterUI) redraw() bool { return false }

func (u *filterUI) resize() { u.recenter() }

func (u *filterUI) draw() error {
	win := u.win
	win.Erase()
	labels := []string{"SIP From:", "SIP To:", "Source:", "Destination:", "Call-ID:", "X-Call-ID:", "Payload:", "Transport:"}
	for i, l := range labels {
		win.MvPrint(3+i, 3, l)
	}
	for id, m := range filterMethodFields {
		fl := u.fields[id]
		win.MvPrintf(fl.Row, fl.Col-12, "%-10s [ ]", sip.MethodString(m))
	}
	for id, st := range filterStateFields {
		fl := u.fields[id]
		win.MvPrintf(fl.Row, fl.Col-12, "%-10s [ ]", sip.StateString(st))
	}
	win.MvPrint(1, 18, "Filter options")
	win.AttrSet(ColorPair(theme.BlueOnDef))
	titleFootBox(win)
	for _, y := range []int{11, 18} {
		win.HLine(y, 1, ACSHLine, 49)
		win.MvAddCh(y, 0, ACSLTee)
		win.MvAddCh(y, 49, ACSRTee)
	}
	win.AttrSet(ANormal)
	win.MvPrint(18, 3, " Call State ")

	u.fields[fldFilterFilter].Back = ANormal
	u.fields[fldFilterCancel].Back = ANormal
	cur := u.form.Current
	if cur == fldFilterFilter || cur == fldFilterCancel {
		u.fields[cur].Back = AReverse
	}
	u.form.Draw()
	if fl := u.form.CurrentField(); fl != nil && cur != fldFilterFilter && cur != fldFilterCancel {
		y, x := fl.CursorPos()
		ShowCursor(win.y+y, win.x+x)
	} else {
		HideCursor()
	}
	return nil
}

// mouseField returns the field clicked (labels included) or -1
func (u *filterUI) mouseField() int {
	y, x, ok := mousePos(u.win)
	if !ok {
		return -1
	}
	for id, fl := range u.fields {
		if y != fl.Row {
			continue
		}
		switch id {
		case fldFilterFilter, fldFilterCancel:
			if x >= fl.Col && x < fl.Col+fl.Width {
				return id
			}
		default:
			label := 3
			if fl.Col >= 25 {
				label = 25
			}
			end := fl.Col + fl.Width - 1
			if fl.Width == 1 {
				end = fl.Col + 1
			}
			if x >= label && x <= end {
				return id
			}
		}
	}
	return -1
}

func (u *filterUI) handleMouse(key int) int {
	if !lastMouse.click {
		return keyHandled
	}
	idx := u.mouseField()
	if idx < 0 {
		return keyHandled
	}
	u.form.SetCurrent(u.fields[idx])
	u.fields[idx].EndLine()
	if u.selectField(idx) {
		return keyHandled
	}
	return keyHandled
}

func (u *filterUI) handleKey(key int) int {
	idx := u.form.Current
	fl := u.form.CurrentField()
	_, editable := filterTextFields[idx]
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
		case keys.ActionSelect:
			if u.selectField(idx) {
				return keyHandled
			}
		case keys.ActionConfirm:
			if idx != fldFilterCancel {
				u.saveOptions()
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

// selectField toggles a checkbox or activates a button. Returns true if
// the dialog has been destroyed.
func (u *filterUI) selectField(idx int) bool {
	_, isMethod := filterMethodFields[idx]
	_, isState := filterStateFields[idx]
	switch {
	case isMethod || isState:
		fl := u.fields[idx]
		fl.SetValue(mark(fl.Value() != "*"))
	case idx == fldFilterCancel:
		uiDestroy(u)
		return true
	case idx == fldFilterFilter:
		u.saveOptions()
		uiDestroy(u)
		return true
	}
	return false
}

func (u *filterUI) saveOptions() {
	var methods []string
	var callstates uint
	for id := 0; id < fldFilterCount; id++ {
		value := strings.TrimSpace(u.fields[id].Value())
		if typ, ok := filterTextFields[id]; ok {
			if !sip.FilterSet(typ, value) {
				dialogRun("Invalid filter expression: %s", value)
			}
		}
		if m, ok := filterMethodFields[id]; ok && value == "*" {
			methods = append(methods, sip.MethodString(m))
		}
		if st, ok := filterStateFields[id]; ok && value == "*" {
			callstates |= sip.CallStateBit(st)
		}
	}
	filterMethodFromSetting(strings.Join(methods, ","))
	sip.FilterSetCallStates(callstates)
	sip.FilterResetCalls()
	panelPool[panelCallList].(*callListUI).clear()
}

func (u *filterUI) help() {}
