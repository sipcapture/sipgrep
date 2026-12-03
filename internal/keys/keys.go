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

// Package keys manages keybindings: the actions available in the user
// interface and the keys bound to each one of them.
package keys

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/sipcapture/sipgrep/internal/setting"
)

// Key codes. Printable keys are represented by its rune value. Control keys
// use the ASCII control code. Special keys use values over 0x10000.
const (
	Esc        = 27
	Enter      = 10
	Tab        = 9
	Backspace2 = 8
	Backspace3 = 127
	Space      = ' '

	special   = 0x110000
	Up        = special + 1
	Down      = special + 2
	Left      = special + 3
	Right     = special + 4
	DC        = special + 5 // Delete
	Backspace = special + 6
	NPage     = special + 7
	PPage     = special + 8
	Home      = special + 9
	End       = special + 10
	Resize    = special + 11
	Mouse     = special + 12
	BackTab   = special + 13
	Insert    = special + 14
	fbase     = special + 0x100
	ERR       = -1
)

// F returns the code of the function key n
func F(n int) int { return fbase + n }

// Ctrl returns the code of the control key for the given letter
func Ctrl(c rune) int { return int(c) - 64 }

// Action identifies a user interface action
type Action int

// Available actions
const (
	ActionPrintable Action = iota
	ActionUp
	ActionDown
	ActionLeft
	ActionRight
	ActionDelete
	ActionBackspace
	ActionNPage
	ActionPPage
	ActionHNPage
	ActionHPPage
	ActionBegin
	ActionEnd
	ActionPrevField
	ActionNextField
	ActionResizeScreen
	ActionClear
	ActionClearCalls
	ActionClearCallsSoft
	ActionToggleSyntax
	ActionCycleColor
	ActionCompress
	ActionShowHostnames
	ActionShowAlias
	ActionTogglePause
	ActionPrevScreen
	ActionShowHelp
	ActionShowRaw
	ActionMediaDashboard
	ActionShowFlow
	ActionShowFlowEx
	ActionShowFilters
	ActionShowColumns
	ActionShowSettings
	ActionShowStats
	ActionColumnMoveUp
	ActionColumnMoveDown
	ActionSDPInfo
	ActionDispFilter
	ActionSave
	ActionSelect
	ActionConfirm
	ActionToggleMedia
	ActionOnlyMedia
	ActionToggleRaw
	ActionIncreaseRaw
	ActionDecreaseRaw
	ActionResetRaw
	ActionOnlySDP
	ActionToggleHint
	ActionAutoscroll
	ActionSortPrev
	ActionSortNext
	ActionSortSwap
	ActionToggleTime
	ActionSaveAudio
	ActionSentinel
)

// MaxBindings is the max number of keys bound to an action
const MaxBindings = 5

// Binding stores keys bound to an action
type Binding struct {
	ID   Action
	Name string
	Keys []int
}

var bindings = []Binding{
	{ActionPrintable, "", nil},
	{ActionUp, "up", []int{Up, 'k'}},
	{ActionDown, "down", []int{Down, 'j'}},
	{ActionLeft, "left", []int{Left, 'h'}},
	{ActionRight, "right", []int{Right, 'l'}},
	{ActionDelete, "delete", []int{DC}},
	{ActionBackspace, "backspace", []int{Backspace, Backspace2, Backspace3}},
	{ActionNPage, "npage", []int{NPage, Ctrl('F')}},
	{ActionPPage, "ppage", []int{PPage, Ctrl('B')}},
	{ActionHNPage, "hnpage", []int{Ctrl('D')}},
	{ActionHPPage, "hppage", []int{Ctrl('U')}},
	{ActionBegin, "begin", []int{Home, Ctrl('A')}},
	{ActionEnd, "end", []int{End, Ctrl('E')}},
	{ActionPrevField, "pfield", []int{Up, BackTab}},
	{ActionNextField, "nfield", []int{Down, Tab}},
	{ActionResizeScreen, "", []int{Resize}},
	{ActionClear, "clear", []int{Ctrl('U'), Ctrl('W')}},
	{ActionClearCalls, "clearcalls", []int{F(5), Ctrl('L')}},
	{ActionClearCallsSoft, "clearcallssoft", []int{F(9)}},
	{ActionToggleSyntax, "togglesyntax", []int{F(8), 'C'}},
	{ActionCycleColor, "colormode", []int{'c'}},
	{ActionCompress, "compress", []int{'s'}},
	{ActionShowHostnames, "", nil},
	{ActionShowAlias, "togglealias", []int{'a'}},
	{ActionTogglePause, "pause", []int{'p'}},
	{ActionPrevScreen, "prevscreen", []int{Esc, 'q', 'Q'}},
	{ActionShowHelp, "help", []int{F(1), 'h', 'H', '?'}},
	{ActionShowRaw, "raw", []int{'R', 'r'}},
	{ActionMediaDashboard, "mediadashboard", []int{F(6), 'v'}},
	{ActionShowFlow, "flow", []int{Enter}},
	{ActionShowFlowEx, "flowex", []int{F(4), 'x'}},
	{ActionShowFilters, "filters", []int{F(7), 'f', 'F'}},
	{ActionShowColumns, "columns", []int{F(10), 't', 'T'}},
	{ActionShowSettings, "settings", []int{F(8), 'o', 'O'}},
	{ActionShowStats, "stats", []int{'i'}},
	{ActionColumnMoveUp, "columnup", []int{'-'}},
	{ActionColumnMoveDown, "columndown", []int{'+'}},
	{ActionSDPInfo, "sdpinfo", []int{F(2), 'd'}},
	{ActionDispFilter, "search", []int{F(3), '/', Tab}},
	{ActionSave, "save", []int{F(2), 's', 'S'}},
	{ActionSelect, "select", []int{Space}},
	{ActionConfirm, "confirm", []int{Enter}},
	{ActionToggleMedia, "togglemedia", []int{F(3), 'm'}},
	{ActionOnlyMedia, "onlymedia", []int{'M'}},
	{ActionToggleRaw, "rawpreview", []int{'t'}},
	{ActionIncreaseRaw, "morerawpreview", []int{'9'}},
	{ActionDecreaseRaw, "lessrawpreview", []int{'0'}},
	{ActionResetRaw, "resetrawpreview", []int{'T'}},
	{ActionOnlySDP, "onlysdp", []int{'D'}},
	{ActionToggleHint, "hintalt", []int{'K'}},
	{ActionAutoscroll, "autoscroll", []int{'A'}},
	{ActionSortPrev, "sortprev", []int{'<'}},
	{ActionSortNext, "sortnext", []int{'>'}},
	{ActionSortSwap, "sortswap", []int{'z'}},
	{ActionToggleTime, "toggletime", []int{'w'}},
	{ActionSaveAudio, "saveaudio", []int{'W'}},
}

func init() {
	setting.BindHook = func(action, key string, unbind bool) {
		if unbind {
			UnbindAction(ActionID(action), FromString(key))
		} else {
			BindAction(ActionID(action), FromString(key))
		}
	}
}

// Dump prints all keybindings
func Dump() {
	for i := 1; i < int(ActionSentinel); i++ {
		for _, k := range bindings[i].Keys {
			fmt.Printf("ActionID: %d\t ActionName: %-21s Key: %d (%s)\n",
				bindings[i].ID, bindings[i].Name, k, ToString(k))
		}
	}
}

// BindingData returns the binding of an action
func BindingData(action Action) *Binding {
	if action <= 0 || action >= ActionSentinel {
		return nil
	}
	return &bindings[action]
}

// BindAction binds a new key to an action
func BindAction(action Action, key int) {
	b := BindingData(action)
	if b == nil || len(b.Keys) >= MaxBindings || key == 0 {
		return
	}
	b.Keys = append(b.Keys, key)
}

// UnbindAction removes a key from an action
func UnbindAction(action Action, key int) {
	b := BindingData(action)
	if b == nil {
		return
	}
	keys := b.Keys[:0]
	for _, k := range b.Keys {
		if k != key {
			keys = append(keys, k)
		}
	}
	b.Keys = keys
}

// FindAction returns the next action (after start) bound to the given key,
// or ERR when there are no more actions for that key.
func FindAction(key int, start Action) Action {
	for i := int(start) + 1; i < int(ActionSentinel); i++ {
		if Action(i) == ActionPrintable && IsPrintable(key) {
			return ActionPrintable
		}
		for _, k := range bindings[i].Keys {
			if k == key {
				return bindings[i].ID
			}
		}
	}
	return ERR
}

// ActionID returns the action identified by name or -1
func ActionID(name string) Action {
	for i := 1; i < int(ActionSentinel); i++ {
		if bindings[i].Name != "" && strings.EqualFold(name, bindings[i].Name) {
			return bindings[i].ID
		}
	}
	return -1
}

// IsPrintable returns true for keys that can be written in a text field
func IsPrintable(key int) bool {
	return key == ' ' || (key > 32 && key <= 126) || (key > 160 && key < special && unicode.IsPrint(rune(key)))
}

// ToString returns a human readable representation of the key
func ToString(key int) string {
	switch {
	case key >= F(1) && key <= F(12):
		return "F" + strconv.Itoa(key-fbase)
	case key == Esc:
		return "Esc"
	case key == Enter:
		return "Enter"
	case key == ' ':
		return "Space"
	case key == Tab:
		return "Tab"
	case key > 0 && key < 27:
		return "^" + string(rune(key+64))
	case IsPrintable(key):
		return string(rune(key))
	}
	return ""
}

// FromString parses a key representation
func FromString(key string) int {
	if key == "" {
		return 0
	}
	r := []rune(key)
	if len(r) == 1 {
		return int(r[0])
	}
	switch {
	case key[0] == 'F':
		return F(setting.Atoi(key[1:]))
	case key[0] == '^':
		return Ctrl(unicode.ToUpper(r[1]))
	case len(key) > 5 && strings.EqualFold(key[:5], "Ctrl-"):
		return Ctrl(unicode.ToUpper(r[5]))
	case strings.EqualFold(key, "Esc"):
		return Esc
	case strings.EqualFold(key, "Space"):
		return ' '
	case strings.EqualFold(key, "Enter"):
		return Enter
	}
	return 0
}

// ActionKeyString returns the key string to display for an action
func ActionKeyString(action Action) string {
	return ToString(ActionKey(action))
}

// ActionKey returns the main key of an action (or the alternative one if
// alternative keybinding hints are enabled)
func ActionKey(action Action) int {
	b := BindingData(action)
	if b == nil || len(b.Keys) == 0 {
		return -1
	}
	if setting.Enabled(setting.AltKeyHint) && len(b.Keys) > 1 {
		return b.Keys[1]
	}
	return b.Keys[0]
}
