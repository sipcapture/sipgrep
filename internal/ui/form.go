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
)

// Field is a single line editable form field (subset of ncurses forms)
type Field struct {
	Row, Col, Width int
	buf             []rune
	cur             int
	off             int
	Back            Attr
	Fore            Attr
	Active          bool
	Visible         bool
	Page            int
	MaxLen          int
	// Choices for enum fields (cycled with Left/Right by the owner)
	Choices []string
	// static text fields (labels) are not editable
	Static bool
}

// NewField creates a field
func NewField(height, width, row, col int) *Field {
	return &Field{Row: row, Col: col, Width: width, Active: true, Visible: true, MaxLen: 1024}
}

// Value returns the field content without trailing spaces
func (f *Field) Value() string { return strings.TrimRight(string(f.buf), " ") }

// Buffer returns the raw field content
func (f *Field) Buffer() string { return string(f.buf) }

// SetValue sets the field content and moves cursor to the start
func (f *Field) SetValue(s string) {
	f.buf = []rune(s)
	if f.MaxLen > 0 && len(f.buf) > f.MaxLen {
		f.buf = f.buf[:f.MaxLen]
	}
	f.cur, f.off = 0, 0
}

func (f *Field) fix() {
	if f.cur < 0 {
		f.cur = 0
	}
	if f.cur > len(f.buf) {
		f.cur = len(f.buf)
	}
	if f.cur < f.off {
		f.off = f.cur
	}
	if f.Width > 0 && f.cur >= f.off+f.Width {
		f.off = f.cur - f.Width + 1
	}
}

// Insert inserts a character at cursor position
func (f *Field) Insert(r rune) {
	if f.MaxLen > 0 && len(f.buf) >= f.MaxLen {
		return
	}
	f.buf = append(f.buf, 0)
	copy(f.buf[f.cur+1:], f.buf[f.cur:])
	f.buf[f.cur] = r
	f.cur++
	f.fix()
}

// DelChar deletes the character at cursor
func (f *Field) DelChar() {
	if f.cur < len(f.buf) {
		f.buf = append(f.buf[:f.cur], f.buf[f.cur+1:]...)
	}
	f.fix()
}

// DelPrev deletes the character before cursor
func (f *Field) DelPrev() {
	if f.cur > 0 {
		f.cur--
		f.buf = append(f.buf[:f.cur], f.buf[f.cur+1:]...)
	}
	f.fix()
}

// Left moves the cursor left
func (f *Field) Left() { f.cur--; f.fix() }

// Right moves the cursor right
func (f *Field) Right() {
	if f.cur < len(f.buf) {
		f.cur++
	}
	f.fix()
}

// BegLine moves the cursor to the beginning
func (f *Field) BegLine() { f.cur = 0; f.fix() }

// EndLine moves the cursor to the end of text
func (f *Field) EndLine() { f.cur = len(strings.TrimRight(string(f.buf), " ")); f.fix() }

// ClrEol clears from cursor to end
func (f *Field) ClrEol() { f.buf = f.buf[:f.cur]; f.fix() }

// Clear clears the field
func (f *Field) Clear() { f.buf = nil; f.cur, f.off = 0, 0 }

// Draw draws the field into the window
func (f *Field) Draw(win *Window) {
	if !f.Visible {
		return
	}
	old := win.Attrs()
	win.AttrSet(f.Back | f.Fore)
	vis := f.buf
	if f.off < len(vis) {
		vis = vis[f.off:]
	} else {
		vis = nil
	}
	s := string(vis)
	win.MvPrint(f.Row, f.Col, padRight(s, f.Width))
	win.AttrSet(old)
}

// CursorPos returns the cursor position (window relative)
func (f *Field) CursorPos() (int, int) { return f.Row, f.Col + f.cur - f.off }

// Form is a set of fields with a current one
type Form struct {
	Fields  []*Field
	Current int
	Win     *Window
	Page    int
	posted  bool
}

// NewForm creates a form
func NewForm(fields []*Field) *Form { return &Form{Fields: fields} }

// CurrentField returns the current field
func (f *Form) CurrentField() *Field {
	if f.Current < 0 || f.Current >= len(f.Fields) {
		return nil
	}
	return f.Fields[f.Current]
}

// SetCurrent sets the current field
func (f *Form) SetCurrent(fl *Field) {
	for i, x := range f.Fields {
		if x == fl {
			f.Current = i
			f.Page = x.Page
			return
		}
	}
	f.Current = -1
}

// Index returns the index of the field
func (f *Form) Index(fl *Field) int {
	for i, x := range f.Fields {
		if x == fl {
			return i
		}
	}
	return -1
}

func (f *Form) usable(i int) bool {
	fl := f.Fields[i]
	return fl.Active && fl.Visible && !fl.Static
}

// Next moves to the next active field (wrapping, crossing pages)
func (f *Form) Next() {
	n := len(f.Fields)
	for i := 1; i <= n; i++ {
		j := (f.Current + i) % n
		if f.usable(j) {
			f.Current = j
			f.Page = f.Fields[j].Page
			return
		}
	}
}

// Prev moves to the previous active field
func (f *Form) Prev() {
	n := len(f.Fields)
	for i := 1; i <= n; i++ {
		j := ((f.Current-i)%n + n) % n
		if f.usable(j) {
			f.Current = j
			f.Page = f.Fields[j].Page
			return
		}
	}
}

// FirstOfPage moves to the first usable field of a page
func (f *Form) FirstOfPage(page int) {
	for i, fl := range f.Fields {
		if fl.Page == page && f.usable(i) {
			f.Current = i
			f.Page = page
			return
		}
	}
	f.Page = page
}

// Draw draws the visible fields of current page
func (f *Form) Draw() {
	for _, fl := range f.Fields {
		if fl.Page == f.Page {
			fl.Draw(f.Win)
		}
	}
}

// FieldAt returns the field at window position (or nearest on the line)
func (f *Form) FieldAt(y, x int) (*Field, bool) {
	var left, right *Field
	lcol, rcol := -1, 1<<30
	for i, fl := range f.Fields {
		if fl.Page != f.Page || !f.usable(i) {
			continue
		}
		if y != fl.Row {
			continue
		}
		if x >= fl.Col && x < fl.Col+fl.Width {
			return fl, true
		}
		if fl.Col < x && fl.Col > lcol {
			left, lcol = fl, fl.Col
		}
		if fl.Col > x && fl.Col < rcol {
			right, rcol = fl, fl.Col
		}
	}
	if left != nil {
		return left, false
	}
	return right, false
}

// Menu is a simple vertical item list
type Menu struct {
	Items   []string
	Desc    []string
	Current int
	Top     int
	Rows    int
	Win     *Window
	Fore    Attr
	Back    Attr
	Mark    string
}

// Down selects next item
func (m *Menu) Down() {
	if m.Current < len(m.Items)-1 {
		m.Current++
	}
	m.fix()
}

// Up selects previous item
func (m *Menu) Up() {
	if m.Current > 0 {
		m.Current--
	}
	m.fix()
}

// PageDown scrolls a page down
func (m *Menu) PageDown() {
	m.Current += m.Rows
	if m.Current >= len(m.Items) {
		m.Current = len(m.Items) - 1
	}
	m.fix()
}

// PageUp scrolls a page up
func (m *Menu) PageUp() {
	m.Current -= m.Rows
	if m.Current < 0 {
		m.Current = 0
	}
	m.fix()
}

func (m *Menu) fix() {
	if m.Current < m.Top {
		m.Top = m.Current
	}
	if m.Rows > 0 && m.Current >= m.Top+m.Rows {
		m.Top = m.Current - m.Rows + 1
	}
	if m.Top < 0 {
		m.Top = 0
	}
}

// Draw draws the menu items
func (m *Menu) Draw(width int) {
	for i := 0; i < m.Rows; i++ {
		idx := m.Top + i
		m.Win.AttrSet(m.Back)
		if idx >= len(m.Items) {
			m.Win.MvPrint(i, 0, strings.Repeat(" ", width))
			continue
		}
		text := m.Mark + m.Items[idx]
		if len(m.Desc) > idx && m.Desc[idx] != "" {
			text = padRight(text, 13) + " " + m.Desc[idx]
		}
		if idx == m.Current {
			m.Win.AttrSet(m.Fore)
		}
		m.Win.MvPrint(i, 0, padRight(text, width))
	}
	m.Win.AttrSet(ANormal)
}
