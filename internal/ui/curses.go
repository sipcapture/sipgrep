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

// A tiny subset of the ncurses/panel API implemented on top of tcell. It
// keeps the original sngrep drawing code structure (windows, subwindows,
// panels, attributes and color pairs) so panels can be ported faithfully.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/mattn/go-runewidth"

	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/theme"
)

// Attr is a cell attribute: color pair in the lowest byte plus flags
type Attr uint32

// Attributes
const (
	ANormal    Attr = 0
	ABold      Attr = 1 << 8
	AReverse   Attr = 1 << 9
	AUnderline Attr = 1 << 10
	ADim       Attr = 1 << 11
	pairMask   Attr = 0xff
)

// Line drawing characters
const (
	ACSHLine    = '─'
	ACSVLine    = '│'
	ACSULCorner = '┌'
	ACSURCorner = '┐'
	ACSLLCorner = '└'
	ACSLRCorner = '┘'
	ACSLTee     = '├'
	ACSRTee     = '┤'
	ACSTTee     = '┬'
	ACSBTee     = '┴'
	ACSPlus     = '┼'
	ACSCKBoard  = '▒'
	ACSDiamond  = '◆'
	ACSUArrow   = '↑'
	ACSDArrow   = '↓'
	ACSRArrow   = '→'
	ACSLArrow   = '←'
	ACSBullet   = '·'
	ACSBlock    = '█'
)

// ColorPair returns the attribute for a color pair
func ColorPair(p theme.Pair) Attr { return Attr(p) }

// wideCont marks the cell covered by the right half of a double width rune
const wideCont rune = -1

// runeWidth returns the number of terminal columns used by r
func runeWidth(r rune) int {
	if r < 0x80 {
		return 1
	}
	return runewidth.RuneWidth(r)
}

type cell struct {
	r rune
	a Attr
}

// Window is a drawable area. Subwindows share the buffer of their root.
type Window struct {
	root   *Window
	buf    []cell
	oy, ox int // offset in root buffer
	y, x   int // screen position
	h, w   int
	cy, cx int
	attr   Attr
	bkgd   Attr
}

// NewWin creates a new window at screen position y, x
func NewWin(h, w, y, x int) *Window {
	if h < 1 {
		h = 1
	}
	if w < 1 {
		w = 1
	}
	win := &Window{h: h, w: w, y: y, x: x}
	win.root = win
	win.buf = make([]cell, h*w)
	win.Erase()
	return win
}

// DerWin creates a subwindow relative to parent
func (w *Window) DerWin(h, wd, y, x int) *Window {
	if y < 0 {
		y = 0
	}
	if x < 0 {
		x = 0
	}
	if y+h > w.h {
		h = w.h - y
	}
	if x+wd > w.w {
		wd = w.w - x
	}
	if h < 1 {
		h = 1
	}
	if wd < 1 {
		wd = 1
	}
	sub := &Window{root: w.root, oy: w.oy + y, ox: w.ox + x, y: w.y + y, x: w.x + x, h: h, w: wd, bkgd: w.bkgd}
	return sub
}

// MaxYX returns window height and width
func (w *Window) MaxYX() (int, int) { return w.h, w.w }

// Height returns the window height
func (w *Window) Height() int { return w.h }

// Width returns the window width
func (w *Window) Width() int { return w.w }

// BegYX returns the screen position of the window
func (w *Window) BegYX() (int, int) { return w.y, w.x }

func (w *Window) set(y, x int, r rune, a Attr) {
	if y < 0 || x < 0 || y >= w.h || x >= w.w {
		return
	}
	root := w.root
	ry, rx := w.oy+y, w.ox+x
	if ry >= root.h || rx >= root.w {
		return
	}
	root.buf[ry*root.w+rx] = cell{r, a}
}

func (w *Window) get(y, x int) cell {
	root := w.root
	ry, rx := w.oy+y, w.ox+x
	if y < 0 || x < 0 || y >= w.h || x >= w.w || ry >= root.h || rx >= root.w {
		return cell{' ', 0}
	}
	return root.buf[ry*root.w+rx]
}

// Attr helpers
func (w *Window) AttrOn(a Attr) {
	if a&pairMask != 0 {
		w.attr &^= pairMask
	}
	w.attr |= a
}

// AttrOff disables attributes
func (w *Window) AttrOff(a Attr) {
	w.attr &^= a &^ pairMask
	if a&pairMask != 0 {
		w.attr &^= pairMask
	}
}

// AttrSet sets the attributes
func (w *Window) AttrSet(a Attr) { w.attr = a }

// Attrs returns the current attributes
func (w *Window) Attrs() Attr { return w.attr }

// Bkgd sets the window background attribute and repaints blank cells
func (w *Window) Bkgd(a Attr) {
	w.bkgd = a
	for y := 0; y < w.h; y++ {
		for x := 0; x < w.w; x++ {
			c := w.get(y, x)
			if c.a&pairMask == 0 {
				c.a |= a & pairMask
			}
			w.set(y, x, c.r, c.a)
		}
	}
}

// Erase clears the window
func (w *Window) Erase() {
	for y := 0; y < w.h; y++ {
		for x := 0; x < w.w; x++ {
			w.set(y, x, ' ', w.bkgd)
		}
	}
	w.cy, w.cx = 0, 0
}

// Clear clears the window
func (w *Window) Clear() { w.Erase() }

// ClrToEol clears from cursor to end of line
func (w *Window) ClrToEol() {
	for x := w.cx; x < w.w; x++ {
		w.set(w.cy, x, ' ', w.bkgd)
	}
}

// Move moves the cursor
func (w *Window) Move(y, x int) { w.cy, w.cx = y, x }

// GetYX returns the cursor position
func (w *Window) GetYX() (int, int) { return w.cy, w.cx }

func (w *Window) effAttr(a Attr) Attr {
	if a&pairMask == 0 {
		a |= w.bkgd & pairMask
	}
	return a
}

// AddCh writes a character at cursor position (ncurses waddch semantics)
func (w *Window) AddCh(r rune) bool {
	if w.cy < 0 || w.cy >= w.h || w.cx < 0 {
		return false
	}
	switch r {
	case '\n':
		w.ClrToEol()
		w.cy++
		w.cx = 0
		return w.cy < w.h
	case '\r':
		w.cx = 0
		return true
	case '\t':
		n := 8 - w.cx%8
		for i := 0; i < n; i++ {
			if !w.AddCh(' ') {
				return false
			}
		}
		return true
	}
	if r < 32 && r >= 0 {
		return w.AddCh('^') && w.AddCh(r+64)
	}
	width := runeWidth(r)
	if width == 0 {
		// combining and other zero width characters are not drawn
		return true
	}
	if w.cx >= w.w || (width == 2 && w.cx+1 >= w.w) {
		if width == 2 && w.cx < w.w {
			w.set(w.cy, w.cx, ' ', w.effAttr(w.attr))
		}
		w.cx = 0
		w.cy++
		if w.cy >= w.h {
			w.cy = w.h - 1
			return false
		}
	}
	w.set(w.cy, w.cx, r, w.effAttr(w.attr))
	w.cx++
	if width == 2 {
		w.set(w.cy, w.cx, wideCont, w.effAttr(w.attr))
		w.cx++
	}
	if w.cx >= w.w {
		if w.cy+1 >= w.h {
			w.cx = w.w - 1
			return false
		}
		w.cx = 0
		w.cy++
	}
	return true
}

// AddChAttr writes a character with explicit attributes
func (w *Window) AddChAttr(r rune, a Attr) {
	old := w.attr
	w.attr = a
	w.AddCh(r)
	w.attr = old
}

// MvAddCh moves and writes a character
func (w *Window) MvAddCh(y, x int, r rune) {
	w.Move(y, x)
	w.AddCh(r)
}

// AddStr writes a string at cursor position
func (w *Window) AddStr(s string) {
	for _, r := range s {
		if !w.AddCh(r) {
			return
		}
	}
}

// AddNStr writes at most n characters of s
func (w *Window) AddNStr(s string, n int) {
	for _, r := range s {
		if n <= 0 {
			return
		}
		n--
		if !w.AddCh(r) {
			return
		}
	}
}

// MvPrint moves the cursor and writes a string
func (w *Window) MvPrint(y, x int, s string) {
	w.Move(y, x)
	w.AddStr(s)
}

// MvPrintf moves the cursor and writes a formatted string
func (w *Window) MvPrintf(y, x int, format string, args ...interface{}) {
	w.MvPrint(y, x, fmt.Sprintf(format, args...))
}

// Printf writes a formatted string at cursor position
func (w *Window) Printf(format string, args ...interface{}) {
	w.AddStr(fmt.Sprintf(format, args...))
}

// HLine draws an horizontal line from (y, x) of n characters
func (w *Window) HLine(y, x int, r rune, n int) {
	for i := 0; i < n && x+i < w.w; i++ {
		w.set(y, x+i, r, w.effAttr(w.attr))
	}
}

// VLine draws a vertical line from (y, x) of n characters
func (w *Window) VLine(y, x int, r rune, n int) {
	for i := 0; i < n && y+i < w.h; i++ {
		w.set(y+i, x, r, w.effAttr(w.attr))
	}
}

// Box draws a border around the window
func (w *Window) Box() {
	a := w.effAttr(w.attr)
	for x := 1; x < w.w-1; x++ {
		w.set(0, x, ACSHLine, a)
		w.set(w.h-1, x, ACSHLine, a)
	}
	for y := 1; y < w.h-1; y++ {
		w.set(y, 0, ACSVLine, a)
		w.set(y, w.w-1, ACSVLine, a)
	}
	w.set(0, 0, ACSULCorner, a)
	w.set(0, w.w-1, ACSURCorner, a)
	w.set(w.h-1, 0, ACSLLCorner, a)
	w.set(w.h-1, w.w-1, ACSLRCorner, a)
}

// CharAt returns the rune at the given position (mvwinch)
func (w *Window) CharAt(y, x int) rune { return w.get(y, x).r }

// ChgAt changes the attributes of n cells from (y, x) (mvwchgat)
func (w *Window) ChgAt(y, x, n int, a Attr) {
	if n < 0 {
		n = w.w - x
	}
	for i := 0; i < n && x+i < w.w; i++ {
		c := w.get(y, x+i)
		w.set(y, x+i, c.r, w.effAttr(a))
	}
}

// Contains returns true if screen position is inside the window and the
// position relative to the window (wmouse_trafo)
func (w *Window) Contains(sy, sx int) (int, int, bool) {
	y, x := sy-w.y, sx-w.x
	return y, x, y >= 0 && x >= 0 && y < w.h && x < w.w
}

// ---- Panels ----

// Panel is a window in the panel stack
type Panel struct {
	win    *Window
	hidden bool
}

var panels []*Panel

// NewPanel creates a panel on top of the stack
func NewPanel(w *Window) *Panel {
	p := &Panel{win: w}
	panels = append(panels, p)
	return p
}

// Window returns the panel window
func (p *Panel) Window() *Window { return p.win }

// Del removes the panel from the stack
func (p *Panel) Del() {
	for i, x := range panels {
		if x == p {
			panels = append(panels[:i], panels[i+1:]...)
			return
		}
	}
}

// Top moves the panel to the top of the stack
func (p *Panel) Top() {
	p.Del()
	panels = append(panels, p)
	p.hidden = false
}

// Hide hides the panel
func (p *Panel) Hide() { p.hidden = true }

// Show shows the panel
func (p *Panel) Show() { p.Top() }

// Replace changes the panel window
func (p *Panel) Replace(w *Window) { p.win = w }

// Move moves the panel window to a new screen position
func (p *Panel) Move(y, x int) {
	p.win.y, p.win.x = y, x
}

// panelBelow returns the panel below p (top panel if p is nil)
func panelBelow(p *Panel) *Panel {
	start := len(panels) - 1
	if p != nil {
		start = -1
		for i, x := range panels {
			if x == p {
				start = i - 1
			}
		}
	}
	for i := start; i >= 0; i-- {
		if !panels[i].hidden {
			return panels[i]
		}
	}
	return nil
}

// ---- Screen ----

var (
	scr        tcell.Screen
	pairStyles [theme.PairCount]tcell.Style
	hasColors  = true
	// overlay windows drawn over all panels (dialogs)
	overlays []*Window
	events   = make(chan tcell.Event, 1024)
	quitPoll = make(chan struct{})
)

// Lines returns the screen height
func Lines() int {
	_, h := scr.Size()
	return h
}

// Cols returns the screen width
func Cols() int {
	w, _ := scr.Size()
	return w
}

type colorTheme struct {
	name   string
	barFg  int
	accent [8]int
	bar    [8]int
}

var colorThemes = []colorTheme{
	{"modern", 255, [8]int{235, 204, 114, 221, 75, 176, 80, 255}, [8]int{235, 131, 65, 136, 61, 96, 31, 250}},
	{"professional", 255, [8]int{236, 167, 108, 179, 110, 139, 109, 255}, [8]int{236, 88, 22, 94, 240, 53, 67, 252}},
	{"simple", 234, [8]int{234, 203, 150, 223, 153, 182, 152, 255}, [8]int{234, 203, 150, 223, 245, 182, 248, 252}},
}

const (
	colorBlack = iota
	colorRed
	colorGreen
	colorYellow
	colorBlue
	colorMagenta
	colorCyan
	colorWhite
)

func initColors() {
	var th *colorTheme
	if scr.Colors() >= 256 {
		for i := range colorThemes {
			if setting.HasValue(setting.Theme, colorThemes[i].name) {
				th = &colorThemes[i]
			}
		}
	}
	hasColors = scr.Colors() >= 8
	col := func(c int) tcell.Color {
		if c < 0 {
			return tcell.ColorDefault
		}
		return tcell.PaletteColor(c)
	}
	var accent, bar [8]tcell.Color
	for i := 0; i < 8; i++ {
		accent[i], bar[i] = col(i), col(i)
		if th != nil {
			accent[i], bar[i] = col(th.accent[i]), col(th.bar[i])
		}
	}
	fg, bg := tcell.ColorDefault, tcell.ColorDefault
	if th == nil && setting.HasValue(setting.Background, "dark") {
		fg, bg = col(colorWhite), col(colorBlack)
	}
	// Custom colors from the configuration (sngrep #435) replace those of
	// the theme
	custom := func(id setting.ID, c *tcell.Color) {
		if v, ok := ParseColor(setting.Value(id)); ok {
			*c = v
		}
	}
	custom(setting.ThemeFg, &fg)
	custom(setting.ThemeBg, &bg)
	barFg := fg
	if th != nil {
		barFg = col(th.barFg)
	}
	custom(setting.ThemeBarFg, &barFg)
	customList := func(id setting.ID, cs *[8]tcell.Color) {
		for i, v := range strings.Split(setting.Value(id), ",") {
			if i >= len(cs) {
				break
			}
			if c, ok := ParseColor(v); ok {
				cs[i] = c
			}
		}
	}
	customList(setting.ThemeAccent, &accent)
	customList(setting.ThemeBar, &bar)

	def := tcell.StyleDefault.Foreground(fg).Background(bg)
	scr.SetStyle(def)
	pair := func(f, b tcell.Color) tcell.Style { return tcell.StyleDefault.Foreground(f).Background(b) }
	pairStyles[theme.Default] = def
	pairStyles[theme.CyanOnDef] = pair(accent[colorCyan], bg)
	pairStyles[theme.YellowOnDef] = pair(accent[colorYellow], bg)
	pairStyles[theme.MagentaOnDef] = pair(accent[colorMagenta], bg)
	pairStyles[theme.GreenOnDef] = pair(accent[colorGreen], bg)
	pairStyles[theme.RedOnDef] = pair(accent[colorRed], bg)
	pairStyles[theme.BlueOnDef] = pair(accent[colorBlue], bg)
	pairStyles[theme.WhiteOnDef] = pair(accent[colorWhite], bg)
	pairStyles[theme.DefOnCyan] = pair(barFg, bar[colorCyan])
	pairStyles[theme.DefOnBlue] = pair(barFg, bar[colorBlue])
	pairStyles[theme.WhiteOnBlue] = pair(accent[colorWhite], bar[colorBlue])
	pairStyles[theme.BlackOnCyan] = pair(accent[colorBlack], bar[colorCyan])
	pairStyles[theme.WhiteOnCyan] = pair(accent[colorWhite], bar[colorCyan])
	pairStyles[theme.YellowOnCyan] = pair(accent[colorYellow], bar[colorCyan])
	pairStyles[theme.BlueOnCyan] = pair(accent[colorBlue], bar[colorCyan])
	pairStyles[theme.BlueOnWhite] = pair(accent[colorBlue], bar[colorWhite])
	pairStyles[theme.CyanOnWhite] = pair(accent[colorCyan], bar[colorWhite])
	pairStyles[theme.CyanOnBlack] = pair(accent[colorCyan], bar[colorBlack])
}

// ParseColor parses a color of the configuration: a palette number
// (0-255), a color name ("red", "darkorange", "default") or "#rrggbb".
// ok is false for an empty or unknown value.
func ParseColor(v string) (tcell.Color, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return tcell.ColorDefault, false
	}
	if v == "default" || v == "none" {
		return tcell.ColorDefault, true
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 || n > 255 {
			return tcell.ColorDefault, false
		}
		return tcell.PaletteColor(n), true
	}
	if c := tcell.GetColor(v); c != tcell.ColorDefault {
		return c, true
	}
	return tcell.ColorDefault, false
}

func styleOf(a Attr) tcell.Style {
	p := int(a & pairMask)
	var st tcell.Style
	if hasColors && p < len(pairStyles) {
		st = pairStyles[p]
	} else {
		st = pairStyles[theme.Default]
	}
	if a&ABold != 0 {
		st = st.Bold(true)
	}
	if a&AReverse != 0 {
		st = st.Reverse(true)
	}
	if a&AUnderline != 0 {
		st = st.Underline(true)
	}
	if a&ADim != 0 {
		st = st.Dim(true)
	}
	return st
}

// cursor position to display (-1 hidden)
var cursorY, cursorX = -1, -1

// ShowCursor sets the terminal cursor position (screen coordinates)
func ShowCursor(y, x int) { cursorY, cursorX = y, x }

// HideCursor hides the terminal cursor
func HideCursor() { cursorY, cursorX = -1, -1 }

func blit(w *Window) {
	for y := 0; y < w.h; y++ {
		for x := 0; x < w.w; x++ {
			c := w.get(y, x)
			r := c.r
			switch {
			case r == 0:
				r = ' '
			case r == wideCont:
				if x > 0 && runeWidth(w.get(y, x-1).r) == 2 {
					// drawn by the double width rune on its left
					continue
				}
				r = ' '
			case r >= 0x80 && runeWidth(r) == 2:
				if x+1 >= w.w || w.get(y, x+1).r != wideCont {
					// right half was overwritten or clipped
					r = ' '
				}
			}
			scr.SetContent(w.x+x, w.y+y, r, nil, styleOf(c.a))
		}
	}
}

// DoUpdate composites all panels and overlays to the screen
func DoUpdate() {
	scr.Clear()
	for _, p := range panels {
		if !p.hidden {
			blit(p.win)
		}
	}
	for _, o := range overlays {
		blit(o)
	}
	if cursorY >= 0 {
		scr.ShowCursor(cursorX, cursorY)
	} else {
		scr.HideCursor()
	}
	scr.Show()
}

// pushOverlay displays a window over all panels
func pushOverlay(w *Window) { overlays = append(overlays, w) }

// popOverlay removes an overlay window
func popOverlay(w *Window) {
	for i, o := range overlays {
		if o == w {
			overlays = append(overlays[:i], overlays[i+1:]...)
			return
		}
	}
}

// Init initializes the terminal
// newScreen creates the terminal screen (replaced by tests)
var newScreen = terminalScreen

// legacyTerm reports terminal types that today's terminal emulators only
// claim for compatibility: their terminfo entries have padding delays
// (the interface stalls drawing them) and lack keys like Home and End
// (their escape sequences were read as Esc, asking to quit)
func legacyTerm(term string) bool {
	for _, p := range []string{"vt52", "vt100", "vt102", "vt200", "vt220", "vt320", "vt400", "vt420"} {
		if term == p || strings.HasPrefix(term, p+"-") {
			return true
		}
	}
	return false
}

// terminalScreen creates the screen for the TERM terminal type, falling
// back to xterm for legacy and unknown types
func terminalScreen() (tcell.Screen, error) {
	term := os.Getenv("TERM")
	if term == "dumb" {
		return nil, fmt.Errorf("terminal %q can't display the interface (use -N, or set TERM)", term)
	}
	if term == "" || legacyTerm(term) {
		os.Setenv("TERM", "xterm")
	}
	s, err := tcell.NewScreen()
	if err != nil && term != "" && !legacyTerm(term) {
		// Unknown terminal type: most emulators understand xterm
		os.Setenv("TERM", "xterm")
		s, err = tcell.NewScreen()
	}
	return s, err
}

func cursesInit() error {
	s, err := newScreen()
	if err != nil {
		return fmt.Errorf("Unable to initialize ncurses mode: %v", err)
	}
	if err := s.Init(); err != nil {
		return fmt.Errorf("Unable to initialize ncurses mode: %v", err)
	}
	scr = s
	quitPoll = make(chan struct{})
	initColors()
	scr.HideCursor()
	go func() {
		for {
			ev := s.PollEvent()
			if ev == nil {
				return
			}
			select {
			case events <- ev:
			case <-quitPoll:
				return
			}
		}
	}()
	return nil
}

func cursesDeinit() {
	if scr != nil {
		close(quitPoll)
		scr.Fini()
		scr = nil
	}
}

// ---- Input ----

type mouseEvent struct {
	y, x        int
	click       bool
	doubleClick bool
	wheelUp     bool
	wheelDown   bool
}

var (
	lastMouse      mouseEvent
	mouseEnabled   bool
	mousePressed   bool
	lastClickTime  time.Time
	lastClickY     int
	lastClickX     int
	pendingKeys    []int
	pendingPasteRs []rune
)

func setMouse(enable bool) {
	if enable == mouseEnabled {
		return
	}
	mouseEnabled = enable
	if enable {
		scr.EnableMouse(tcell.MouseButtonEvents)
	} else {
		scr.DisableMouse()
	}
}

func translateKey(ev *tcell.EventKey) int {
	k := ev.Key()
	switch k {
	case tcell.KeyRune:
		r := ev.Rune()
		if ev.Modifiers()&tcell.ModAlt != 0 {
			pendingKeys = append(pendingKeys, int(r))
			return keys.Esc
		}
		return int(r)
	case tcell.KeyEnter:
		return keys.Enter
	case tcell.KeyTab:
		return keys.Tab
	case tcell.KeyBacktab:
		return keys.BackTab
	case tcell.KeyBackspace:
		return keys.Backspace2
	case tcell.KeyBackspace2:
		return keys.Backspace3
	case tcell.KeyEscape:
		return keys.Esc
	case tcell.KeyUp:
		return keys.Up
	case tcell.KeyDown:
		return keys.Down
	case tcell.KeyLeft:
		return keys.Left
	case tcell.KeyRight:
		return keys.Right
	case tcell.KeyHome:
		return keys.Home
	case tcell.KeyEnd:
		return keys.End
	case tcell.KeyPgUp:
		return keys.PPage
	case tcell.KeyPgDn:
		return keys.NPage
	case tcell.KeyDelete:
		return keys.DC
	case tcell.KeyInsert:
		return keys.Insert
	}
	if k >= tcell.KeyF1 && k <= tcell.KeyF64 {
		return keys.F(int(k-tcell.KeyF1) + 1)
	}
	if k >= tcell.KeyCtrlA && k <= tcell.KeyCtrlZ {
		return int(k)
	}
	if k < 32 {
		return int(k)
	}
	return keys.ERR
}

func translateMouse(ev *tcell.EventMouse) int {
	x, y := ev.Position()
	b := ev.Buttons()
	m := mouseEvent{y: y, x: x}
	switch {
	case b&tcell.WheelUp != 0:
		m.wheelUp = true
	case b&tcell.WheelDown != 0:
		m.wheelDown = true
	case b&tcell.Button1 != 0:
		mousePressed = true
		return keys.ERR
	case b == tcell.ButtonNone:
		if !mousePressed {
			return keys.ERR
		}
		mousePressed = false
		m.click = true
		now := time.Now()
		if now.Sub(lastClickTime) < 400*time.Millisecond && lastClickY == y && lastClickX == x {
			m.doubleClick = true
			lastClickTime = time.Time{}
		} else {
			lastClickTime = now
		}
		lastClickY, lastClickX = y, x
	default:
		return keys.ERR
	}
	lastMouse = m
	return keys.Mouse
}

// getch waits for a key up to timeout (0: forever). Returns keys.ERR on timeout.
func getch(timeout time.Duration) int {
	if len(pendingKeys) > 0 {
		k := pendingKeys[0]
		pendingKeys = pendingKeys[1:]
		return k
	}
	var tc <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		tc = t.C
	}
	for {
		select {
		case ev := <-events:
			switch e := ev.(type) {
			case *tcell.EventKey:
				if k := translateKey(e); k != keys.ERR {
					return k
				}
			case *tcell.EventResize:
				scr.Sync()
				return keys.Resize
			case *tcell.EventMouse:
				if k := translateMouse(e); k != keys.ERR {
					return k
				}
			case *tcell.EventInterrupt:
				return keys.ERR
			}
		case <-tc:
			return keys.ERR
		}
	}
}

// mousePos returns the last mouse event position relative to window
func mousePos(w *Window) (int, int, bool) {
	if w == nil {
		return 0, 0, false
	}
	return w.Contains(lastMouse.y, lastMouse.x)
}

// padRight pads/truncates s to n columns
func padRight(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) >= n {
		return string(r[:n])
	}
	return s + strings.Repeat(" ", n-len(r))
}

// truncate returns at most n runes of s
func truncate(s string, n int) string {
	if n < 0 {
		n = 0
	}
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// CopyWin copies the src area starting at (sy, sx) into dst rectangle
// (dminrow, dmincol) - (dmaxrow, dmaxcol) (ncurses copywin, overwrite mode)
func CopyWin(src, dst *Window, sy, sx, dminrow, dmincol, dmaxrow, dmaxcol int) {
	for y := dminrow; y <= dmaxrow; y++ {
		for x := dmincol; x <= dmaxcol; x++ {
			c := src.get(sy+y-dminrow, sx+x-dmincol)
			dst.set(y, x, c.r, c.a)
		}
	}
}
