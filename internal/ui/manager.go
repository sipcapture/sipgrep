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
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/media"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

// Key handler return values
const (
	keyHandled    = 0
	keyNotHandled = -1
	keyPropagated = -2
)

// Panel types
const (
	panelCallList = iota
	panelCallFlow
	panelCallRaw
	panelFilter
	panelSave
	panelMsgDiff
	panelColumnSelect
	panelSettings
	panelStats
	panelMediaDashboard
	panelSaveAudio
	panelCount
)

const (
	refreshInterval = 200 * time.Millisecond
	dialogMaxWidth  = 100
	dialogMinWidth  = 40
)

type bindingArea struct {
	start, end, key int
}

// uiBase holds the common panel state (sngrep ui_t)
type uiBase struct {
	typ      int
	panel    *Panel
	win      *Window
	height   int
	width    int
	x, y     int
	changed  bool
	bindings []bindingArea
}

func (b *uiBase) base() *uiBase { return b }

// panelUI is implemented by all panels
type panelUI interface {
	base() *uiBase
	create()
	destroy()
	redraw() bool
	draw() error
	resize()
	handleKey(key int) int
	handleMouse(key int) int
	help()
}

var panelPool [panelCount]panelUI

func init() { resetPanels() }

// resetPanels creates the panel singletons and empties the panel stack
func resetPanels() {
	panels = nil
	overlays = nil
	panelPool = [panelCount]panelUI{
		&callListUI{uiBase: uiBase{typ: panelCallList}},
		&callFlowUI{uiBase: uiBase{typ: panelCallFlow}},
		&callRawUI{uiBase: uiBase{typ: panelCallRaw}},
		&filterUI{uiBase: uiBase{typ: panelFilter}},
		&saveUI{uiBase: uiBase{typ: panelSave}},
		&msgDiffUI{uiBase: uiBase{typ: panelMsgDiff}},
		&columnSelectUI{uiBase: uiBase{typ: panelColumnSelect}},
		&settingsUI{uiBase: uiBase{typ: panelSettings}},
		&statsUI{uiBase: uiBase{typ: panelStats}},
		&mediaDashboardUI{uiBase: uiBase{typ: panelMediaDashboard}},
		&saveAudioUI{uiBase: uiBase{typ: panelSaveAudio}},
	}
}

var (
	terminateMu sync.Mutex
	terminated  bool
)

// Terminate requests the interface to exit (SIGTERM and friends)
func Terminate() {
	terminateMu.Lock()
	terminated = true
	terminateMu.Unlock()
}

func wasTerminated() bool {
	terminateMu.Lock()
	defer terminateMu.Unlock()
	return terminated
}

// Run initializes the terminal and runs the interface until exit
func Run(mediaOnly bool) (err error) {
	resetPanels()
	if err := cursesInit(); err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			cursesDeinit()
			fmt.Fprintf(os.Stderr, "sipgrep: interface error: %v\n", r)
			panic(r)
		}
		cursesDeinit()
	}()
	sip.CallListSearchText = func(c *sip.Call) string {
		return panelPool[panelCallList].(*callListUI).searchText(c)
	}
	if mediaOnly {
		createPanel(panelMediaDashboard)
	} else {
		createPanel(panelCallList)
	}
	return waitForInput()
}

func findByType(t int) panelUI { return panelPool[t] }

func findByPanel(p *Panel) panelUI {
	if p == nil {
		return nil
	}
	for _, u := range panelPool {
		if u.base().panel == p {
			return u
		}
	}
	return nil
}

func createPanel(t int) panelUI { return uiCreate(findByType(t)) }

func uiCreate(u panelUI) panelUI {
	b := u.base()
	if b.panel == nil {
		u.create()
	} else {
		b.panel.Top()
	}
	b.changed = true
	return u
}

func uiDestroy(u panelUI) {
	if u == nil {
		return
	}
	b := u.base()
	if b.panel == nil {
		return
	}
	b.panel.Hide()
	u.destroy()
	b.panel.Del()
	b.panel = nil
}

func drawRedraw(u panelUI) bool {
	b := u.base()
	if b.panel == nil {
		return false
	}
	if b.changed {
		b.changed = false
		return true
	}
	return u.redraw()
}

func uiHandleKey(u panelUI, key int) int {
	h := u.handleKey(key)
	u.base().changed = true
	return h
}

func uiHandleMouse(u panelUI, key int) int {
	h := u.handleMouse(key)
	u.base().changed = true
	return h
}

// panelCreate creates the panel window centered in the screen
func (b *uiBase) panelCreate(height, width int) {
	b.width, b.height = width, height
	b.x, b.y = 0, 0
	if b.height != Lines() {
		b.x = (Lines() - height) / 2
	}
	if b.width != Cols() {
		b.y = (Cols() - width) / 2
	}
	b.win = NewWin(height, width, b.x, b.y)
	b.panel = NewPanel(b.win)
}

func (b *uiBase) setTitle(title string) {
	if !hasColors {
		b.win.AttrOn(AReverse)
	}
	b.win.AttrOn(ABold | ColorPair(theme.DefOnCyan))
	b.clearLine(0)
	b.win.MvPrint(0, (b.width-len(title))/2, title)
	b.win.AttrOff(ABold | AReverse | ColorPair(theme.DefOnCyan))
}

func (b *uiBase) clearLine(line int) {
	b.win.MvPrint(line, 0, strings.Repeat(" ", b.width))
}

// drawBindings draws the footer key bindings (pairs of key, description)
func (b *uiBase) drawBindings(kb []string) {
	if !hasColors {
		b.win.AttrOn(AReverse)
	}
	b.win.AttrOn(ColorPair(theme.DefOnCyan))
	b.clearLine(b.height - 1)
	b.bindings = b.bindings[:0]
	xpos := 0
	for i := 0; i+1 < len(kb); i += 2 {
		if len(b.bindings) < 16 {
			b.bindings = append(b.bindings, bindingArea{xpos, xpos + len(kb[i]) + len(kb[i+1]) + 2, keys.FromString(kb[i])})
		}
		b.win.AttrOn(ABold | ColorPair(theme.WhiteOnCyan))
		b.win.MvPrint(b.height-1, xpos, padRight(kb[i], len(kb[i])+1))
		xpos += len(kb[i]) + 1
		b.win.AttrOff(ABold | ColorPair(theme.WhiteOnCyan))
		b.win.AttrOn(ColorPair(theme.BlackOnCyan))
		b.win.MvPrint(b.height-1, xpos, padRight(kb[i+1], len(kb[i+1])+1))
		b.win.AttrOff(ColorPair(theme.BlackOnCyan))
		xpos += len(kb[i+1]) + 3
	}
	b.win.AttrOff(AReverse | ABold)
}

func keyStr(a keys.Action) string { return keys.ActionKeyString(a) }

func mouseSetup(u panelUI) {
	enable := setting.Enabled(setting.Mouse)
	if u != nil && u.base().typ == panelCallRaw {
		enable = false
	}
	setMouse(enable)
}

// mouseTranslate converts the last mouse event in a key code
func mouseTranslate(u panelUI) int {
	if lastMouse.wheelUp {
		return keys.Up
	}
	if lastMouse.wheelDown {
		return keys.Down
	}
	b := u.base()
	if y, x, ok := mousePos(b.win); ok && y == b.height-1 {
		for _, bd := range b.bindings {
			if x >= bd.start && x < bd.end {
				return bd.key
			}
		}
	}
	return keys.Mouse
}

func waitForInput() error {
	for {
		top := panelBelow(nil)
		if top == nil {
			return nil
		}
		if wasTerminated() {
			return nil
		}
		u := findByPanel(top)
		if u == nil {
			return nil
		}
		packet.Lock()
		if drawRedraw(u) {
			if err := u.draw(); err != nil {
				packet.Unlock()
				return err
			}
		}
		packet.Unlock()
		DoUpdate()

		top = panelBelow(nil)
		if top == nil {
			return nil
		}
		u = findByPanel(top)
		mouseSetup(u)
		c := getch(refreshInterval)
		if c == keys.Mouse {
			c = mouseTranslate(u)
		}
		if c == keys.ERR {
			continue
		}
		if c == keys.Ctrl('C') || c == 28 {
			// SIGINT / SIGQUIT in a raw mode terminal
			Terminate()
			return nil
		}
		packet.Lock()
		hld := keyNotHandled
		for hld != keyHandled && u != nil {
			if c == keys.Mouse {
				hld = uiHandleMouse(u, c)
			} else {
				hld = uiHandleKey(u, c)
			}
			if hld == keyHandled {
				continue
			} else if hld == keyPropagated {
				uiDestroy(u)
				u = findByPanel(panelBelow(nil))
			} else {
				hld = defaultHandleKey(u, c)
			}
		}
		packet.Unlock()
	}
}

func defaultHandleKey(u panelUI, key int) int {
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionResizeScreen:
			resizePanels()
		case keys.ActionToggleSyntax:
			setting.Toggle(setting.Syntax)
		case keys.ActionToggleHint:
			setting.Toggle(setting.AltKeyHint)
		case keys.ActionCycleColor:
			setting.Toggle(setting.ColorMode)
		case keys.ActionShowAlias:
			setting.Toggle(setting.DisplayAlias)
		case keys.ActionShowSettings:
			createPanel(panelSettings)
		case keys.ActionMediaDashboard:
			media.SetEnabled(true)
			if u.base().typ == panelMediaDashboard {
				uiDestroy(u)
				if panelBelow(nil) == nil {
					createPanel(panelCallList)
				}
			} else {
				createPanel(panelMediaDashboard)
			}
		case keys.ActionTogglePause:
			capture.SetPaused(!capture.Paused())
		case keys.ActionShowHelp:
			u.help()
		case keys.ActionPrevScreen:
			uiDestroy(u)
		default:
			continue
		}
		break
	}
	return keyHandled
}

func resizePanels() {
	scr.Sync()
	for p := panelBelow(nil); p != nil; p = panelBelow(p) {
		if u := findByPanel(p); u != nil {
			u.resize()
			u.base().changed = true
		}
	}
}

// genericResize recreates a full screen window (used by most panels)
func (b *uiBase) resizeFull() {
	b.height, b.width = Lines(), Cols()
	nw := NewWin(b.height, b.width, 0, 0)
	b.win = nw
	b.panel.Replace(nw)
}

// recenter moves a fixed size dialog to the screen center
func (b *uiBase) recenter() {
	b.x = (Lines() - b.height) / 2
	b.y = (Cols() - b.width) / 2
	if b.x < 0 {
		b.x = 0
	}
	if b.y < 0 {
		b.y = 0
	}
	b.panel.Move(b.x, b.y)
}

// titleFootBox draws a box with title and footer separators
func titleFootBox(win *Window) {
	h, w := win.MaxYX()
	win.Box()
	win.MvAddCh(2, 0, ACSLTee)
	win.HLine(2, 1, ACSHLine, w-2)
	win.MvAddCh(2, w-1, ACSRTee)
	win.MvAddCh(h-3, 0, ACSLTee)
	win.HLine(h-3, 1, ACSHLine, w-2)
	win.MvAddCh(h-3, w-1, ACSRTee)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// printableRune decodes the UTF-8 sequence at the start of s. It returns the
// rune, its length in bytes and its width in columns, or size 1 if s does not
// start with a printable multibyte character (or UTF-8 display is disabled).
func printableRune(s string, enabled bool) (rune, int, int) {
	if !enabled {
		return utf8.RuneError, 1, 1
	}
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError || size < 2 {
		return utf8.RuneError, 1, 1
	}
	if !unicode.IsPrint(r) && !unicode.Is(unicode.Mn, r) {
		return utf8.RuneError, 1, 1
	}
	return r, size, runeWidth(r)
}

// drawMessage draws a SIP message payload with syntax highlighting
func drawMessage(win *Window, msg *sip.Msg) int { return drawMessagePos(win, msg, 0) }

func drawMessagePos(win *Window, msg *sip.Msg, starting int) int {
	height, width := win.MaxYX()
	syntax := setting.Enabled(setting.Syntax)
	nonascii := setting.Value(setting.CRNonASCII)
	nonasciiCh := '.'
	if nonascii != "" {
		nonasciiCh = rune(nonascii[0])
	}
	utf8ok := setting.Enabled(setting.CRUTF8)
	attrs := ANormal | ColorPair(theme.Default)
	if syntax {
		win.AttrSet(attrs)
	}
	var method string
	if msg.IsRequest() {
		method = sip.MethodString(msg.ReqResp)
	}
	payload := string(msg.Packet.Payload)
	if i := strings.IndexByte(payload, 0); i >= 0 {
		payload = payload[:i]
	}
	curLine := 0 // index in payload of current line start
	line, column := starting, 0
	for i := 0; i < len(payload); i++ {
		if syntax {
			cl := payload[curLine:]
			if line == starting {
				if i == 0 && !strings.HasPrefix(cl, "SIP/2.0") {
					attrs = ABold | ColorPair(theme.YellowOnDef)
				}
				if i == 8 && strings.HasPrefix(cl, "SIP/2.0") {
					attrs = ABold | ColorPair(theme.RedOnDef)
				}
				if method != "" && i == len(method)+1 {
					attrs = ABold | ColorPair(theme.CyanOnDef)
				}
			} else {
				if colon := strings.IndexByte(cl, ':'); colon >= 0 && i < curLine+colon {
					attrs = ANormal | ColorPair(theme.GreenOnDef)
				}
				if hasPrefixFold(cl, "Call-ID:") && column > 8 {
					attrs = ABold | ColorPair(theme.MagentaOnDef)
				}
				if hasPrefixFold(cl, "CSeq:") && column > 5 && !isDigit(payload[i]) {
					attrs = ANormal | ColorPair(theme.YellowOnDef)
				}
				if i > 0 && payload[i-1] == ';' {
					if setting.Enabled(setting.SyntaxBranch) && hasPrefixFold(payload[i:], "branch") {
						attrs = ABold | ColorPair(theme.CyanOnDef)
					}
					if setting.Enabled(setting.SyntaxTag) && hasPrefixFold(payload[i:], "tag") {
						if hasPrefixFold(cl, "From:") {
							attrs = ABold | ColorPair(theme.Default)
						} else {
							attrs = ABold | ColorPair(theme.GreenOnDef)
						}
					}
				}
				if strings.IndexByte(cl, '=') == 1 {
					attrs = ANormal | ColorPair(theme.Default)
				}
			}
			if strings.IndexByte(" \n;<>", payload[i]) >= 0 {
				attrs = ANormal | ColorPair(theme.Default)
			}
			win.AttrSet(attrs)
		}
		c := payload[i]
		if c == '\r' {
			continue
		}
		if c == '\n' {
			curLine = i + 1
		}
		if column > width-1 || c == '\n' {
			line++
			column = 0
		}
		if c == '\n' {
			continue
		}
		if c < 0x80 && c >= 0x20 || c == '\t' {
			if c == '\t' {
				c = ' '
			}
			win.MvAddCh(line, column, rune(c))
		} else if r, size, w := printableRune(payload[i:], utf8ok); size > 1 {
			// valid UTF-8 sequence: draw the character instead of dots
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
			column += w - 1
		} else {
			win.MvAddCh(line, column, nonasciiCh)
		}
		column++
		if line == height {
			break
		}
	}
	if syntax {
		win.AttrSet(ANormal)
	}
	return line - starting
}

// dialogRun shows a message dialog and waits for a key
func dialogRun(format string, args ...interface{}) {
	text := fmt.Sprintf(format, args...)
	height := 6 + len(text)/50
	width := len(text)
	if width > dialogMaxWidth {
		width = dialogMaxWidth
	}
	if width < dialogMinWidth {
		width = dialogMinWidth
	}
	win := NewWin(height, width, (Lines()-height)/2, (Cols()-width)/2)
	win.Box()
	col, line := 2, 2
	for _, word := range strings.Fields(text) {
		if col+len(word) > width-2 {
			line++
			col = 2
		}
		win.MvPrint(line, col, word)
		col += len(word) + 1
	}
	win.AttrOn(AReverse)
	win.MvPrint(height-2, width/2-5, "[ Accept ]")
	pushOverlay(win)
	DoUpdate()
	for getch(0) == keys.Resize {
		DoUpdate()
	}
	popOverlay(win)
}

// dialogProgress is a progress bar dialog
type dialogProgress struct{ win *Window }

func dialogProgressRun(format string, args ...interface{}) *dialogProgress {
	text := fmt.Sprintf(format, args...)
	height := 6 + len(text)/50
	width := len(text)
	if width > dialogMaxWidth {
		width = dialogMaxWidth
	}
	if width < dialogMinWidth {
		width = dialogMinWidth
	}
	win := NewWin(height, width, (Lines()-height)/2, (Cols()-width)/2)
	win.Box()
	col, line := 2, 2
	for _, word := range strings.Fields(text) {
		if col+len(word) > width-2 {
			line++
			col = 2
		}
		win.MvPrint(line, col, word)
		col += len(word) + 1
	}
	pushOverlay(win)
	DoUpdate()
	return &dialogProgress{win}
}

func (d *dialogProgress) setValue(perc int) {
	win := d.win
	width := win.Width()
	win.HLine(4, 4, '-', width-10)
	win.MvAddCh(4, 3, '[')
	win.MvAddCh(4, width-7, ']')
	win.MvPrintf(4, width-5, "%d%%", perc)
	if perc > 0 && perc <= 100 {
		win.HLine(4, 4, ACSCKBoard, int(float64(width-10)*(float64(perc)/100)))
	}
	DoUpdate()
}

func (d *dialogProgress) destroy() { popOverlay(d.win) }

// dialogConfirm shows a dialog with options and returns the selected index
// (or -1 if cancelled)
func dialogConfirm(title, text, options string) int {
	opts := strings.Split(options, ",")
	if len(opts) > 4 {
		return -1
	}
	width := len(options) + 6*len(opts)
	if len(title)+4 > width {
		width = len(title) + 4
	}
	if len(text) > width && len(text) < 50 {
		width = len(text)
	}
	if width > dialogMaxWidth {
		width = dialogMaxWidth
	}
	if width < dialogMinWidth {
		width = dialogMinWidth
	}
	height := 7 + len(text)/width + strings.Count(text, "\n")
	win := NewWin(height, width, (Lines()-height)/2, (Cols()-width)/2)
	win.MvPrint(1, (width-len(title))/2, title)
	win.AttrOn(ColorPair(theme.BlueOnDef))
	win.Box()
	win.HLine(2, 1, ACSHLine, width)
	win.MvAddCh(2, 0, ACSLTee)
	win.MvAddCh(2, width-1, ACSRTee)
	win.HLine(height-3, 1, ACSHLine, width)
	win.MvAddCh(height-3, 0, ACSLTee)
	win.MvAddCh(height-3, width-1, ACSRTee)
	// restore right border overwritten by hline
	win.MvAddCh(2, width-1, ACSRTee)
	win.MvAddCh(height-3, width-1, ACSRTee)
	win.AttrOn(ColorPair(theme.CyanOnDef))
	col, line := 2, 3
	for _, word := range strings.Split(text, " ") {
		newl := false
		if strings.HasSuffix(word, "\n") {
			word = strings.TrimSuffix(word, "\n")
			newl = true
		}
		if col+len(word) > width-2 {
			line++
			col = 2
		}
		win.MvPrint(line, col, word)
		col += len(word) + 1
		if newl {
			line++
			col = 2
		}
	}
	win.AttrOff(ColorPair(theme.CyanOnDef))
	pushOverlay(win)
	defer popOverlay(win)
	selected := 0
	for {
		for i, o := range opts {
			if i == selected {
				win.AttrOn(AReverse)
			}
			win.MvPrintf(height-2, 10+10*i, "[  %s  ]", o)
			win.AttrOff(AReverse)
		}
		DoUpdate()
		key := getch(0)
		if key == keys.Mouse {
			if y, x, ok := mousePos(win); ok && y == height-2 && lastMouse.click {
				for i, o := range opts {
					if x >= 10+10*i && x < 10+10*i+len(o)+6 {
						return i
					}
				}
			}
			continue
		}
		action := keys.Action(-1)
	actions:
		for {
			action = keys.FindAction(key, action)
			if action == keys.ERR {
				break
			}
			switch action {
			case keys.ActionRight:
				selected++
			case keys.ActionLeft, keys.ActionNextField:
				selected--
			case keys.ActionSelect, keys.ActionConfirm:
				return selected
			case keys.ActionPrevScreen:
				return -1
			default:
				continue
			}
			break actions
		}
		if selected > len(opts)-1 {
			selected = 0
		}
		if selected < 0 {
			selected = len(opts) - 1
		}
	}
}

// helpWindow shows a help window built by fill and waits for a key
func helpWindow(height, width int, fill func(w *Window)) {
	win := NewWin(height, width, (Lines()-height)/2, (Cols()-width)/2)
	fill(win)
	pushOverlay(win)
	DoUpdate()
	for getch(0) == keys.Resize {
		DoUpdate()
	}
	popOverlay(win)
}

// scrollbar
type scrollbar struct {
	win      *Window
	dockLeft bool
	pos, max int
}

func (sb *scrollbar) draw() {
	height, width := sb.win.MaxYX()
	if sb.max < height {
		return
	}
	xpos := width - 1
	if sb.dockLeft {
		xpos = 0
	}
	sb.win.VLine(0, xpos, ACSVLine, height)
	scrollen := int(float64(height)/float64(sb.max)*float64(height) + 0.5)
	if scrollen == 0 {
		scrollen = 1
	}
	ypos := int(float64(height) * (float64(sb.pos) / float64(sb.max)))
	for i := 0; i < scrollen; i++ {
		sb.win.MvAddCh(i+ypos, xpos, ACSCKBoard)
	}
}

func attrFromColor(c *theme.Color) Attr {
	if c == nil {
		return 0
	}
	a := ColorPair(c.Pair)
	if c.Bold {
		a |= ABold
	}
	return a
}
