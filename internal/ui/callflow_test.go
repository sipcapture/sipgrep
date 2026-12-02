// sipgrep - SIP messages flow viewer
//
// (C) Homer Project 2014-2026 (http://www.sipcapture.org)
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

// Regression tests for the call flow display requests of sngrep issues
// (https://github.com/irontec/sngrep/issues): #102, #180, #182, #210, #211,
// #244 and #504.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// loadFlow reads a pcap file and returns a call flow panel showing all its
// dialogs drawn on a simulated w x h terminal
func loadFlow(t *testing.T, file string, w, h int) *callFlowUI {
	t.Helper()
	home := t.TempDir()
	os.Setenv("HOME", home)
	os.Setenv("SIPGREPRC", filepath.Join(home, ".sipgreprc"))
	setting.Init(true)
	sip.Init(0, false, false)
	for i := 0; i < sip.FilterCount; i++ {
		sip.FilterSet(i, "")
	}
	capture.Init(0, false, false, 0)
	if err := capture.Offline(file); err != nil {
		t.Fatal(err)
	}
	if err := capture.LaunchThreads(); err != nil {
		t.Fatal(err)
	}
	for capture.IsRunning() {
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(capture.Close)

	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatal(err)
	}
	sim.SetSize(w, h)
	old := scr
	scr = sim
	t.Cleanup(func() { scr = old; sim.Fini() })

	u := &callFlowUI{}
	u.create()
	group := sip.NewCallGroup()
	group.AddCalls(sip.Calls())
	if group.Count() == 0 {
		t.Fatalf("%s: no dialogs", file)
	}
	u.setGroup(group)
	return u
}

// screen draws the panel and returns its text
func (u *callFlowUI) screen(t *testing.T) string {
	t.Helper()
	if err := u.draw(); err != nil {
		t.Fatal(err)
	}
	return winText(u.win)
}

func winText(w *Window) string {
	var b strings.Builder
	for y := 0; y < w.Height(); y++ {
		for x := 0; x < w.Width(); x++ {
			r := w.get(y, x).r
			switch r {
			case wideCont:
				continue
			case 0:
				r = ' '
			}
			b.WriteRune(r)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func setFor(t *testing.T, id setting.ID, value string) {
	old := setting.Value(id)
	setting.SetValue(id, value)
	t.Cleanup(func() { setting.SetValue(id, old) })
}

// #180: in-dialog INVITEs are shown as RE-INVITE
func TestFlowReinvite(t *testing.T) {
	u := loadFlow(t, "../../testdata/flow/reinvite.pcap", 160, 45)
	setFor(t, setting.CFForceRaw, setting.Off)
	txt := u.screen(t)
	if n := strings.Count(txt, "RE-INVITE"); n != 1 {
		t.Errorf("RE-INVITE shown %d times, want 1:\n%s", n, txt)
	}
	if !strings.Contains(strings.ReplaceAll(txt, "RE-INVITE", ""), "INVITE") {
		t.Errorf("initial INVITE not shown:\n%s", txt)
	}
	setFor(t, setting.CFReinvite, setting.Off)
	if txt := u.screen(t); strings.Contains(txt, "RE-INVITE") {
		t.Errorf("RE-INVITE shown with cf.reinvite off:\n%s", txt)
	}
}

func TestToHasTag(t *testing.T) {
	for payload, want := range map[string]bool{
		"INVITE sip:b SIP/2.0\r\nTo: <sip:b@x>\r\n\r\n":                      false,
		"INVITE sip:b SIP/2.0\r\nTo: <sip:b@x>;tag=12\r\n\r\n":               true,
		"INVITE sip:b SIP/2.0\r\nt: sip:b@x ; TAG = 12\r\n\r\n":              true,
		"INVITE sip:b SIP/2.0\r\nTo: <sip:b@x;tag=uri>\r\n\r\n":              false,
		"INVITE sip:b SIP/2.0\r\nTo: <sip:b@x>;tagx=1\r\n\r\n":               false,
		"INVITE sip:b SIP/2.0\r\nTo: <sip:b@x>\r\n\r\nTo: <sip:b>;tag=1\r\n": false,
		"INVITE sip:b SIP/2.0\nFrom: <sip:a>;tag=1\nTo: <sip:b@x>;tag=2\n\n": true,
	} {
		if got := toHasTag(payload); got != want {
			t.Errorf("toHasTag(%q) = %v, want %v", payload, got, want)
		}
	}
}

// #102: TCP retransmissions are not shown twice
func TestFlowHideTCPRetrans(t *testing.T) {
	u := loadFlow(t, "../../testdata/flow/tcpretrans.pcap", 160, 45)
	setFor(t, setting.CFForceRaw, setting.Off)
	txt := u.screen(t)
	if n := strings.Count(txt, "INVITE"); n != 1 {
		t.Errorf("INVITE shown %d times, want 1:\n%s", n, txt)
	}
	setFor(t, setting.CFHideTCPRetrans, setting.Off)
	u.setGroup(u.group)
	if txt := u.screen(t); strings.Count(txt, "INVITE") != 2 {
		t.Errorf("TCP retransmission not shown with cf.hidetcpretrans off:\n%s", txt)
	}
}

// #211: UTF-8 characters are displayed instead of dots
func TestFlowUTF8(t *testing.T) {
	u := loadFlow(t, "../../testdata/flow/nonascii.pcap", 200, 45)
	setFor(t, setting.CFRawFixedWidth, "120")
	want := `From: "Иван Петров ÄÖÜ 日本" <sip:ivan@10.0.0.1>;tag=1`
	if txt := u.screen(t); !strings.Contains(txt, want) {
		t.Errorf("preview does not contain %q:\n%s", want, txt)
	}
	setFor(t, setting.CRUTF8, setting.Off)
	if txt := u.screen(t); strings.Contains(txt, "Иван") || !strings.Contains(txt, `From: "........ `) {
		t.Errorf("non ASCII characters shown with cr.utf8 off:\n%s", txt)
	}
}

func TestWideRunes(t *testing.T) {
	w := NewWin(2, 5, 0, 0)
	w.MvPrint(0, 0, "a日本")
	if got := winText(w); got != "a日本\n     \n" {
		t.Errorf("wide runes: %q", got)
	}
	// a wide rune that does not fit moves to the next line
	w.Erase()
	w.MvPrint(0, 3, "x日")
	if got := winText(w); got != "   x \n日   \n" {
		t.Errorf("wrapped wide rune: %q", got)
	}
}

// #210: columns that do not fit are reached scrolling horizontally
func TestFlowHorizontalScroll(t *testing.T) {
	u := loadFlow(t, "../../testdata/rtp.pcap", 50, 30)
	setFor(t, setting.CFForceRaw, setting.Off)
	txt := u.screen(t)
	if !strings.Contains(txt, "10.0.0.1:5060") || strings.Contains(txt, "10.0.0.2:5060") {
		t.Fatalf("unexpected first page:\n%s", txt)
	}
	if !strings.Contains(txt, ">>") {
		t.Errorf("no hidden columns marker:\n%s", txt)
	}
	u.handleKey(keys.Right)
	txt = u.screen(t)
	if strings.Contains(txt, "10.0.0.1:5060") || !strings.Contains(txt, "10.0.0.2:5060") || !strings.Contains(txt, "<<") {
		t.Errorf("columns not scrolled:\n%s", txt)
	}
	// the arrow times stay visible
	if !strings.Contains(txt, sip.TimeToTime(u.arrows[0].msg.Time())) {
		t.Errorf("arrow time not shown after scroll:\n%s", txt)
	}
	// moving to an arrow scrolls back to its columns
	u.handleKey(keys.Left)
	if u.hoffset != 0 {
		t.Errorf("hoffset %d after Left", u.hoffset)
	}
	u.handleKey(keys.Right)
	u.handleKey(keys.Right)
	if u.hoffset != 1 {
		t.Errorf("hoffset %d beyond the last column", u.hoffset)
	}
	u.handleKey(keys.Down)
	u.screen(t)
	if u.hoffset != 0 {
		t.Errorf("hoffset %d after moving to an arrow of hidden column", u.hoffset)
	}
	// h is still the help key
	if r := u.handleKey('h'); r != keyNotHandled || u.hoffset != 0 {
		t.Errorf("h handled as scroll: %d %d", r, u.hoffset)
	}
}

// #182, #504: addresses with the same alias share a column, ports apart
func TestFlowMergeAlias(t *testing.T) {
	setting.Init(true)
	setting.SetAliasValue("192.0.2.1", "pbx")
	setting.SetAliasValue("192.0.2.2", "pbx")
	add := func(u *callFlowUI) {
		u.columns = nil
		u.maxcallids = 2
		u.columnAdd("c1", packet.Address{IP: "198.51.100.1", Port: 5060})
		u.columnAdd("c1", packet.Address{IP: "192.0.2.1", Port: 5060})
		u.columnAdd("c1", packet.Address{IP: "192.0.2.2", Port: 5060})
		u.columnAdd("c1", packet.Address{IP: "192.0.2.2", Port: 5080})
	}
	u := &callFlowUI{}
	add(u)
	if len(u.columns) != 4 {
		t.Errorf("%d columns without cf.mergealias, want 4", len(u.columns))
	}
	setFor(t, setting.CFMergeAlias, setting.On)
	add(u)
	if len(u.columns) != 3 {
		t.Fatalf("%d columns with cf.mergealias, want 3", len(u.columns))
	}
	if c := u.columnGet("c1", packet.Address{IP: "192.0.2.2", Port: 5060}); c != u.columns[1] {
		t.Errorf("192.0.2.2:5060 not in column of 192.0.2.1:5060")
	}
	if c := u.columnGet("", packet.Address{IP: "192.0.2.2"}); c != u.columns[1] {
		t.Errorf("RTP address 192.0.2.2 not in the pbx column")
	}
}

// #244: merged columns (cf.splitcallid) keep the ports on the arrows
func TestFlowSplitPorts(t *testing.T) {
	u := loadFlow(t, "../../testdata/rtp.pcap", 160, 45)
	setFor(t, setting.CFForceRaw, setting.Off)
	setFor(t, setting.CFSplitCallID, setting.On)
	u.setGroup(u.group)
	txt := u.screen(t)
	if strings.Contains(txt, "10.0.0.1:5060") {
		t.Errorf("port shown in merged column header:\n%s", txt)
	}
	if strings.Count(txt, " 5060 ") < 2 {
		t.Errorf("ports not shown on arrows:\n%s", txt)
	}
}
