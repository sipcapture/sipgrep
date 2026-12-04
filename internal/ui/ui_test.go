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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// simScreen is a tcell simulation screen with a fixed size
type simScreen struct {
	tcell.SimulationScreen
	w, h int
	mu   sync.Mutex
}

// Show and Sync update the cells read by the test: serialize them
func (s *simScreen) Show() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SimulationScreen.Show()
}

func (s *simScreen) Sync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SimulationScreen.Sync()
}

func (s *simScreen) Init() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.SimulationScreen.Init(); err != nil {
		return err
	}
	s.SetSize(s.w, s.h)
	return nil
}

type tui struct {
	t   *testing.T
	scr *simScreen
}

func (u *tui) text() string {
	u.scr.mu.Lock()
	defer u.scr.mu.Unlock()
	cells, w, h := u.scr.GetContents()
	var b strings.Builder
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := cells[y*w+x]
			if len(c.Runes) > 0 {
				b.WriteRune(c.Runes[0])
			} else {
				b.WriteByte(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// waitFor waits until the screen contains all the given strings
func (u *tui) waitFor(want ...string) {
	u.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		txt := u.text()
		missing := ""
		for _, w := range want {
			if !strings.Contains(txt, w) {
				missing = w
				break
			}
		}
		if missing == "" {
			return
		}
		if time.Now().After(deadline) {
			u.t.Fatalf("screen does not contain %q:\n%s", missing, txt)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (u *tui) key(k tcell.Key) {
	u.scr.InjectKey(k, 0, tcell.ModNone)
	time.Sleep(50 * time.Millisecond)
}

func (u *tui) typeText(s string) {
	for _, r := range s {
		u.scr.InjectKey(tcell.KeyRune, r, tcell.ModNone)
	}
	time.Sleep(50 * time.Millisecond)
}

// TestInterface drives the interface through all the panels with a
// simulated terminal
func TestInterface(t *testing.T) {
	home := t.TempDir()
	os.Setenv("HOME", home)
	os.Setenv("SIPGREPRC", filepath.Join(home, ".sipgreprc"))
	setting.Init(true)
	setting.SetValue(setting.SavePath, home)
	sip.Init(0, false, false)
	for i := 0; i < sip.FilterCount; i++ {
		sip.FilterSet(i, "")
	}
	capture.Init(0, false, false, 0)
	if err := capture.Offline("../../testdata/rtp.pcap"); err != nil {
		t.Fatal(err)
	}
	if err := capture.LaunchThreads(); err != nil {
		t.Fatal(err)
	}
	for capture.IsRunning() {
		time.Sleep(10 * time.Millisecond)
	}
	defer capture.Close()

	scr := &simScreen{SimulationScreen: tcell.NewSimulationScreen("UTF-8"), w: 160, h: 45}
	newScreen = func() (tcell.Screen, error) { return scr, nil }
	done := make(chan error, 1)
	terminateMu.Lock()
	terminated = false
	terminateMu.Unlock()
	go func() { done <- Run(false) }()
	u := &tui{t: t, scr: scr}

	// call list
	u.waitFor("sipgrep - SIP messages flow viewer", "Dialogs: 1", "alice@10.0.0.1", "COMPLETED")

	// call flow with RTP streams
	u.key(tcell.KeyEnter)
	u.waitFor("Call flow for abc123@10.0.0.1", "INVITE (SDP)", "200 OK (SDP)", "BYE")
	u.key(tcell.KeyF3)
	u.waitFor("RTP (g711u) 147", "RTP (g711u) 150")
	u.key(tcell.KeyEnd)
	u.waitFor("CSeq: 2 BYE")
	for i := 0; i < 4; i++ {
		u.key(tcell.KeyUp)
	}
	u.waitFor("RTP Stream Analysis", "Codec:       g711u")

	// raw message from call flow
	u.key(tcell.KeyHome)
	u.key(tcell.KeyEnter)
	u.waitFor("INVITE sip:bob@10.0.0.2 SIP/2.0", "m=audio 4000 RTP/AVP 0 101")
	u.key(tcell.KeyF1)
	u.waitFor("Raw Messages Help", "Save these messages to a file")
	u.key(tcell.KeyEscape)
	u.key(tcell.KeyEscape)
	u.waitFor("Call flow for")

	// compare two messages
	u.typeText(" ")
	u.key(tcell.KeyDown)
	u.key(tcell.KeyDown)
	u.key(tcell.KeyDown)
	u.typeText(" ")
	u.waitFor("SIP/2.0 200 OK", "INVITE sip:bob@10.0.0.2 SIP/2.0", "Calls Flow")
	u.key(tcell.KeyF1)
	u.waitFor("Message Diff Help")
	u.key(tcell.KeyEscape)
	u.key(tcell.KeyEscape)
	u.key(tcell.KeyEscape)
	u.waitFor("Dialogs: 1")

	// filters dialog
	u.key(tcell.KeyF7)
	u.waitFor("Filter options", "REGISTER   [", "[ Filter ]")
	u.key(tcell.KeyEscape)

	// columns, settings and stats
	u.key(tcell.KeyF10)
	u.waitFor("Call List columns selection")
	u.key(tcell.KeyEscape)
	u.key(tcell.KeyF8)
	u.waitFor("Settings", "[ Interface ]", "Color theme")
	u.key(tcell.KeyEscape)
	u.typeText("i")
	u.waitFor("Stats Information", "Dialogs: 1", "INVITE:    1")
	u.key(tcell.KeyEscape)

	// media inspector
	u.key(tcell.KeyF6)
	u.waitFor("Media Inspector", "LIVE RTP STREAMS")
	u.key(tcell.KeyF1)
	u.waitFor("Media Inspector Help", "Sort by packet loss")
	u.key(tcell.KeyEscape)
	u.key(tcell.KeyF6)
	u.waitFor("Dialogs: 1")

	// save the dialog as text
	u.key(tcell.KeyF2)
	u.waitFor("Save capture", "Filename:")
	u.typeText("dump.txt")
	u.key(tcell.KeyEnter)
	u.waitFor("Successfully saved")
	u.key(tcell.KeyEnter)
	data, err := os.ReadFile(filepath.Join(home, "dump.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "SIP/2.0\r\n"); !strings.Contains(string(data), "INVITE sip:bob@10.0.0.2") || n == 0 {
		t.Errorf("unexpected saved file:\n%s", data)
	}

	// display filter
	u.key(tcell.KeyF3)
	u.typeText("nomatch")
	u.key(tcell.KeyEnter)
	u.waitFor("Dialogs: 1 (0 displayed)")

	Terminate()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interface did not exit")
	}
}
