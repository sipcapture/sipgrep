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

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// TestSaveAudio selects a RTP stream in the call flow and saves it as WAV
func TestSaveAudio(t *testing.T) {
	home := t.TempDir()
	os.Setenv("HOME", home)
	os.Setenv("SIPGREPRC", filepath.Join(home, ".sipgreprc"))
	setting.Init(true)
	setting.SetValue(setting.SavePath, home)
	sip.Init(0, false, false)
	for i := 0; i < sip.FilterCount; i++ {
		sip.FilterSet(i, "")
	}
	capture.Init(0, true, false, 0)
	if err := capture.Offline("../../testdata/rtp_audio.pcap"); err != nil {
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
	defer func() {
		// close any dialog left open by a failure
		u.key(tcell.KeyEscape)
		u.key(tcell.KeyEnter)
		Terminate()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("interface did not exit")
		}
	}()

	u.waitFor("Dialogs: 1")
	u.key(tcell.KeyEnter)
	u.waitFor("Call flow for", "INVITE (SDP)")

	// W on a SIP message explains how to pick a stream
	u.typeText("W")
	u.waitFor("Select a RTP stream arrow")
	u.key(tcell.KeyEnter)

	u.key(tcell.KeyF3)
	u.waitFor("RTP (g711u)")
	found := false
	for i := 0; i < 30 && !found; i++ {
		u.key(tcell.KeyDown)
		txt := u.text()
		found = strings.Contains(txt, "RTP Stream Analysis") && strings.Contains(txt, "Codec:       g711u")
	}
	if !found {
		t.Fatalf("no g711u stream arrow:\n%s", u.text())
	}
	u.typeText("W")
	u.waitFor("Save RTP audio (WAV)", "rtp_10.0.0.1_4000-10.0.0.2_5000.wav", "both directions (stereo")
	// stereo
	u.key(tcell.KeyTab)
	u.key(tcell.KeyTab)
	u.typeText(" ")
	u.key(tcell.KeyEnter)
	u.waitFor("Saved 3.01s of audio to rtp_10.0.0.1_4000-10.0.0.2_5000.wav", "1 lost, 1 reordered")
	u.key(tcell.KeyEnter)
	data, err := os.ReadFile(filepath.Join(home, "rtp_10.0.0.1_4000-10.0.0.2_5000.wav"))
	if err != nil {
		t.Fatal(err)
	}
	// 44 bytes header + 2 channels x (3 s + 5 ms) x 8000 x 2 bytes
	if len(data) != 44+2*(24000+40)*2 || data[22] != 2 {
		t.Errorf("WAV of %d bytes, %d channels", len(data), data[22])
	}
}
