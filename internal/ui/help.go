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
	"fmt"

	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/theme"
)

// keyHelp is one line of a help window: the keys and what they do.
type keyHelp struct{ keys, text string }

// boundKeys lists the keys bound to the actions, as the bindings bar shows
// them, so the help follows the user's "bind" configuration.
func boundKeys(actions ...keys.Action) string {
	s := ""
	for _, a := range actions {
		if k := keyStr(a); k != "" {
			if s != "" {
				s += "/"
			}
			s += k
		}
	}
	return s
}

// showHelp draws a help window in the style of the call list and call flow
// help: a title, a short description and the available keys.
func showHelp(title string, intro []string, lines []keyHelp) {
	const width = 65
	height := 2 + 1 + len(intro) + 1 + 2 + len(lines) + 3
	if height > Lines() {
		height = Lines()
	}
	helpWindow(height, width, func(w *Window) {
		w.MvPrint(1, (width-len(title))/2, title)
		w.AttrOn(ColorPair(theme.BlueOnDef))
		w.Box()
		seps := []int{2, 3 + len(intro), height - 3}
		for _, y := range seps {
			w.HLine(y, 1, ACSHLine, width-2)
			w.MvAddCh(y, 0, ACSLTee)
			w.MvAddCh(y, width-1, ACSRTee)
		}
		w.MvPrint(height-2, 20, "Press any key to continue")
		w.AttrOn(ColorPair(theme.CyanOnDef))
		for i, l := range intro {
			w.MvPrint(3+i, 2, l)
		}
		w.AttrSet(ANormal)
		y := 4 + len(intro)
		w.MvPrint(y, 2, "Available keys:")
		for i, l := range lines {
			if y+2+i >= height-3 {
				break
			}
			w.MvPrint(y+2+i, 2, fmt.Sprintf("%-14.14s %s", l.keys, l.text))
		}
	})
}

func (u *callRawUI) help() {
	showHelp("Raw Messages Help", []string{
		"This window shows the raw SIP messages of the selected calls",
		"(or of one message), as they were captured.",
	}, []keyHelp{
		{boundKeys(keys.ActionPrevScreen), "Go back"},
		{"Up/Down", "Scroll one line"},
		{"PgUp/PgDn", "Scroll one page"},
		{"Home/End", "Go to the first or last line"},
		{boundKeys(keys.ActionSave), "Save these messages to a file"},
		{boundKeys(keys.ActionToggleSyntax), "Turn on/off message syntax highlighting"},
		{boundKeys(keys.ActionCycleColor), "Cycle between available color modes"},
		{boundKeys(keys.ActionShowAlias), "Turn on/off address aliases"},
		{boundKeys(keys.ActionShowHelp), "Show this screen"},
	})
}

func (u *msgDiffUI) help() {
	showHelp("Message Diff Help", []string{
		"This window compares two messages selected with Space in the",
		"call flow. Lines of one message that are not in the other one",
		"are highlighted.",
	}, []keyHelp{
		{boundKeys(keys.ActionPrevScreen), "Go back to the call flow"},
		{boundKeys(keys.ActionShowHelp), "Show this screen"},
	})
}

func (u *mediaDashboardUI) help() {
	showHelp("Media Inspector Help", []string{
		"This window shows the live RTP streams with packet loss and",
		"jitter, or the sessions of an RTPengine (NG control protocol).",
	}, []keyHelp{
		{boundKeys(keys.ActionPrevScreen), "Go back"},
		{"Up/Down", "Select a stream or session"},
		{"PgUp/PgDn", "Move ten rows"},
		{"S", "Sort by packet loss / back to capture order"},
		{"E", "Switch between RTP streams and RTPengine sessions"},
		{boundKeys(keys.ActionTogglePause), "Stop/Resume packet capture"},
		{boundKeys(keys.ActionShowHelp), "Show this screen"},
	})
}
