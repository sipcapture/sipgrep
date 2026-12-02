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
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/theme"
)

func TestParseColor(t *testing.T) {
	for _, c := range []struct {
		in   string
		want tcell.Color
		ok   bool
	}{
		{"", tcell.ColorDefault, false},
		{"default", tcell.ColorDefault, true},
		{"1", tcell.PaletteColor(1), true},
		{" 208 ", tcell.PaletteColor(208), true},
		{"256", tcell.ColorDefault, false},
		{"Red", tcell.ColorRed, true},
		{"darkorange", tcell.ColorDarkOrange, true},
		{"#102030", tcell.NewRGBColor(0x10, 0x20, 0x30), true},
		{"nocolor", tcell.ColorDefault, false},
	} {
		got, ok := ParseColor(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ParseColor(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// Custom colors in the configuration replace those of the theme (sngrep #435)
func TestCustomThemeColors(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatal(err)
	}
	old := scr
	scr = sim
	ids := []setting.ID{setting.Theme, setting.ThemeFg, setting.ThemeBg, setting.ThemeBarFg, setting.ThemeAccent, setting.ThemeBar}
	saved := map[setting.ID]string{}
	for _, id := range ids {
		saved[id] = setting.Value(id)
	}
	t.Cleanup(func() {
		for id, v := range saved {
			setting.SetValue(id, v)
		}
		initColors()
		scr = old
		sim.Fini()
	})

	initColors()
	fg, bg, _ := pairStyles[theme.Default].Decompose()
	if fg != tcell.PaletteColor(colorWhite) || bg != tcell.PaletteColor(colorBlack) {
		t.Fatalf("classic dark: fg %v bg %v", fg, bg)
	}

	setting.SetValue(setting.ThemeFg, "252")
	setting.SetValue(setting.ThemeBg, "#101010")
	setting.SetValue(setting.ThemeBarFg, "black")
	setting.SetValue(setting.ThemeAccent, ",203,,,75,,80")
	setting.SetValue(setting.ThemeBar, ",,,,24,,30,250")
	initColors()
	check := func(name string, p theme.Pair, wantFg, wantBg tcell.Color) {
		t.Helper()
		fg, bg, _ := pairStyles[p].Decompose()
		if fg != wantFg || bg != wantBg {
			t.Errorf("%s: fg %v bg %v, want %v %v", name, fg, bg, wantFg, wantBg)
		}
	}
	bgc := tcell.NewRGBColor(0x10, 0x10, 0x10)
	check("default", theme.Default, tcell.PaletteColor(252), bgc)
	check("red text", theme.RedOnDef, tcell.PaletteColor(203), bgc)
	check("green text (theme value kept)", theme.GreenOnDef, tcell.PaletteColor(colorGreen), bgc)
	check("cyan text", theme.CyanOnDef, tcell.PaletteColor(80), bgc)
	check("title bar", theme.DefOnBlue, tcell.ColorBlack, tcell.PaletteColor(24))
	check("selection bar", theme.DefOnCyan, tcell.ColorBlack, tcell.PaletteColor(30))
	check("white bar", theme.BlueOnWhite, tcell.PaletteColor(75), tcell.PaletteColor(250))
}
