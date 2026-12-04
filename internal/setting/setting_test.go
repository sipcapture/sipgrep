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

package setting

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The settings table is indexed by ID, names are unique and every enum
// default is one of its values.
func TestSettingsTable(t *testing.T) {
	seen := map[string]bool{}
	for i := range settings {
		s := &settings[i]
		if s.ID != ID(i) {
			t.Errorf("settings[%d] has ID %d", i, s.ID)
		}
		if seen[s.Name] {
			t.Errorf("duplicate setting name %q", s.Name)
		}
		seen[s.Name] = true
		if IDFromName(s.Name) != s.ID || Name(s.ID) != s.Name {
			t.Errorf("name lookup of %q is broken", s.Name)
		}
		if s.Format == FmtEnum {
			if len(s.Values) == 0 {
				t.Errorf("enum %q has no values", s.Name)
			}
			ok := s.Value == ""
			for _, v := range s.Values {
				ok = ok || v == s.Value
			}
			if !ok {
				t.Errorf("enum %q default %q is not one of %v", s.Name, s.Value, s.Values)
			}
		}
	}
	if IDFromName("no.such.setting") != -1 || ByID(-1) != nil || ByID(ID(len(settings))) != nil {
		t.Error("unknown settings must not resolve")
	}
}

// Every "set" line of the shipped config/sipgreprc, commented out or not,
// names a known setting or a call list/flow option, so the example file
// does not drift from the code.
func TestShippedConfigNamesKnownSettings(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "config", "sipgreprc"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	set := regexp.MustCompile(`^#?\s*set\s+(\S+)\s+\S`)
	option := regexp.MustCompile(`^cl\.column\d+(\.width)?$|^cl\.|^cf\.`)
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := set.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		n++
		if IDFromName(m[1]) < 0 && !option.MatchString(m[1]) {
			t.Errorf("config/sipgreprc: unknown setting %q in %q", m[1], sc.Text())
		}
	}
	if n < 10 {
		t.Fatalf("found only %d set lines in config/sipgreprc", n)
	}
}

func TestParseOptionLine(t *testing.T) {
	Init(true)
	cases := []struct {
		line string
		id   ID
		want string
	}{
		{"set savepath /tmp/a", SavePath, "/tmp/a"},
		{"set savepath /tmp/b\r\n", SavePath, "/tmp/b"},
		// a tab ends the value, so trailing comments after a tab are ignored
		{"set savepath /tmp/c\t# comment", SavePath, "/tmp/c"},
		// spaces inside the value are kept
		{"set capture.uploadcmd curl -F f=@%f http://x", CaptureUploadCmd, "curl -F f=@%f http://x"},
		{"   set   savepath   /tmp/d", SavePath, "/tmp/d"},
		{"SET savepath /tmp/e", SavePath, "/tmp/e"},
		// comments and lines without a value change nothing
		{"# set savepath /tmp/x", SavePath, "/tmp/e"},
		{"set savepath", SavePath, "/tmp/e"},
		{"", SavePath, "/tmp/e"},
		{"set mode cli", Mode, "cli"},
	}
	for _, c := range cases {
		ParseOptionLine(c.line)
		if got := Value(c.id); got != c.want {
			t.Errorf("%q: %s = %q, want %q", c.line, Name(c.id), got, c.want)
		}
	}

	// unknown names become free options, read back by name
	ParseOptionLine("set cl.column9 callid")
	if v, ok := OptionValue("CL.COLUMN9"); !ok || v != "callid" {
		t.Errorf("cl.column9 = %q, %v", v, ok)
	}
	if OptionIntValue("cl.nothing") != -1 {
		t.Error("unset option must be -1")
	}
	ClearColumnOptions()
	if _, ok := OptionValue("cl.column9"); ok {
		t.Error("ClearColumnOptions kept cl.column9")
	}

	// bind/unbind go to the keys package hook
	var got []string
	BindHook = func(action, key string, unbind bool) {
		got = append(got, action+" "+key+" "+map[bool]string{true: "unbind", false: "bind"}[unbind])
	}
	defer func() { BindHook = nil }()
	ParseOptionLine("bind quit q")
	ParseOptionLine("unbind quit Q")
	if strings.Join(got, ",") != "quit q bind,quit Q unbind" {
		t.Errorf("bind hook calls: %v", got)
	}
}

func TestAliases(t *testing.T) {
	Init(true)
	ParseOptionLine("alias 10.1.1.1 pbx")
	ParseOptionLine("alias 10.1.1.2:5080 sbc-int")
	ParseOptionLine("alias 10.1.1.2 sbc")
	if got := AliasValue("10.1.1.1"); got != "pbx" {
		t.Errorf("alias = %q", got)
	}
	if got := AliasValue("10.9.9.9"); got != "10.9.9.9" {
		t.Errorf("unknown address must map to itself, got %q", got)
	}
	// address:port wins when it comes first, plain address otherwise
	if got := AliasValueVsPort("10.1.1.2", 5080); got != "sbc-int" {
		t.Errorf("alias with port = %q", got)
	}
	if got := AliasValueVsPort("10.1.1.2", 5060); got != "sbc" {
		t.Errorf("alias without port = %q", got)
	}
}

func TestEnumAndValues(t *testing.T) {
	Init(true)
	SetValue(Mode, "sn")
	Toggle(Mode)
	if Value(Mode) != "cli" {
		t.Errorf("toggle sn -> %q", Value(Mode))
	}
	Toggle(Mode)
	if Value(Mode) != "sn" {
		t.Errorf("toggle wraps to %q", Value(Mode))
	}
	if EnumNext(Mode, "bogus") != ValidValues(Mode)[0] {
		t.Error("an unknown enum value must restart at the first value")
	}
	// toggling a string setting does nothing
	SetValue(SavePath, "/x")
	Toggle(SavePath)
	if Value(SavePath) != "/x" {
		t.Error("Toggle changed a string setting")
	}

	SetIntValue(CaptureLimit, 42)
	if IntValue(CaptureLimit) != 42 {
		t.Errorf("IntValue = %d", IntValue(CaptureLimit))
	}
	SetValue(CaptureLimit, "")
	if IntValue(CaptureLimit) != -1 {
		t.Error("empty value must read as -1")
	}

	long := strings.Repeat("a", MaxSettingLen+10)
	SetValue(SavePath, long)
	if len(Value(SavePath)) != MaxSettingLen-1 {
		t.Errorf("value not truncated: %d", len(Value(SavePath)))
	}

	for in, want := range map[string]int{"12": 12, " 7x": 7, "-3": -3, "+4": 4, "x": 0, "": 0, "1-2": 1} {
		if got := Atoi(in); got != want {
			t.Errorf("Atoi(%q) = %d, want %d", in, got, want)
		}
	}

	SetValue(Mode, "on")
	if Enabled(Mode) != true || Disabled(Mode) {
		t.Error("Enabled/Disabled")
	}
	SetValue(Mode, "sn")
}

// User configuration: $SIPGREPRC, then $SNGREPRC, then ~/.sipgreprc with
// ~/.sngreprc as fallback.
func TestUserConfigPrecedence(t *testing.T) {
	home := t.TempDir()
	write := func(name, path string) string {
		p := filepath.Join(home, name)
		if err := os.WriteFile(p, []byte("set savepath "+path+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("HOME", home)
	t.Setenv("SIPGREPRC", "")
	t.Setenv("SNGREPRC", "")

	Init(false)
	if Value(SavePath) != home {
		t.Errorf("without config savepath = %q, want $HOME", Value(SavePath))
	}

	write(".sngreprc", "/from/sngreprc")
	Init(false)
	if Value(SavePath) != "/from/sngreprc" {
		t.Errorf("~/.sngreprc fallback: %q", Value(SavePath))
	}

	write(".sipgreprc", "/from/sipgreprc")
	Init(false)
	if Value(SavePath) != "/from/sipgreprc" {
		t.Errorf("~/.sipgreprc: %q", Value(SavePath))
	}

	t.Setenv("SNGREPRC", write("sng.rc", "/from/env-sngrep"))
	Init(false)
	if Value(SavePath) != "/from/env-sngrep" {
		t.Errorf("$SNGREPRC: %q", Value(SavePath))
	}

	t.Setenv("SIPGREPRC", write("sip.rc", "/from/env-sipgrep"))
	Init(false)
	if Value(SavePath) != "/from/env-sipgrep" {
		t.Errorf("$SIPGREPRC: %q", Value(SavePath))
	}

	// -F / no config: files are not read
	Init(true)
	if Value(SavePath) != home {
		t.Errorf("Init(true) read a config file: %q", Value(SavePath))
	}
}

func TestSaveUserConfig(t *testing.T) {
	rc := filepath.Join(t.TempDir(), "rc")
	t.Setenv("SIPGREPRC", rc)
	orig := "# my settings\nset savepath /old\nalias 1.2.3.4 pbx\n"
	if err := os.WriteFile(rc, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	keep := func(line string) bool { return !strings.HasPrefix(line, "set ") }
	path, err := SaveUserConfig(keep, []string{"set savepath /new"})
	if err != nil || path != rc {
		t.Fatalf("SaveUserConfig = %q, %v", path, err)
	}
	got, _ := os.ReadFile(rc)
	if string(got) != "# my settings\nalias 1.2.3.4 pbx\nset savepath /new\n" {
		t.Errorf("saved config:\n%s", got)
	}
	backup, _ := os.ReadFile(rc + ".old")
	if string(backup) != orig {
		t.Errorf("backup:\n%s", backup)
	}
}
