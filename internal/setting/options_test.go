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

package setting

import "testing"

// sngrep PR #539: ${NAME} in configuration values is replaced by the
// environment variable.
func TestOptionEnvExpansion(t *testing.T) {
	Init(true)
	t.Setenv("SIPGREP_TEST_DIR", "/var/tmp/captures")
	t.Setenv("SIPGREP_TEST_SUB", "node1")
	t.Setenv("SIPGREP_TEST_EMPTY", "")

	cases := []struct{ line, want string }{
		{"set savepath ${SIPGREP_TEST_DIR}", "/var/tmp/captures"},
		{"set savepath ${SIPGREP_TEST_DIR}/${SIPGREP_TEST_SUB}/x", "/var/tmp/captures/node1/x"},
		// unset variables are kept as written
		{"set savepath /a/${SIPGREP_TEST_UNSET}/b", "/a/${SIPGREP_TEST_UNSET}/b"},
		// a set but empty variable is replaced by nothing
		{"set savepath /a${SIPGREP_TEST_EMPTY}/b", "/a/b"},
		// only the braced form is expanded
		{"set savepath $SIPGREP_TEST_DIR", "$SIPGREP_TEST_DIR"},
		{"set savepath /a/${}/b", "/a/${}/b"},
	}
	for _, c := range cases {
		ParseOptionLine(c.line)
		if got := Value(SavePath); got != c.want {
			t.Errorf("%q: savepath = %q, want %q", c.line, got, c.want)
		}
	}

	// aliases are expanded too
	ParseOptionLine("alias 10.0.0.1 pbx-${SIPGREP_TEST_SUB}")
	if got := AliasValue("10.0.0.1"); got != "pbx-node1" {
		t.Errorf("alias = %q, want %q", got, "pbx-node1")
	}
}
