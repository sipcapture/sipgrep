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

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestTextDump runs the binary in no-interface mode and compares the -T
// text dump with the golden files. Golden files of captures sngrep can
// read were generated with sngrep 1.10.0 (see testdata/gen_testdata.py).
func TestTextDump(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sipgrep")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	td := filepath.Join("..", "..", "testdata")
	cases := []struct {
		golden string
		args   []string
	}{
		{"aaa", []string{"-I", "aaa.pcap"}},
		{"ipip", []string{"-I", "ipip.pcap"}},
		{"ipv6frag", []string{"-I", "ipv6frag.pcap"}},
		{"rtp", []string{"-I", "rtp.pcap"}},
		{"sll", []string{"-I", "sll.pcap"}},
		{"tcp", []string{"-I", "tcp.pcap"}},
		{"ws", []string{"-I", "ws.pcap"}},
		{"vlan", []string{"-I", "vlan.pcap"}},
		{"esp", []string{"-P", "-I", "esp.pcap"}},
		{"tls", []string{"-k", "tls.key", "-I", "tls.pcap"}},
		{"tls", []string{"-k", "tls.key", "-I", "tls_ems_etm.pcap"}},
		{"tls", []string{"-k", "tls.key", "-I", "tls_gcm.pcap"}},
		{"tls", []string{"-k", "tls.key", "-I", "tls_gcm128.pcap"}},
		{"tls", []string{"-k", "tls.key", "-I", "tls_resume_id.pcap"}},
		{"tls", []string{"-k", "tls.key", "-I", "tls_resume_ticket.pcap"}},
		{"tls", []string{"--keylog", "tls12_ecdhe_gcm.keylog", "-I", "tls12_ecdhe_gcm.pcap"}},
		{"tls", []string{"--keylog", "tls12_ecdhe_chacha.keylog", "-I", "tls12_ecdhe_chacha.pcap"}},
		{"tls", []string{"--keylog", "tls13_aes256.keylog", "-I", "tls13_aes256.pcap"}},
		{"tls", []string{"--keylog", "tls13_chacha.keylog", "-I", "tls13_chacha.pcap"}},
		{"tls", []string{"-I", "tls13_dsb.pcapng"}},
		{"aaa_match", []string{"-I", "aaa.pcap", "INVITE"}},
		{"aaa_calls", []string{"-I", "aaa.pcap", "-c"}},
		{"aaa_invert", []string{"-I", "aaa.pcap", "-v", "-i", "invite"}},
		{"aaa_bpf", []string{"-I", "aaa.pcap", "host", "200.68.120.81"}},
		{"aaa_limit", []string{"-I", "aaa.pcap", "-l", "2"}},
		{"aaa_match_bpf", []string{"-I", "aaa.pcap", "-i", "cancel", "udp", "port", "5060"}},
		{"aaa_sorted", []string{"--text-sort", "-I", "aaa.pcap"}},
	}
	for _, tc := range cases {
		name := tc.golden + "/" + tc.args[len(tc.args)-1]
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out.txt")
			args := append([]string{"-N", "-q", "-T", out}, tc.args...)
			cmd := exec.Command(bin, args...)
			cmd.Dir = td
			cmd.Env = append(os.Environ(), "SIPGREPRC=/dev/null", "HOME="+t.TempDir())
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sipgrep %v: %v\n%s", args, err, b)
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(td, "golden", tc.golden+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("text dump differs from golden %s.txt (got %d bytes, want %d)", tc.golden, len(got), len(want))
			}
		})
	}
}

// TestCLIMode runs the legacy "cli" grep subcommand over a capture file and
// checks the headless grep-style output.
func TestCLIMode(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sipgrep")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	td := filepath.Join("..", "..", "testdata")
	run := func(args ...string) string {
		cmd := exec.Command(bin, args...)
		cmd.Dir = td
		cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sipgrep %v: %v\n%s", args, err, b)
		}
		return string(b)
	}

	// Plain grep: matched messages are printed with a src -> dst header line.
	out := run("cli", "-C", "-I", "aaa.pcap", "INVITE")
	if !strings.Contains(out, "INVITE sip:") || !strings.Contains(out, " -> ") {
		t.Errorf("cli INVITE output missing expected lines:\n%s", firstLines(out, 8))
	}
	if !strings.Contains(out, "match: INVITE") {
		t.Errorf("cli did not echo the match expression")
	}

	// A non-matching expression prints no message bodies.
	out = run("cli", "-C", "-I", "aaa.pcap", "THIS_DOES_NOT_MATCH_ANYTHING")
	if strings.Contains(out, "INVITE sip:") {
		t.Errorf("non-matching expression still printed messages:\n%s", firstLines(out, 8))
	}

	// -G prints a dialog report instead of per-message dumps.
	out = run("cli", "-C", "-I", "aaa.pcap", "-G")
	if !strings.Contains(out, "Dialog finished:") {
		t.Errorf("cli -G missing dialog report:\n%s", firstLines(out, 8))
	}

	// -h works for the subcommand.
	if out := run("cli", "-h"); !strings.Contains(out, "usage: sipgrep cli") {
		t.Errorf("cli -h usage missing:\n%s", firstLines(out, 3))
	}
}

// TestDefaultModeSetting checks that the "mode" config setting selects the
// mode when no subcommand is given, and that an explicit subcommand overrides
// it.
func TestDefaultModeSetting(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sipgrep")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(home string, args ...string) string {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "HOME="+home)
		b, _ := cmd.CombinedOutput() // -h exits 0; ignore for robustness
		return string(b)
	}

	// No config: default mode is sn.
	plain := t.TempDir()
	if out := run(plain, "-h"); !strings.Contains(out, "Modes: sipgrep") {
		t.Errorf("default (no config) should be sn:\n%s", firstLines(out, 3))
	}

	// mode cli in the config: bare sipgrep runs the grep mode.
	cliHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(cliHome, ".sipgreprc"), []byte("set mode cli\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := run(cliHome, "-h"); !strings.Contains(out, "usage: sipgrep cli") {
		t.Errorf("mode cli config should route to cli:\n%s", firstLines(out, 3))
	}
	// An explicit subcommand overrides the config setting.
	if out := run(cliHome, "sn", "-h"); !strings.Contains(out, "Modes: sipgrep") {
		t.Errorf("explicit sn should override mode cli:\n%s", firstLines(out, 3))
	}
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// TestCLIJSONGolden checks the structured output of "sipgrep cli --output"
// against golden files: stdout must be valid NDJSON (or one JSON array) and
// byte-identical to testdata/golden/cli_*. Regenerate with
// SIPGREP_UPDATE_GOLDEN=1 go test -run TestCLIJSONGolden ./cmd/sipgrep
func TestCLIJSONGolden(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sipgrep")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	td := filepath.Join("..", "..", "testdata")
	cases := []struct {
		golden string
		args   []string
	}{
		{"cli_aaa_invite.ndjson", []string{"--json", "-I", "aaa.pcap", "INVITE"}},
		{"cli_aaa_context.ndjson", []string{"--output", "ndjson", "-I", "aaa.pcap", "-m", "-A", "1", "CANCEL"}},
		{"cli_aaa_report.ndjson", []string{"--json", "-I", "aaa.pcap", "-G"}},
		{"cli_aaa_report.json", []string{"--output=json", "-I", "aaa.pcap", "-G"}},
		{"cli_tcp.ndjson", []string{"--json", "-I", "tcp.pcap"}},
		{"cli_empty.json", []string{"--output", "json", "-I", "aaa.pcap", "THIS_DOES_NOT_MATCH"}},
	}
	for _, tc := range cases {
		t.Run(tc.golden, func(t *testing.T) {
			cmd := exec.Command(bin, append([]string{"cli"}, tc.args...)...)
			cmd.Dir = td
			cmd.Env = append(os.Environ(), "SIPGREPRC=/dev/null", "HOME="+t.TempDir())
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("sipgrep cli %v: %v\n%s", tc.args, err, stderr.String())
			}
			got := stdout.Bytes()

			// stdout must be machine-readable only: informational lines
			// (input, filter, match) go to stderr in JSON mode.
			if strings.HasSuffix(tc.golden, ".ndjson") {
				for i, ln := range bytes.Split(bytes.TrimRight(got, "\n"), []byte("\n")) {
					if !json.Valid(ln) {
						t.Fatalf("line %d is not JSON: %s", i+1, ln)
					}
				}
			} else if !json.Valid(got) {
				t.Fatalf("output is not a JSON document:\n%s", firstLines(string(got), 5))
			}
			path := filepath.Join(td, "golden", tc.golden)
			if os.Getenv("SIPGREP_UPDATE_GOLDEN") != "" {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from golden %s (got %d bytes, want %d)\n%s",
					tc.golden, len(got), len(want), firstLines(string(got), 3))
			}
		})
	}
}
