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

package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the cli golden files")

// runCLI runs the grep mode in this process with the clock fixed and the
// local time zone set to UTC, and returns what it printed.
func runCLI(t *testing.T, args ...string) string {
	t.Helper()
	fixed := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	oldNow, oldLocal := timeNow, time.Local
	timeNow = func() time.Time { return fixed }
	time.Local = time.UTC
	defer func() { timeNow, time.Local = oldNow, oldLocal }()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	rc := Run(args)
	w.Close()
	os.Stdout = oldStdout
	out := <-done
	if rc != 0 {
		t.Fatalf("sipgrep cli %v: exit %d\n%s", args, rc, out)
	}
	return string(out)
}

// TestGolden compares the output of the grep mode over test captures with
// testdata/golden/cli/*.txt. Run "go test ./internal/cli -run Golden
// -update" to rewrite them after an intended change, and review the diff.
func TestGolden(t *testing.T) {
	td := filepath.Join("..", "..", "testdata")
	cases := []struct {
		name string
		args []string
	}{
		{"match", []string{"aaa.pcap", "INVITE"}},
		{"match_icase", []string{"aaa.pcap", "-i", "invite"}},
		{"match_word", []string{"aaa.pcap", "-w", "CANCEL"}},
		{"match_nodialog", []string{"aaa.pcap", "-m", "CANCEL"}},
		{"invert", []string{"aaa.pcap", "-v", "-i", "invite"}},
		{"limit", []string{"aaa.pcap", "-n", "2", "."}},
		{"bpf", []string{"aaa.pcap", "-i", "cancel", "udp", "port", "5060"}},
		{"delta", []string{"aaa.pcap", "-T", "-n", "3", "."}},
		{"proto", []string{"aaa.pcap", "-N", "-n", "3", "."}},
		{"snap", []string{"aaa.pcap", "-S", "40", "-n", "3", "."}},
		{"from", []string{"aaa.pcap", "-f", "816666"}},
		{"report", []string{"aaa.pcap", "-G"}},
		{"stats", []string{"aaa.pcap", "-z", "1"}},
		{"tcp", []string{"tcp.pcap", "."}},
		{"color", []string{"aaa.pcap", "-n", "1", "INVITE"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"-I", filepath.Join(td, tc.args[0])}
			if tc.name != "color" {
				args = append(args, "-C")
			}
			args = append(args, tc.args[1:]...)
			got := runCLI(t, args...)
			// the input line carries the path of the test data
			got = strings.ReplaceAll(got, filepath.Join(td, ""), "testdata")
			got = strings.ReplaceAll(got, "testdata"+string(filepath.Separator), "testdata/")
			golden := filepath.Join(td, "golden", "cli", tc.name+".txt")
			if *update {
				if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal([]byte(got), want) {
				t.Errorf("output differs from %s (got %d bytes, want %d); first lines:\n%s",
					golden, len(got), len(want), firstLines(got, 10))
			}
		})
	}
}

// TestGoldenJSON compares the --output ndjson|json records with
// testdata/golden/cli/*.ndjson and *.json, and checks that stdout is valid
// JSON (the informational lines go to stderr). -update rewrites them.
func TestGoldenJSON(t *testing.T) {
	td := filepath.Join("..", "..", "testdata")
	cases := []struct {
		name string
		args []string
	}{
		{"json_match.ndjson", []string{"aaa.pcap", "--json", "INVITE"}},
		{"json_context.ndjson", []string{"aaa.pcap", "--output", "ndjson", "-m", "-A", "1", "CANCEL"}},
		{"json_report.ndjson", []string{"aaa.pcap", "--json", "-G"}},
		{"json_report.json", []string{"aaa.pcap", "--output=json", "-G"}},
		{"json_stats.ndjson", []string{"aaa.pcap", "--json", "-z", "1"}},
		{"json_tcp.ndjson", []string{"tcp.pcap", "--json", "."}},
		{"json_empty.json", []string{"aaa.pcap", "--output", "json", "THIS_DOES_NOT_MATCH"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-I", filepath.Join(td, tc.args[0])}, tc.args[1:]...)
			got := runCLI(t, args...)
			if strings.HasSuffix(tc.name, ".ndjson") {
				for i, ln := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
					if !json.Valid([]byte(ln)) {
						t.Fatalf("line %d is not JSON: %s", i+1, ln)
					}
				}
			} else if !json.Valid([]byte(got)) {
				t.Fatalf("output is not one JSON document:\n%s", firstLines(got, 5))
			}
			golden := filepath.Join(td, "golden", "cli", tc.name)
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal([]byte(got), want) {
				t.Errorf("output differs from %s (got %d bytes, want %d); first lines:\n%s",
					golden, len(got), len(want), firstLines(got, 3))
			}
		})
	}
}

func firstLines(s string, n int) string {
	l := strings.SplitN(s, "\n", n+1)
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, "\n")
}

// Linux cooked v2 captures (link type 276, tcpdump -i any) give the same
// output as the cooked v1 capture they were made from
func TestSLL2Files(t *testing.T) {
	td := filepath.Join("..", "..", "testdata")
	run := func(file string) string {
		out := runCLI(t, "-I", filepath.Join(td, file), "-C", ".")
		return strings.ReplaceAll(out, file, "FILE")
	}
	want := run("sll.pcap")
	if !strings.Contains(want, "INVITE sip:") {
		t.Fatalf("no SIP in sll.pcap output:\n%s", firstLines(want, 10))
	}
	for _, f := range []string{"sll2.pcap", "sll2.pcapng"} {
		if got := run(f); got != want {
			t.Errorf("%s output differs from sll.pcap; first lines:\n%s", f, firstLines(got, 10))
		}
	}
}
