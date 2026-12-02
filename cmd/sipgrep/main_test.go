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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
