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

package getopt

import (
	"reflect"
	"testing"
)

var longopts = []LongOption{
	{"device", true, 'd'},
	{"no-interface", false, 'N'},
	{"input", true, 'I'},
	{"version", false, 'V'},
}

func TestParse(t *testing.T) {
	opts, rest, err := Parse([]string{"-qNd", "eth0", "--input=a.pcap", "INVITE", "-I", "b.pcap", "--version", "port", "--", "-x"},
		"qNd:I:V", longopts)
	if err != nil {
		t.Fatal(err)
	}
	want := []Option{{'q', ""}, {'N', ""}, {'d', "eth0"}, {'I', "a.pcap"}, {'I', "b.pcap"}, {'V', ""}}
	if !reflect.DeepEqual(opts, want) {
		t.Errorf("opts %v, want %v", opts, want)
	}
	if !reflect.DeepEqual(rest, []string{"INVITE", "port", "-x"}) {
		t.Errorf("rest %v", rest)
	}
}

func TestParseAttachedAndLongArg(t *testing.T) {
	opts, _, err := Parse([]string{"-deth1", "--device", "eth2"}, "d:", longopts)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts) != 2 || opts[0].Arg != "eth1" || opts[1].Arg != "eth2" {
		t.Errorf("opts %v", opts)
	}
}

func TestParseErrors(t *testing.T) {
	for _, args := range [][]string{{"-z"}, {"--unknown"}, {"-d"}, {"--device"}, {"--version=1"}} {
		if _, _, err := Parse(args, "d:", longopts); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
