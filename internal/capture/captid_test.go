// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package capture

import "testing"

func TestParseCaptID(t *testing.T) {
	id, err := parseCaptID("2002", 3)
	if err != nil || id != 2002 {
		t.Fatalf("default id: %d %v", id, err)
	}
	id, err = parseCaptID(" 70000 ", 3)
	if err != nil || id != 70000 {
		t.Fatalf("v3 id: %d %v", id, err)
	}
	id, err = parseCaptID("65535", 2)
	if err != nil || id != 65535 {
		t.Fatalf("v2 max: %d %v", id, err)
	}
	if _, err := parseCaptID("65536", 2); err == nil {
		t.Fatal("HEPv2 accepted a capture id that does not fit in 16 bits")
	}
	if _, err := parseCaptID("4294967296", 3); err == nil {
		t.Fatal("HEPv3 accepted a capture id that does not fit in 32 bits")
	}
	if _, err := parseCaptID("-1", 3); err == nil {
		t.Fatal("negative capture id accepted")
	}
}
