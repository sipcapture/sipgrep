// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package packet

import "testing"

func TestAddressFromStringPort(t *testing.T) {
	a := AddressFromString("10.0.0.1:5060")
	if a.IP != "10.0.0.1" || a.Port != 5060 {
		t.Fatalf("got %+v", a)
	}
	if a := AddressFromString("10.0.0.1:65535"); a.Port != 65535 || a.IP != "10.0.0.1" {
		t.Fatalf("max port: %+v", a)
	}
	for _, in := range []string{"10.0.0.1:65536", "10.0.0.1:-1", "10.0.0.1:99999", "10.0.0.1:"} {
		if a := AddressFromString(in); a != (Address{}) {
			t.Fatalf("%s parsed as %+v", in, a)
		}
	}
}
