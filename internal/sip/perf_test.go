// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package sip

import (
	"regexp"
	"testing"
)

// mayContainFold must never say no when the (?i) expression matches
func FuzzMayContainFold(f *testing.F) {
	for _, s := range []string{"Reason: x", "REASON:", "reaso", "xxreason:", "Reaſon:", "warning: 1", "WARNING:", "Kelvin"} {
		f.Add(s)
	}
	reR := regexp.MustCompile(`(?i)reason:`)
	reW := regexp.MustCompile(`(?i)warning:`)
	f.Fuzz(func(t *testing.T, s string) {
		if reR.MatchString(s) && !mayContainFold(s, "reason:") {
			t.Fatalf("reason: missed in %q", s)
		}
		if reW.MatchString(s) && !mayContainFold(s, "warning:") {
			t.Fatalf("warning: missed in %q", s)
		}
		if !reR.MatchString(s) && mayContainFold(s, "reason:") && isASCII(s) {
			t.Fatalf("reason: false match in %q", s)
		}
	})
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
