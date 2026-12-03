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
	"fmt"
	"regexp"
)

// matcher combines the regex match expression and the From/To/Contact header
// filters of sipgrep 2.x. A message matches when the match expression (if any)
// and every header filter match; -v inverts the whole result.
type matcher struct {
	expr    *regexp.Regexp
	headers []*regexp.Regexp
	invert  bool
}

func newMatcher(o *options) (*matcher, error) {
	m := &matcher{invert: o.invert}

	flags := ""
	if o.ignoreCase {
		flags += "i"
	}
	if o.multiline {
		// DOTALL: '.' spans lines so a match expression can cover the whole
		// SIP message (default in sipgrep 2.x unless -M or a header filter).
		flags += "s"
	}
	prefix := ""
	if flags != "" {
		prefix = "(?" + flags + ")"
	}

	if o.matchExpr != "" {
		pat := o.matchExpr
		if o.wordMatch {
			pat = fmt.Sprintf(`((^%[1]s\W)|(\W%[1]s$)|(\W%[1]s\W))`, o.matchExpr)
		}
		re, err := regexp.Compile(prefix + pat)
		if err != nil {
			return nil, err
		}
		m.expr = re
	}

	// Header filters always stay within a single header line, so they never
	// use DOTALL; case sensitivity follows -i.
	hflags := ""
	if o.ignoreCase {
		hflags = "(?i)"
	}
	add := func(tmpl, user string) error {
		if user == "" {
			return nil
		}
		re, err := regexp.Compile(hflags + fmt.Sprintf(tmpl, user))
		if err != nil {
			return err
		}
		m.headers = append(m.headers, re)
		return nil
	}
	if err := add(`(From:|f:) (.*)%s(.*)`, o.fromFilter); err != nil {
		return nil, err
	}
	if err := add(`(To:|t:) (.*)%s(.*)`, o.toFilter); err != nil {
		return nil, err
	}
	if err := add(`(Contact:|c:) (.*)%s(.*)`, o.contactFilter); err != nil {
		return nil, err
	}
	return m, nil
}

// match reports whether the payload passes the combined filter (after invert).
func (m *matcher) match(payload []byte) bool {
	base := true
	if m.expr != nil {
		base = m.expr.Match(payload)
	}
	if base {
		for _, h := range m.headers {
			if !h.Match(payload) {
				base = false
				break
			}
		}
	}
	if m.invert {
		return !base
	}
	return base
}
