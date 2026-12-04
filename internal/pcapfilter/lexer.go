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

package pcapfilter

import (
	"fmt"
	"strings"
)

type tokKind int

const (
	tEOF tokKind = iota
	tWord
	tPunct
)

type token struct {
	kind tokKind
	s    string
	pos  int
}

func (t token) String() string {
	if t.kind == tEOF {
		return "end of filter"
	}
	return fmt.Sprintf("%q", t.s)
}

// punctuation, longest first
var puncts = []string{"&&", "||", "<<", ">>", "!=", "==", "<=", ">=",
	"(", ")", "[", "]", ":", "!", "&", "|", "+", "-", "*", "/", "%", "^", "=", "<", ">"}

func isWordStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '\\'
}

// lex splits a filter expression into tokens. Outside of brackets a word
// may hold '.', '-', ':' and '/', so that host names, IPv6 addresses,
// networks (10.0.0.0/8), port ranges (5060-5070) and names like tcp-syn
// are single words. Inside brackets those are operators, as in ip[6:2].
func lex(s string) ([]token, error) {
	var toks []token
	depth := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		start := i
		if isWordStart(c) || (depth == 0 && c == ':' && i+1 < len(s) && s[i+1] == ':') {
			for i < len(s) {
				c := s[i]
				if isWordStart(c) || (depth == 0 && (c == '.' || c == '-' || c == ':' || c == '/')) {
					i++
					continue
				}
				break
			}
			toks = append(toks, token{tWord, s[start:i], start})
			continue
		}
		found := false
		for _, p := range puncts {
			if strings.HasPrefix(s[i:], p) {
				switch p {
				case "[":
					depth++
				case "]":
					depth--
				}
				toks = append(toks, token{tPunct, p, i})
				i += len(p)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("illegal character %q at position %d", c, i+1)
		}
	}
	toks = append(toks, token{kind: tEOF, pos: len(s)})
	return toks, nil
}
