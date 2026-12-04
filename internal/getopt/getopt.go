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

// Package getopt implements GNU getopt_long style command line parsing
// (short option clusters, long options, argument permutation).
package getopt

import (
	"fmt"
	"strings"
)

// LongOption describes a long option
type LongOption struct {
	Name   string
	HasArg bool
	Short  rune
}

// Option is a parsed option
type Option struct {
	Opt rune
	Arg string
}

// Parse parses args (without program name). Returns the parsed options in
// order, the non option arguments and an error for unknown options or
// missing arguments.
func Parse(args []string, shortopts string, longopts []LongOption) ([]Option, []string, error) {
	hasArg := func(c rune) (known, arg bool) {
		i := strings.IndexRune(shortopts, c)
		if i < 0 || c == ':' {
			return false, false
		}
		return true, i+1 < len(shortopts) && shortopts[i+1] == ':'
	}
	var opts []Option
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			rest = append(rest, args[i+1:]...)
			return opts, rest, nil
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			var match *LongOption
			for j := range longopts {
				if longopts[j].Name == name {
					match = &longopts[j]
					break
				}
			}
			if match == nil {
				// unique prefix match
				for j := range longopts {
					if strings.HasPrefix(longopts[j].Name, name) {
						if match != nil {
							return nil, nil, fmt.Errorf("Option '--%s' is ambiguous.", name)
						}
						match = &longopts[j]
					}
				}
			}
			if match == nil {
				return nil, nil, fmt.Errorf("Unknown option %s.", a)
			}
			if match.HasArg {
				if !hasVal {
					if i+1 >= len(args) {
						return nil, nil, fmt.Errorf("--%s option requires an argument.", match.Name)
					}
					i++
					val = args[i]
				}
			} else if hasVal {
				return nil, nil, fmt.Errorf("--%s option doesn't allow an argument.", match.Name)
			}
			opts = append(opts, Option{match.Short, val})
		case strings.HasPrefix(a, "-") && len(a) > 1:
			cl := []rune(a[1:])
			for k := 0; k < len(cl); k++ {
				c := cl[k]
				known, arg := hasArg(c)
				if !known {
					return nil, nil, fmt.Errorf("Unknown option -%c.", c)
				}
				if arg {
					var val string
					if k+1 < len(cl) {
						val = string(cl[k+1:])
					} else {
						if i+1 >= len(args) {
							return nil, nil, fmt.Errorf("-%c option requires an argument.", c)
						}
						i++
						val = args[i]
					}
					opts = append(opts, Option{c, val})
					break
				}
				opts = append(opts, Option{c, ""})
			}
		default:
			rest = append(rest, a)
		}
	}
	return opts, rest, nil
}
