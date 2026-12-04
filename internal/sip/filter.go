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

package sip

import (
	"regexp"
	"strings"
)

// Filter types
const (
	FilterSIPFrom = iota
	FilterSIPTo
	FilterSource
	FilterDestination
	FilterCallID
	FilterXCallID
	FilterTransport
	FilterMethod
	FilterPayload
	FilterCallList
	FilterCount
)

type filter struct {
	expr  string
	regex *regexp.Regexp
}

var (
	filters          [FilterCount]filter
	filterCallStates uint
	// CallListSearchText returns the text displayed for a call in the call
	// list. It is set by the UI and used by the FilterCallList filter.
	CallListSearchText func(c *Call) string
)

// CallStateBit returns the filter mask bit of a call state
func CallStateBit(state int) uint { return 1 << uint(state) }

// FilterSet sets (or clears with empty expr) a filter. Returns false if
// the expression is not valid.
func FilterSet(typ int, expr string) bool {
	var re *regexp.Regexp
	if expr != "" {
		var err error
		if re, err = regexp.Compile("(?iU)" + expr); err != nil {
			return false
		}
	}
	filters[typ] = filter{expr: expr, regex: re}
	return true
}

// FilterGet returns the filter expression ("" when disabled)
func FilterGet(typ int) string { return filters[typ].expr }

// FilterCheckCall returns true if the call matches all active filters
func FilterCheckCall(c *Call) bool {
	if len(c.Msgs) == 0 {
		return false
	}
	if c.filtered != -1 {
		return c.filtered == 0
	}
	c.filtered = 0
	if filterCallStates != 0 && filterCallStates&CallStateBit(c.State) == 0 {
		c.filtered = 1
		return false
	}
	for i := 0; i < FilterCount; i++ {
		f := filters[i]
		if f.regex == nil {
			continue
		}
		var data string
		switch i {
		case FilterSIPFrom:
			data = c.Attribute(AttrSIPFrom)
		case FilterSIPTo:
			data = c.Attribute(AttrSIPTo)
		case FilterSource:
			data = c.Attribute(AttrSrc)
		case FilterDestination:
			data = c.Attribute(AttrDst)
		case FilterCallID:
			data = c.Attribute(AttrCallID)
		case FilterXCallID:
			data = c.Attribute(AttrXCallID)
		case FilterTransport:
			data = c.Attribute(AttrTransport)
		case FilterMethod:
			data = c.Attribute(AttrMethod)
		case FilterCallList:
			if CallListSearchText != nil {
				data = CallListSearchText(c)
			}
		}
		if i == FilterPayload {
			c.filtered = 1
			for _, msg := range c.Msgs {
				if f.regex.Match(msg.Packet.Payload) {
					c.filtered = 0
					break
				}
			}
			if c.filtered == 1 {
				break
			}
		} else if !f.regex.MatchString(data) {
			c.filtered = 1
			break
		}
	}
	return c.filtered == 0
}

// FilterResetCalls forces filter evaluation of all calls
func FilterResetCalls() {
	for _, c := range calls.list {
		c.filtered = -1
	}
}

// FilterSetCallStates sets the call state mask filter (0 disables it)
func FilterSetCallStates(states uint) { filterCallStates = states }

// FilterGetCallStates returns the call state mask filter
func FilterGetCallStates() uint { return filterCallStates }

// FilterCallStatesFromString parses a comma separated list of state names
func FilterCallStatesFromString(value string) uint {
	var mask uint
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		for state := CallStateCallSetup; StateString(state) != ""; state++ {
			if strings.EqualFold(name, StateString(state)) {
				mask |= CallStateBit(state)
				break
			}
		}
	}
	return mask
}

func filterCallStateChanged(c *Call) {
	if filterCallStates != 0 {
		c.filtered = -1
	}
}
