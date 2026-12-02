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
	"sort"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// CallGroup is a set of calls displayed together (call flow, raw, save)
type CallGroup struct {
	// CallID this group is based on (adds related xcalls automatically)
	CallID string
	// Calls of the group
	Calls []*Call
	// msgs is the cached chronological list of messages of all calls
	msgs []*Msg
	// Color is the group color index
	Color int
	// SDPOnly only shows messages with SDP
	SDPOnly bool
}

// NewCallGroup creates an empty call group
func NewCallGroup() *CallGroup { return &CallGroup{} }

// HasChanged returns true if any call of the group has changed. It also
// resets the changed flag of all calls.
func (g *CallGroup) HasChanged() bool {
	if g == nil {
		return false
	}
	changed := false
	for i := 0; i < len(g.Calls); i++ {
		call := g.Calls[i]
		if call.changed {
			call.changed = false
			changed = true
			if g.CallID != "" && g.CallID == call.CallID {
				g.AddCalls(call.XCalls)
			}
		}
	}
	return changed
}

// Clone returns a copy of the group with the same calls
func (g *CallGroup) Clone() *CallGroup {
	if g == nil {
		return nil
	}
	return &CallGroup{Calls: append([]*Call(nil), g.Calls...)}
}

// Add adds a call to the group
func (g *CallGroup) Add(c *Call) {
	if c == nil {
		return
	}
	if !g.Exists(c) {
		c.Locked = true
		g.Calls = append(g.Calls, c)
		g.msgs = nil
	}
}

// AddCalls adds several calls to the group
func (g *CallGroup) AddCalls(cs []*Call) {
	for _, c := range cs {
		c.Locked = true
		if !g.Exists(c) {
			g.Calls = append(g.Calls, c)
			g.msgs = nil
		}
	}
}

// Del removes a call from the group
func (g *CallGroup) Del(c *Call) {
	if c == nil {
		return
	}
	c.Locked = false
	if i := g.index(c); i >= 0 {
		g.Calls = append(g.Calls[:i], g.Calls[i+1:]...)
		g.msgs = nil
	}
}

func (g *CallGroup) index(c *Call) int {
	for i, x := range g.Calls {
		if x == c {
			return i
		}
	}
	return -1
}

// Exists returns true if call is in the group
func (g *CallGroup) Exists(c *Call) bool { return g.index(c) >= 0 }

// CallColor returns the color index of a call in the group (1..7)
func (g *CallGroup) CallColor(c *Call) int { return (g.index(c)%7+7)%7 + 1 }

// Count returns the number of calls in the group
func (g *CallGroup) Count() int { return len(g.Calls) }

// MsgCount returns the number of messages in the group
func (g *CallGroup) MsgCount() int {
	n := 0
	for _, c := range g.Calls {
		if g.SDPOnly {
			for _, m := range c.Msgs {
				if m.HasSDP() {
					n++
				}
			}
		} else {
			n += len(c.Msgs)
		}
	}
	return n
}

// MsgNumber returns the position of the message in the group
func (g *CallGroup) MsgNumber(msg *Msg) int {
	number := 0
	for cur := g.NextMsg(nil); cur != nil; cur = g.NextMsg(cur) {
		if cur == msg {
			return number
		}
		number++
	}
	return 0
}

// NextCall returns the call with the next chronological first message
func (g *CallGroup) NextCall(call *Call) *Call {
	if g == nil {
		return nil
	}
	if call == nil {
		if next := g.NextMsg(nil); next != nil {
			return next.Call
		}
		return nil
	}
	var next *Msg
	for _, c := range g.Calls {
		if c == call {
			continue
		}
		first := c.FirstMsg()
		if first.IsOlder(call.FirstMsg()) && (next == nil || !first.IsOlder(next)) {
			next = first
			break
		}
	}
	if next != nil {
		return next.Call
	}
	return nil
}

func (g *CallGroup) sortedMsgs() []*Msg {
	if g.msgs == nil || g.HasChanged() {
		var msgs []*Msg
		for _, c := range g.Calls {
			msgs = append(msgs, c.Msgs...)
		}
		sort.SliceStable(msgs, func(i, j int) bool {
			return msgs[i].Time().Before(msgs[j].Time())
		})
		g.msgs = msgs
	}
	return g.msgs
}

func msgIndex(msgs []*Msg, msg *Msg) int {
	for i, m := range msgs {
		if m == msg {
			return i
		}
	}
	return -1
}

// NextMsg returns the next chronological message of the group
func (g *CallGroup) NextMsg(msg *Msg) *Msg {
	for {
		var msgs []*Msg
		if len(g.Calls) == 1 {
			msgs = g.Calls[0].Msgs
		} else {
			msgs = g.sortedMsgs()
		}
		var next *Msg
		if msg == nil {
			if len(msgs) > 0 {
				next = msgs[0]
			}
		} else if i := msgIndex(msgs, msg); i >= 0 && i+1 < len(msgs) {
			next = msgs[i+1]
		}
		next = next.Parse()
		if next != nil && g.SDPOnly && !next.HasSDP() {
			msg = next
			continue
		}
		return next
	}
}

// PrevMsg returns the previous chronological message of the group
func (g *CallGroup) PrevMsg(msg *Msg) *Msg {
	for {
		var msgs []*Msg
		if len(g.Calls) == 1 {
			msgs = g.Calls[0].Msgs
		} else {
			msgs = g.sortedMsgs()
		}
		var prev *Msg
		if msg == nil {
			if len(msgs) > 0 {
				prev = msgs[len(msgs)-1]
			}
		} else if i := msgIndex(msgs, msg); i > 0 {
			prev = msgs[i-1]
		}
		prev = prev.Parse()
		if prev != nil && g.SDPOnly && !prev.HasSDP() {
			msg = prev
			continue
		}
		return prev
	}
}

// NextStream returns the next chronological RTP stream after given one.
// Streams with the same start time are returned in storage order (they
// used to make this loop forever, e.g. both directions of a call starting
// in the same capture tick).
func (g *CallGroup) NextStream(stream *Stream) *Stream {
	var list []*Stream
	for _, c := range g.Calls {
		for _, cand := range c.Streams {
			if cand.Count() == 0 || cand.Type != packet.RTP {
				continue
			}
			list = append(list, cand)
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Time.Before(list[j].Time) })
	if stream == nil {
		if len(list) == 0 {
			return nil
		}
		return list[0]
	}
	for i, s := range list {
		if s == stream {
			if i+1 < len(list) {
				return list[i+1]
			}
			return nil
		}
	}
	return nil
}
