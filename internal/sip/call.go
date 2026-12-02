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
	"fmt"
	"strconv"
	"strings"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// Call states
const (
	CallStateCallSetup = iota + 1
	CallStateInCall
	CallStateCancelled
	CallStateRejected
	CallStateDiverted
	CallStateBusy
	CallStateCompleted
)

// Call is a SIP dialog: a group of messages sharing the same Call-ID
type Call struct {
	// Index is the unique call number
	Index int
	// CallID of the dialog
	CallID string
	// XCallID is the X-Call-ID header value of the first message
	XCallID string
	// XCallIDs are the values of all the X-Call-ID headers of the first
	// message (a call can be related to several others)
	XCallIDs []string
	// filtered: -1 not evaluated, 0 displayed, 1 filtered out
	filtered int8
	// State of the call (only for INVITE dialogs)
	State int
	// changed flag for UI updates
	changed bool
	// Locked calls are not rotated
	Locked bool
	// ReasonTxt from Reason header
	ReasonTxt string
	// Warning header code
	Warning int
	// XCalls are the calls that reference this one by X-Call-ID
	XCalls []*Call
	// InviteCSeq is the CSeq of the last INVITE
	InviteCSeq uint32
	// Msgs of the dialog
	Msgs []*Msg
	// Conversation start and end messages
	CStartMsg, CEndMsg *Msg
	// Streams RTP/RTCP of the call
	Streams []*Stream
	// RTPPackets captured for this call (for saving)
	RTPPackets []*packet.Packet
}

// NewCall creates a new call
func NewCall(callid, xcallid string) *Call {
	return &Call{CallID: callid, XCallID: xcallid, filtered: -1}
}

// HasChanged returns true if the call has changed since last check
func (c *Call) HasChanged() bool { return c.changed }

// SetChanged sets the changed flag
func (c *Call) SetChanged(v bool) { c.changed = v }

// AddMessage appends a message to the call
func (c *Call) AddMessage(msg *Msg) {
	msg.Call = c
	msg.Index = len(c.Msgs)
	c.Msgs = append(c.Msgs, msg)
	// Only mutable filters need their cached result invalidated
	if FilterGet(FilterPayload) != "" || FilterGet(FilterCallList) != "" {
		c.filtered = -1
	}
	c.changed = true
}

// AddStream adds a RTP/RTCP stream to the call
func (c *Call) AddStream(s *Stream) {
	c.Streams = append(c.Streams, s)
	c.changed = true
}

// AddRTPPacket stores a RTP packet in the call
func (c *Call) AddRTPPacket(p *packet.Packet) {
	c.RTPPackets = append(c.RTPPackets, p)
	c.changed = true
}

// MsgCount returns the number of messages of the call
func (c *Call) MsgCount() int { return len(c.Msgs) }

// FirstMsg returns the first message (or nil)
func (c *Call) FirstMsg() *Msg {
	if len(c.Msgs) == 0 {
		return nil
	}
	return c.Msgs[0]
}

// LastMsg returns the last message (or nil)
func (c *Call) LastMsg() *Msg {
	if len(c.Msgs) == 0 {
		return nil
	}
	return c.Msgs[len(c.Msgs)-1]
}

// IsActive returns true if the call is in setup or in progress
func (c *Call) IsActive() bool {
	return c.State == CallStateCallSetup || c.State == CallStateInCall
}

// IsInvite returns true if the dialog starts with an INVITE
func (c *Call) IsInvite() bool {
	if f := c.FirstMsg(); f != nil {
		return f.ReqResp == MethodInvite
	}
	return false
}

// retransCheck marks msg as retransmission if previous message with the
// same addresses has the same payload
func (c *Call) retransCheck(msg *Msg) {
	var prev *Msg
	for i := msg.Index - 1; i >= 0; i-- {
		p := c.Msgs[i]
		if p.Packet.Src.Equals(msg.Packet.Src) && p.Packet.Dst.Equals(msg.Packet.Dst) {
			prev = p
			break
		}
	}
	if prev != nil && strings.EqualFold(msg.Payload(), prev.Payload()) {
		msg.Retrans = prev
	}
}

// MsgWithMedia returns the message whose SDP has the given address
func (c *Call) MsgWithMedia(dst packet.Address) *Msg {
	for _, msg := range c.Msgs {
		for _, media := range msg.Medias {
			if dst.Equals(media.Address) {
				return msg
			}
		}
	}
	return nil
}

// updateState updates the call state machine with a new message
func (c *Call) updateState(msg *Msg) {
	if !c.IsInvite() {
		return
	}
	old := c.State
	rr := msg.ReqResp
	if c.State != 0 {
		switch {
		case c.State == CallStateCallSetup:
			if rr == MethodAck && c.InviteCSeq == msg.CSeq {
				c.State = CallStateInCall
				c.CStartMsg = msg
			} else if rr == MethodCancel {
				c.State = CallStateCancelled
			} else if rr == 480 || rr == 486 || rr == 600 {
				c.State = CallStateBusy
			} else if rr > 400 && c.InviteCSeq == msg.CSeq {
				c.State = CallStateRejected
			} else if rr == 181 || rr == 302 || rr == 301 {
				c.State = CallStateDiverted
			}
		case c.State == CallStateInCall:
			if rr == MethodBye {
				c.State = CallStateCompleted
				c.CEndMsg = msg
			}
		case rr == MethodInvite:
			c.InviteCSeq = msg.CSeq
			c.State = CallStateCallSetup
		}
	} else if rr == MethodInvite {
		c.InviteCSeq = msg.CSeq
		c.State = CallStateCallSetup
	}
	if c.State != old {
		filterCallStateChanged(c)
	}
}

func (c *Call) codec() string {
	if c.State != CallStateInCall && c.State != CallStateCompleted {
		return ""
	}
	for i := len(c.Msgs) - 1; i >= 0; i-- {
		msg := c.Msgs[i]
		if msg.ReqResp != MethodAck && (msg.ReqResp < 100 || msg.ReqResp >= 300) {
			continue
		}
		for _, media := range msg.Medias {
			if media.Type != "audio" || media.Address.Port == 0 {
				continue
			}
			code := media.FmtCode
			format := media.Format(code)
			if format == "Unassigned" {
				format = RTPStandardName(code)
			}
			if format != "" {
				return fmt.Sprintf("%d/%s", code, format)
			}
			return fmt.Sprintf("%d", code)
		}
	}
	return ""
}

// Attribute returns the value of a call attribute
func (c *Call) Attribute(id AttrID) string {
	if c == nil {
		return ""
	}
	switch id {
	case AttrCallIndex:
		return strconv.Itoa(c.Index)
	case AttrCallID:
		return truncAttr(c.CallID)
	case AttrXCallID:
		return truncAttr(c.XCallID)
	case AttrMsgCnt:
		return strconv.Itoa(len(c.Msgs))
	case AttrCallState:
		return StateString(c.State)
	case AttrCodec:
		return c.codec()
	case AttrTransport:
		if f := c.FirstMsg(); f != nil {
			return packet.TransportString(f.Packet.Type)
		}
		return ""
	case AttrConvDur:
		if c.CStartMsg == nil || c.CEndMsg == nil {
			return ""
		}
		return TimeToDuration(c.CStartMsg.Time(), c.CEndMsg.Time())
	case AttrTotalDur:
		return TimeToDuration(c.FirstMsg().Time(), c.LastMsg().Time())
	case AttrReasonTxt:
		return truncAttr(c.ReasonTxt)
	case AttrWarning:
		if c.Warning != 0 {
			return strconv.Itoa(c.Warning)
		}
		return ""
	}
	return c.FirstMsg().Attribute(id)
}

// StateString returns the text of a call state
func StateString(state int) string {
	switch state {
	case CallStateCallSetup:
		return "CALL SETUP"
	case CallStateInCall:
		return "IN CALL"
	case CallStateCancelled:
		return "CANCELLED"
	case CallStateRejected:
		return "REJECTED"
	case CallStateBusy:
		return "BUSY"
	case CallStateDiverted:
		return "DIVERTED"
	case CallStateCompleted:
		return "COMPLETED"
	}
	return ""
}

// AttrCompare compares two calls by attribute
func AttrCompare(one, two *Call, id AttrID) int {
	cmpInt := func(a, b int) int {
		switch {
		case a == b:
			return 0
		case a > b:
			return 1
		}
		return -1
	}
	switch id {
	case AttrCallIndex:
		return cmpInt(one.Index, two.Index)
	case AttrMsgCnt:
		return cmpInt(len(one.Msgs), len(two.Msgs))
	}
	a, b := one.Attribute(id), two.Attribute(id)
	switch {
	case a == "" && b == "":
		return 0
	case b == "":
		return 1
	case a == "":
		return -1
	}
	return strings.Compare(a, b)
}

// RelatedCalls returns the calls shown in the extended call flow of c and
// the call whose Call-ID names the group. A call with X-Call-ID headers
// shows each referenced call and the calls related to them; otherwise the
// call and the calls that reference it. ok is false when none of the
// referenced calls has been captured.
func RelatedCalls(c *Call) (calls []*Call, root *Call, ok bool) {
	add := func(x *Call) {
		for _, y := range calls {
			if x == y {
				return
			}
		}
		calls = append(calls, x)
	}
	if len(c.XCallIDs) == 0 && c.XCallID == "" {
		add(c)
		for _, x := range c.XCalls {
			add(x)
		}
		return calls, c, true
	}
	ids := c.XCallIDs
	if len(ids) == 0 {
		ids = []string{c.XCallID}
	}
	for _, id := range ids {
		if parent := FindByCallID(id); parent != nil {
			if root == nil {
				root = parent
			}
			add(parent)
			for _, x := range parent.XCalls {
				add(x)
			}
		}
	}
	return calls, root, root != nil
}

// AddXCall links a call related by X-Call-ID
func (c *Call) AddXCall(x *Call) {
	if c == nil || x == nil {
		return
	}
	c.changed = true
	c.XCalls = append(c.XCalls, x)
}
