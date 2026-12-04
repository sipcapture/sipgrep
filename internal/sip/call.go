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
	"regexp"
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
	// hdrs caches the values of custom header attributes
	hdrs map[AttrID]*hdrCache
	// identity caches the STIR/SHAKEN Identity of the dialog
	identity hdrCache
	ident    *Identity
	// inActive tells if the call is in the active calls list, activeSeq
	// its order there and list the call list that indexes its streams
	inActive  bool
	activeSeq uint64
	list      *CallList
	// mem is the estimated memory held by the stored packets of the
	// call, accounted in the list mem while stored is true
	mem   int64
	owner *CallList
}

// hdrCache is the value of a header in a dialog: the first message that
// has it. scanned is the number of messages already searched.
type hdrCache struct {
	scanned int
	value   string
}

// lookup searches the header in the messages not scanned yet
func (h *hdrCache) lookup(c *Call, re *regexp.Regexp, match func(*regexp.Regexp, string) string) string {
	for h.value == "" && h.scanned < len(c.Msgs) {
		h.value = match(re, c.Msgs[h.scanned].Payload())
		h.scanned++
	}
	return h.value
}

// HeaderAttribute returns the value of a custom header attribute
func (c *Call) headerAttribute(id AttrID) string {
	a := attrGet(id)
	if a.re == nil {
		return ""
	}
	if c.hdrs == nil {
		c.hdrs = map[AttrID]*hdrCache{}
	}
	h := c.hdrs[id]
	if h == nil {
		h = &hdrCache{}
		c.hdrs[id] = h
	}
	return h.lookup(c, a.re, headerMatch)
}

// Identity returns the decoded STIR/SHAKEN Identity header of the dialog
// (the first message that has it) or nil
func (c *Call) Identity() *Identity {
	if c.identity.value == "" {
		if v := c.identity.lookup(c, identityRegex, headerMatchFull); v != "" {
			c.ident, _ = ParseIdentity(v)
		}
	}
	return c.ident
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
	c.addMem(msgMemSize(msg))
	// Only mutable filters need their cached result invalidated
	if FilterGet(FilterPayload) != "" || FilterGet(FilterCallList) != "" {
		c.filtered = -1
	}
	c.changed = true
}

// AddStream adds a RTP/RTCP stream to the call
func (c *Call) AddStream(s *Stream) {
	c.Streams = append(c.Streams, s)
	c.addMem(streamOverhead)
	c.changed = true
	c.streamAdded(s)
}

// AddRTPPacket stores a RTP packet in the call
func (c *Call) AddRTPPacket(p *packet.Packet) {
	c.RTPPackets = append(c.RTPPackets, p)
	c.changed = true
	c.addMem(p.MemSize() + 8)
	if c.owner != nil {
		c.owner.enforceMemLimit(c)
	}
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
	case AttrAttest, AttrIdentityOrig, AttrIdentityDest:
		ident := c.Identity()
		if ident == nil {
			return ""
		}
		switch id {
		case AttrAttest:
			return truncAttr(ident.Attest)
		case AttrIdentityOrig:
			return truncAttr(ident.OrigTN)
		}
		return truncAttr(strings.Join(ident.DestTN, ","))
	}
	if id >= AttrCount {
		return c.headerAttribute(id)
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

// trimTransactions limits the number of transactions (distinct CSeq
// numbers) kept in the dialog to max (at least 2). The first transaction,
// that creates the dialog, is always kept; the oldest of the rest are
// removed. Returns true if messages have been removed.
func (c *Call) trimTransactions(max int) bool {
	if max < 2 {
		max = 2
	}
	if len(c.Msgs) <= max {
		return false
	}
	var order []uint32
	seen := make(map[uint32]struct{}, max+1)
	for _, m := range c.Msgs {
		if _, ok := seen[m.CSeq]; !ok {
			seen[m.CSeq] = struct{}{}
			order = append(order, m.CSeq)
		}
	}
	if len(order) <= max {
		return false
	}
	first := order[0]
	drop := make(map[uint32]struct{}, len(order)-max)
	for _, cseq := range order[1 : len(order)-max+1] {
		if cseq != first {
			drop[cseq] = struct{}{}
		}
	}
	kept := c.Msgs[:0]
	for _, m := range c.Msgs {
		if _, ok := drop[m.CSeq]; ok {
			c.addMem(-m.mem)
			continue
		}
		m.Index = len(kept)
		kept = append(kept, m)
	}
	for i := len(kept); i < len(c.Msgs); i++ {
		c.Msgs[i] = nil
	}
	c.Msgs = kept
	// Header caches point to message positions: rescan unless found
	for id, h := range c.hdrs {
		if h.value == "" {
			delete(c.hdrs, id)
		}
	}
	if c.identity.value == "" {
		c.identity = hdrCache{}
	}
	c.changed = true
	return true
}
