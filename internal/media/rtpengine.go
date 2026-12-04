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

package media

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// RTPengine defaults and limits
const (
	RTPengineDefaultAddr = "127.0.0.1:2223"
	RTPengineMaxCalls    = 200
	RTPengineMaxLegs     = 2
	bencMaxDepth         = 32
	rtpengineTimeout     = 500 * time.Millisecond
)

// RTPengineLeg is a call leg (from-tag/to-tag) as seen by rtpengine
type RTPengineLeg struct {
	Tag        string
	Address    string
	Port       uint
	Packets    uint64
	Bytes      uint64
	Errors     uint64
	Kbps       float64
	Kernelized bool
}

// RTPengineCall is a call as seen by rtpengine
type RTPengineCall struct {
	CallID string
	Legs   []RTPengineLeg
}

// RTPengineStatus is the poller status
type RTPengineStatus int

// RTPengine poller statuses
const (
	RTPengineIdle RTPengineStatus = iota
	RTPengineConnecting
	RTPengineUnreachable
	RTPengineConnected
)

var rtpe = struct {
	sync.Mutex
	addr    string
	started bool
	status  RTPengineStatus
	calls   []RTPengineCall
}{addr: RTPengineDefaultAddr}

// ---- bencode ----

type bdict map[string]interface{}

func bdecode(b []byte, depth int) (interface{}, []byte, error) {
	if len(b) == 0 || depth > bencMaxDepth {
		return nil, nil, errors.New("bencode: malformed")
	}
	switch c := b[0]; {
	case c == 'i':
		end := bytes.IndexByte(b, 'e')
		if end < 0 {
			return nil, nil, errors.New("bencode: bad int")
		}
		v, err := strconv.ParseInt(string(b[1:end]), 10, 64)
		if err != nil {
			return nil, nil, err
		}
		return v, b[end+1:], nil
	case c == 'l':
		var list []interface{}
		b = b[1:]
		for len(b) > 0 && b[0] != 'e' {
			var v interface{}
			var err error
			if v, b, err = bdecode(b, depth+1); err != nil {
				return nil, nil, err
			}
			list = append(list, v)
		}
		if len(b) == 0 {
			return nil, nil, errors.New("bencode: unterminated list")
		}
		return list, b[1:], nil
	case c == 'd':
		d := bdict{}
		b = b[1:]
		for len(b) > 0 && b[0] != 'e' {
			k, rest, err := bdecode(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, nil, errors.New("bencode: bad key")
			}
			var v interface{}
			if v, rest, err = bdecode(rest, depth+1); err != nil {
				return nil, nil, err
			}
			d[ks] = v
			b = rest
		}
		if len(b) == 0 {
			return nil, nil, errors.New("bencode: unterminated dict")
		}
		return d, b[1:], nil
	case c >= '0' && c <= '9':
		colon := bytes.IndexByte(b, ':')
		if colon < 0 {
			return nil, nil, errors.New("bencode: bad string")
		}
		n, err := strconv.Atoi(string(b[:colon]))
		if err != nil || n < 0 || colon+1+n > len(b) {
			return nil, nil, errors.New("bencode: bad string length")
		}
		return string(b[colon+1 : colon+1+n]), b[colon+1+n:], nil
	}
	return nil, nil, errors.New("bencode: unknown type")
}

func bstr(v interface{}) string {
	s, _ := v.(string)
	return s
}

func bint(v interface{}) (uint64, bool) {
	i, ok := v.(int64)
	if !ok || i < 0 {
		return 0, false
	}
	return uint64(i), true
}

func blist(v interface{}) []interface{} {
	l, _ := v.([]interface{})
	return l
}

func bget(v interface{}, key string) interface{} {
	if d, ok := v.(bdict); ok {
		return d[key]
	}
	return nil
}

func parseStream(st interface{}, leg *RTPengineLeg) {
	rtp, kernel, noKernel := false, false, false
	for _, f := range blist(bget(st, "flags")) {
		switch bstr(f) {
		case "RTP":
			rtp = true
		case "kernelized":
			kernel = true
		case "no kernel support":
			noKernel = true
		}
	}
	if kernel && !noKernel {
		leg.Kernelized = true
	}
	if !rtp {
		return
	}
	stats := bget(st, "stats")
	if x, ok := bint(bget(stats, "packets")); ok {
		leg.Packets += x
	}
	if x, ok := bint(bget(stats, "bytes")); ok {
		leg.Bytes += x
	}
	if x, ok := bint(bget(stats, "errors")); ok {
		leg.Errors += x
	}
	ep := bget(st, "endpoint")
	if leg.Address == "" {
		if a := bstr(bget(ep, "address")); a != "" {
			leg.Address = a
			if x, ok := bint(bget(ep, "port")); ok {
				leg.Port = uint(x)
			}
		}
	}
}

// ParseQuery parses the response dictionary of a NG "query" command
func ParseQuery(buf []byte, call *RTPengineCall) error {
	v, _, err := bdecode(buf, 0)
	if err != nil {
		return err
	}
	if bstr(bget(v, "result")) != "ok" {
		return errors.New("rtpengine: query failed")
	}
	tags, ok := bget(v, "tags").(bdict)
	if !ok {
		return errors.New("rtpengine: no tags")
	}
	call.Legs = nil
	// Keep a stable order of legs
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, tag := range keys {
		if len(call.Legs) >= RTPengineMaxLegs {
			break
		}
		leg := RTPengineLeg{Tag: tag}
		for _, m := range blist(bget(tags[tag], "medias")) {
			for _, st := range blist(bget(m, "streams")) {
				parseStream(st, &leg)
			}
		}
		call.Legs = append(call.Legs, leg)
	}
	return nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ---- NG protocol ----

type ngClient struct {
	conn    net.Conn
	seq     uint
	started int64
	buf     []byte
}

func ngConnect(addr string) (*ngClient, error) {
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return nil, err
	}
	return &ngClient{conn: conn, started: time.Now().Unix(), buf: make([]byte, 65536)}, nil
}

func (c *ngClient) request(body string) ([]byte, error) {
	c.seq++
	cookie := fmt.Sprintf("%d_%d_%d ", os.Getpid(), c.started, c.seq)
	if _, err := c.conn.Write([]byte(cookie + body)); err != nil {
		return nil, err
	}
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(rtpengineTimeout))
		n, err := c.conn.Read(c.buf)
		if err != nil {
			return nil, err
		}
		if n > len(cookie) && string(c.buf[:len(cookie)]) == cookie {
			return append([]byte(nil), c.buf[len(cookie):n]...), nil
		}
	}
}

func (c *ngClient) pollCalls() ([]RTPengineCall, error) {
	resp, err := c.request(fmt.Sprintf("d7:command4:list5:limiti%dee", RTPengineMaxCalls))
	if err != nil {
		return nil, err
	}
	v, _, err := bdecode(resp, 0)
	if err != nil {
		return nil, err
	}
	list, ok := bget(v, "calls").([]interface{})
	if !ok {
		return nil, errors.New("rtpengine: no calls")
	}
	var calls []RTPengineCall
	for i, id := range list {
		if i >= RTPengineMaxCalls {
			break
		}
		callid := bstr(id)
		if callid == "" || len(callid) >= 128 {
			continue
		}
		resp, err := c.request(fmt.Sprintf("d7:command5:query7:call-id%d:%se", len(callid), callid))
		if err != nil {
			continue
		}
		call := RTPengineCall{CallID: callid}
		if ParseQuery(resp, &call) == nil {
			calls = append(calls, call)
		}
	}
	return calls, nil
}

func findLeg(callid, tag string) *RTPengineLeg {
	for i := range rtpe.calls {
		if rtpe.calls[i].CallID != callid {
			continue
		}
		for j := range rtpe.calls[i].Legs {
			if rtpe.calls[i].Legs[j].Tag == tag {
				return &rtpe.calls[i].Legs[j]
			}
		}
	}
	return nil
}

func publish(calls []RTPengineCall, status RTPengineStatus, elapsed float64) {
	rtpe.Lock()
	defer rtpe.Unlock()
	for i := range calls {
		for j := range calls[i].Legs {
			leg := &calls[i].Legs[j]
			old := findLeg(calls[i].CallID, leg.Tag)
			if old != nil && elapsed > 0 && leg.Bytes >= old.Bytes {
				leg.Kbps = float64(leg.Bytes-old.Bytes) * 8 / 1000 / elapsed
			}
		}
	}
	rtpe.calls = calls
	rtpe.status = status
}

func poller() {
	var client *ngClient
	var last time.Time
	for {
		var calls []RTPengineCall
		if client == nil {
			rtpe.Lock()
			addr := rtpe.addr
			rtpe.Unlock()
			client, _ = ngConnect(addr)
		}
		if client != nil {
			var err error
			if calls, err = client.pollCalls(); err != nil {
				client.conn.Close()
				client = nil
				calls = nil
			}
		}
		now := time.Now()
		elapsed := 0.0
		if !last.IsZero() {
			elapsed = now.Sub(last).Seconds()
		}
		status := RTPengineUnreachable
		if client != nil {
			status = RTPengineConnected
		}
		publish(calls, status, elapsed)
		last = now
		time.Sleep(time.Second)
	}
}

// RTPengineSetAddress sets the NG control address (host:port)
func RTPengineSetAddress(addr string) {
	rtpe.Lock()
	rtpe.addr = addr
	rtpe.Unlock()
}

// RTPengineAddress returns the NG control address
func RTPengineAddress() string {
	rtpe.Lock()
	defer rtpe.Unlock()
	return rtpe.addr
}

// RTPengineStart starts the background poller (once)
func RTPengineStart() {
	rtpe.Lock()
	defer rtpe.Unlock()
	if !rtpe.started {
		rtpe.started = true
		rtpe.status = RTPengineConnecting
		go poller()
	}
}

// RTPengineGetStatus returns the poller status
func RTPengineGetStatus() RTPengineStatus {
	rtpe.Lock()
	defer rtpe.Unlock()
	return rtpe.status
}

// RTPengineSnapshot returns a copy of the last polled calls
func RTPengineSnapshot() []RTPengineCall {
	rtpe.Lock()
	defer rtpe.Unlock()
	out := make([]RTPengineCall, len(rtpe.calls))
	for i, c := range rtpe.calls {
		out[i] = RTPengineCall{CallID: c.CallID, Legs: append([]RTPengineLeg(nil), c.Legs...)}
	}
	return out
}
