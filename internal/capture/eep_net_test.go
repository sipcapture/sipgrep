// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package capture

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// acceptHEP accepts a connection and waits for a HEP packet on it
func acceptHEP(t *testing.T, l net.Listener, send func()) net.Conn {
	t.Helper()
	got := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- nil
			return
		}
		buf := make([]byte, 4)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "HEP3" {
			c.Close()
			c = nil
		}
		got <- c
	}()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		send()
		select {
		case c := <-got:
			if c == nil {
				t.Fatal("no HEP packet received")
			}
			return c
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatal("HEP sender did not connect")
	return nil
}

// The HEP sender connects again when the TCP connection to the server is
// lost, instead of stopping to send for the rest of the capture
func TestHEPSendReconnects(t *testing.T) {
	old := eepRedialDelay
	eepRedialDelay = 20 * time.Millisecond
	t.Cleanup(func() { eepRedialDelay = old })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	setting.Init(true)
	for id, v := range map[setting.ID]string{setting.EEPSend: "on", setting.EEPSendVer: "3",
		setting.EEPSendProto: "tcp", setting.EEPSendAddr: host, setting.EEPSendPort: port} {
		setting.SetValue(id, v)
	}
	t.Cleanup(func() { setting.Init(true) })
	if err := EEPInit(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eepDeinit)
	send := func() { eepSend(testPacket(4, "10.0.0.1", "10.0.0.2")) }
	c := acceptHEP(t, l, send)
	c.Close()
	l.Close()
	l, err = net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	acceptHEP(t, l, send).Close()
}

// Many HEP packets read at once from a TCP client are all parsed
func TestHEPTCPClientManyPackets(t *testing.T) {
	setting.Init(true)
	sip.Init(0, false, false)
	Init(0, false, false, 0)
	t.Cleanup(Close)
	var all []byte
	const n = 2000
	for i := 0; i < n; i++ {
		p := packet.New(4, 17, packet.Address{IP: "10.0.0.1", Port: 5060}, packet.Address{IP: "10.0.0.2", Port: 5060}, 0)
		p.AddFrame(packet.CaptureInfo{Timestamp: time.Unix(1700000000, int64(i)*1000)}, nil)
		p.SetPayload([]byte(sipMsg("OPTIONS sip:b@10.0.0.2 SIP/2.0", fmt.Sprintf("hep%d@x", i), "1 OPTIONS", "", "")))
		all = append(all, EncodeHEPv3(p, 1, "")...)
	}
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { eepTCPClient(b); close(done) }()
	for len(all) > 0 {
		k := 100000
		if k > len(all) {
			k = len(all)
		}
		if _, err := a.Write(all[:k]); err != nil {
			t.Fatal(err)
		}
		all = all[k:]
	}
	a.Close()
	<-done
	packet.Lock()
	defer packet.Unlock()
	if got := sip.Count(); got != n {
		t.Errorf("%d calls, want %d", got, n)
	}
}
