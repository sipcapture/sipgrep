/*
 * sipgrep - SIP messages flow viewer
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

package capture

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/gopacket/pcapgo"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

var fuzzLinks = []int{dltEN10MB, dltLinuxSLL, dltLinuxSLL2, dltRaw, dltNull, dltLoop, dltNFLog, dltIPNet, dltPPP, dltENC}

var fuzzOnce sync.Once

func fuzzSetup() {
	setting.Init(true)
	for _, id := range []setting.ID{setting.CaptureEEP, setting.CaptureESP, setting.CaptureDedup, setting.CaptureRTP, setting.RTPParse} {
		setting.SetValue(id, "on")
	}
	sip.Init(2000, false, false)
	Init(0, true, true, 0)
	cfg.keyfile = "../../testdata/tls.key"
	SetKeylog("../../testdata/tls13_aes128.keylog")
}

// FuzzParsePacket feeds arbitrary frames to the whole capture pipeline
// (link layer, IP reassembly, UDP/TCP/SCTP/ESP/GRE, HEP, TLS, WebSocket,
// RTP and SIP parsing). The first byte selects the link type.
func FuzzParsePacket(f *testing.F) {
	files, _ := filepath.Glob("../../testdata/*.pcap")
	for _, file := range files {
		fh, err := os.Open(file)
		if err != nil {
			continue
		}
		r, err := pcapgo.NewReader(fh)
		if err != nil {
			fh.Close()
			continue
		}
		li := 0
		for i, l := range fuzzLinks {
			if l == int(r.LinkType()) {
				li = i
			}
		}
		for n := 0; n < 40; n++ {
			data, _, err := r.ReadPacketData()
			if err != nil {
				break
			}
			f.Add(append([]byte{byte(li)}, data...))
		}
		fh.Close()
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) < 1 {
			return
		}
		fuzzOnce.Do(fuzzSetup)
		link := fuzzLinks[int(in[0])%len(fuzzLinks)]
		hl := DatalinkSize(link)
		s := newSource()
		s.link, s.linkHL = link, hl
		data := append([]byte(nil), in[1:]...)
		hdr := packet.CaptureInfo{CapLen: len(data), Len: len(data)}
		// twice, so reassembly and TCP/TLS state see a second segment
		s.parsePacket(hdr, data, link, hl)
		s.parsePacket(hdr, append([]byte(nil), data...), link, hl)
	})
}
