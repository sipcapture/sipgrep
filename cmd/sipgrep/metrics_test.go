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

package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/packet"
)

// freePort returns a port that was free a moment ago
func freePort(t *testing.T, network string) string {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Skip(err)
		}
		defer c.Close()
		_, p, _ := net.SplitHostPort(c.LocalAddr().String())
		return p
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func hepSIP(t *testing.T, payload string) []byte {
	t.Helper()
	p := packet.New(4, 17, packet.Address{IP: "10.0.0.1", Port: 5060}, packet.Address{IP: "10.0.0.2", Port: 5060}, 0)
	p.AddFrame(packet.CaptureInfo{Timestamp: time.Now()}, nil)
	p.SetPayload([]byte(strings.ReplaceAll(payload, "\n", "\r\n")))
	return capture.EncodeHEPv3(p, 2001, "")
}

// sipMsg builds a message of a dialog: a request when first is a method,
// else a response status line
func sipMsg(first, callID string, cseq int, method string) string {
	line := first + " sip:bob@10.0.0.2 SIP/2.0"
	toTag := ""
	if strings.HasPrefix(first, "SIP/2.0") {
		line, toTag = first, ";tag=b1"
	}
	return fmt.Sprintf("%s\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-%s-%d\n"+
		"From: <sip:alice@10.0.0.1>;tag=a1\nTo: <sip:bob@10.0.0.2>%s\nCall-ID: %s\n"+
		"CSeq: %d %s\nContent-Length: 0\n\n", line, callID, cseq, toTag, callID, cseq, method)
}

// TestMetricsHEP runs sipgrep listening for HEP with --metrics, sends it a
// call and an OPTIONS over HEP and checks the counters on /metrics
func TestMetricsHEP(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sipgrep")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	hepPort, metricsPort := freePort(t, "udp"), freePort(t, "tcp")
	cmd := exec.Command(bin, "-F", "-N", "-q",
		"-L", "udp:127.0.0.1:"+hepPort, "--metrics", "127.0.0.1:"+metricsPort)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })

	url := "http://127.0.0.1:" + metricsPort + "/metrics"
	scrape := func() (string, error) {
		resp, err := http.Get(url)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
			return "", fmt.Errorf("content type %q", ct)
		}
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	// wait for the server
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := scrape(); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("metrics endpoint: %v\nstderr: %s", err, stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	conn, err := net.Dial("udp", "127.0.0.1:"+hepPort)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// call-1 is answered (in call), call-2 is answered and hung up
	// (completed), opt-1 is an OPTIONS ping, then a packet that isn't HEP
	var payloads []string
	for _, id := range []string{"call-1", "call-2"} {
		payloads = append(payloads,
			sipMsg("INVITE", id, 1, "INVITE"), sipMsg("SIP/2.0 200 OK", id, 1, "INVITE"),
			sipMsg("ACK", id, 1, "ACK"))
	}
	payloads = append(payloads, sipMsg("BYE", "call-2", 2, "BYE"), sipMsg("SIP/2.0 200 OK", "call-2", 2, "BYE"),
		sipMsg("OPTIONS", "opt-1", 1, "OPTIONS"))
	for _, p := range payloads {
		if _, err := conn.Write(hepSIP(t, p)); err != nil {
			t.Fatal(err)
		}
		// UDP on loopback can drop a burst: keep the order and pace
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := conn.Write([]byte("garbage")); err != nil {
		t.Fatal(err)
	}

	want := []string{
		`sipgrep_capture_packets_total{source="hep"} 10`,
		`sipgrep_hep_invalid_total 1`,
		`sipgrep_sip_requests_total{method="INVITE"} 2`,
		`sipgrep_sip_requests_total{method="ACK"} 2`,
		`sipgrep_sip_requests_total{method="BYE"} 1`,
		`sipgrep_sip_requests_total{method="OPTIONS"} 1`,
		`sipgrep_sip_responses_total{code="200"} 3`,
		`sipgrep_dialogs_created_total 3`,
		`sipgrep_dialogs 3`,
		`sipgrep_calls{state="call_setup"} 0`,
		`sipgrep_calls{state="in_call"} 1`,
		`sipgrep_calls{state="completed"} 1`,
		`# TYPE sipgrep_sip_requests_total counter`,
		`# TYPE sipgrep_calls gauge`,
		`sipgrep_build_info{version="`,
	}
	var body string
	for deadline := time.Now().Add(10 * time.Second); ; {
		if body, err = scrape(); err != nil {
			t.Fatal(err)
		}
		missing := ""
		for _, w := range want {
			if !strings.Contains(body, w) {
				missing = w
				break
			}
		}
		if missing == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing %q in metrics:\n%s\nstderr: %s", missing, body, stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if os.Getenv("METRICS_DUMP") != "" {
		t.Log(body)
	}
}
