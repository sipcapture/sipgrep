/*
 * sipgrep - SIP messages flow viewer
 *
 * Copyright (C) 2014-2026 Homer Project (http://www.sipcapture.org)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package metrics

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestWriteText(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("t_total", "A counter.\nSecond line")
	c.Add(3)
	v := r.CounterVec("t_vec_total", "Vec.", "method", "code")
	v.With("INVITE", "200").Inc()
	v.With("BYE", "200").Add(2)
	v.With(`a"b\c`, "x\ny").Inc()
	r.GaugeFunc("t_gauge", "Gauge.", func() []Sample {
		return []Sample{{Labels: []string{"in_call"}, Value: 7}, {Labels: []string{"half"}, Value: 0.5}}
	}, "state")
	r.GaugeFunc("t_big", "Big.", func() []Sample { return []Sample{{Value: 1796310940}} })
	var b strings.Builder
	r.WriteText(&b)
	want := `# HELP t_total A counter.\nSecond line
# TYPE t_total counter
t_total 3
# HELP t_vec_total Vec.
# TYPE t_vec_total counter
t_vec_total{method="BYE",code="200"} 2
t_vec_total{method="INVITE",code="200"} 1
t_vec_total{method="a\"b\\c",code="x\ny"} 1
# HELP t_gauge Gauge.
# TYPE t_gauge gauge
t_gauge{state="in_call"} 7
t_gauge{state="half"} 0.5
# HELP t_big Big.
# TYPE t_big gauge
t_big 1796310940
`
	if got := b.String(); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestDuplicatePanics(t *testing.T) {
	r := NewRegistry()
	r.Counter("x", "")
	defer func() {
		if recover() == nil {
			t.Error("duplicate metric registered")
		}
	}()
	r.Counter("x", "")
}

func TestCounterVecConcurrent(t *testing.T) {
	r := NewRegistry()
	v := r.CounterVec("c_total", "", "k")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				v.With("a").Inc()
				if j%100 == 0 {
					r.WriteText(io.Discard)
				}
			}
		}()
	}
	wg.Wait()
	if n := v.With("a").Value(); n != 8000 {
		t.Errorf("count %d", n)
	}
}

func TestListenAddr(t *testing.T) {
	for in, want := range map[string]string{
		"9100":                ":9100",
		"127.0.0.1:9100":      "127.0.0.1:9100",
		":9100":               ":9100",
		"[::1]:9100":          "[::1]:9100",
		"http://0.0.0.0:9100": "0.0.0.0:9100",
	} {
		if got, err := ListenAddr(in); err != nil || got != want {
			t.Errorf("ListenAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "abc", "host:", "host:99999", "70000"} {
		if got, err := ListenAddr(in); err == nil {
			t.Errorf("ListenAddr(%q) = %q, want error", in, got)
		}
	}
}

func TestServe(t *testing.T) {
	r := NewRegistry()
	r.Counter("served_total", "Served.").Inc()
	srv, err := r.Serve("127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer srv.Close()
	resp, err := http.Get("http://" + srv.Addr() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "served_total 1\n") {
		t.Errorf("status %d body %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("content type %q", ct)
	}
	resp, err = http.Get("http://" + srv.Addr() + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("unknown path status %d", resp.StatusCode)
	}
}

// raw sends a raw request and returns the status line of the response
func raw(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(req))
	b, _ := io.ReadAll(c)
	line, _, _ := strings.Cut(string(b), "\r\n")
	return line
}

func TestServeRaw(t *testing.T) {
	r := NewRegistry()
	r.Counter("x_total", "X.")
	srv, err := r.Serve("127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer srv.Close()
	for req, want := range map[string]string{
		"GET /metrics HTTP/1.0\r\n\r\n":          "HTTP/1.1 200 OK",
		"GET /metrics?x=1 HTTP/1.1\nHost: a\n\n": "HTTP/1.1 200 OK",
		"HEAD /metrics HTTP/1.1\r\n\r\n":         "HTTP/1.1 200 OK",
		"POST /metrics HTTP/1.1\r\n\r\n":         "HTTP/1.1 405 Method Not Allowed",
		"GET /x HTTP/1.1\r\n\r\n":                "HTTP/1.1 404 Not Found",
		"garbage\r\n\r\n":                        "HTTP/1.1 400 Bad Request",
		"GET /" + strings.Repeat("a", 9000):      "HTTP/1.1 400 Bad Request",
	} {
		if got := raw(t, srv.Addr(), req); got != want {
			t.Errorf("%.40q: %q, want %q", req, got, want)
		}
	}
	// a client that sends nothing doesn't block Close for long
	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
}
