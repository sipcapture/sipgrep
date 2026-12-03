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

// Package metrics keeps the counters of the capture and SIP pipeline and
// serves them over HTTP in the Prometheus text exposition format
// (--metrics). It has no dependencies besides the standard library, so the
// binary stays static and small. Counting costs one atomic add per event
// and is always on; nothing is served unless Serve is called.
package metrics

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Counter is a monotonically increasing value
type Counter struct{ v atomic.Uint64 }

// Inc adds one to the counter
func (c *Counter) Inc() { c.v.Add(1) }

// Add adds n to the counter
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Value returns the current value
func (c *Counter) Value() uint64 { return c.v.Load() }

// CounterVec is a family of counters told apart by the values of a fixed
// set of labels. Callers must keep the label values bounded.
type CounterVec struct {
	labels []string
	mu     sync.RWMutex
	m      map[string]*Counter
}

// With returns the counter of the given label values (one per label)
func (v *CounterVec) With(values ...string) *Counter {
	key := strings.Join(values, "\xff")
	v.mu.RLock()
	c := v.m[key]
	v.mu.RUnlock()
	if c != nil {
		return c
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if c = v.m[key]; c == nil {
		c = &Counter{}
		v.m[key] = c
	}
	return c
}

// Sample is one value of a metric computed at scrape time
type Sample struct {
	Labels []string // label values, in the order of the metric's labels
	Value  float64
}

type kind int

const (
	kindCounter kind = iota
	kindGauge
)

type metric struct {
	name, help string
	kind       kind
	labels     []string
	counter    *Counter
	vec        *CounterVec
	collect    func() []Sample
}

// Registry is a set of metrics
type Registry struct {
	mu      sync.Mutex
	metrics []*metric
	names   map[string]bool
}

// NewRegistry returns an empty registry
func NewRegistry() *Registry { return &Registry{names: map[string]bool{}} }

func (r *Registry) add(m *metric) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.names[m.name] {
		panic("metrics: duplicate metric " + m.name)
	}
	r.names[m.name] = true
	r.metrics = append(r.metrics, m)
}

// Counter registers a counter without labels
func (r *Registry) Counter(name, help string) *Counter {
	c := &Counter{}
	r.add(&metric{name: name, help: help, kind: kindCounter, counter: c})
	return c
}

// CounterVec registers a family of counters with labels
func (r *Registry) CounterVec(name, help string, labels ...string) *CounterVec {
	v := &CounterVec{labels: labels, m: map[string]*Counter{}}
	r.add(&metric{name: name, help: help, kind: kindCounter, labels: labels, vec: v})
	return v
}

// GaugeFunc registers a gauge whose samples are computed at scrape time
func (r *Registry) GaugeFunc(name, help string, collect func() []Sample, labels ...string) {
	r.add(&metric{name: name, help: help, kind: kindGauge, labels: labels, collect: collect})
}

// CounterFunc registers a counter whose samples are computed at scrape
// time, for totals kept elsewhere (e.g. by the kernel)
func (r *Registry) CounterFunc(name, help string, collect func() []Sample, labels ...string) {
	r.add(&metric{name: name, help: help, kind: kindCounter, labels: labels, collect: collect})
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func writeSample(w io.Writer, name string, labels, values []string, v string) {
	var b strings.Builder
	b.WriteString(name)
	if len(labels) > 0 {
		b.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				b.WriteByte(',')
			}
			val := ""
			if i < len(values) {
				val = values[i]
			}
			fmt.Fprintf(&b, "%s=\"%s\"", l, labelEscaper.Replace(val))
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(v)
	b.WriteByte('\n')
	io.WriteString(w, b.String())
}

// WriteText writes all metrics in the Prometheus text format (0.0.4)
func (r *Registry) WriteText(w io.Writer) {
	r.mu.Lock()
	ms := append([]*metric(nil), r.metrics...)
	r.mu.Unlock()
	for _, m := range ms {
		typ := "counter"
		if m.kind == kindGauge {
			typ = "gauge"
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", m.name, helpEscaper.Replace(m.help), m.name, typ)
		switch {
		case m.counter != nil:
			writeSample(w, m.name, nil, nil, strconv.FormatUint(m.counter.Value(), 10))
		case m.vec != nil:
			m.vec.mu.RLock()
			keys := make([]string, 0, len(m.vec.m))
			for k := range m.vec.m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			vals := make([]uint64, len(keys))
			for i, k := range keys {
				vals[i] = m.vec.m[k].Value()
			}
			m.vec.mu.RUnlock()
			for i, k := range keys {
				writeSample(w, m.name, m.labels, strings.Split(k, "\xff"), strconv.FormatUint(vals[i], 10))
			}
		case m.collect != nil:
			for _, s := range m.collect() {
				writeSample(w, m.name, m.labels, s.Labels, formatValue(s.Value))
			}
		}
	}
}

// Server is a running metrics HTTP server. It is a minimal HTTP/1.x
// responder (one request per connection) instead of net/http, which would
// add about 2 MB to the static binary for one read-only endpoint.
type Server struct {
	reg  *Registry
	ln   net.Listener
	sem  chan struct{}
	once sync.Once
}

// Addr returns the address the server listens on
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Close stops accepting scrapes. A scrape in progress finishes on its own
// (bounded by the I/O timeout), so Close never delays the exit.
func (s *Server) Close() error {
	var err error
	s.once.Do(func() { err = s.ln.Close() })
	return err
}

const (
	maxConns       = 16
	maxRequestSize = 8 << 10
	ioTimeout      = 10 * time.Second
)

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case s.sem <- struct{}{}:
		default:
			c.Close() // too many scrapers at once
			continue
		}
		go func() {
			defer func() { c.Close(); <-s.sem }()
			s.handle(c)
		}()
	}
}

// readRequest reads the request head and returns its method and path
func readRequest(r io.Reader) (method, path string, err error) {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 1024)
	for !bytes.Contains(buf, []byte("\r\n\r\n")) && !bytes.Contains(buf, []byte("\n\n")) {
		if len(buf) >= maxRequestSize {
			return "", "", errors.New("request too large")
		}
		n, err := r.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			return "", "", err
		}
	}
	line, _, _ := bytes.Cut(buf, []byte("\n"))
	f := strings.Fields(strings.TrimSpace(string(line)))
	if len(f) != 3 || !strings.HasPrefix(f[2], "HTTP/1.") {
		return "", "", errors.New("bad request line")
	}
	path = f[1]
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return f[0], path, nil
}

func (s *Server) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(ioTimeout))
	method, path, err := readRequest(c)
	status, ctype := "200 OK", "text/plain; version=0.0.4; charset=utf-8"
	var body bytes.Buffer
	switch {
	case err != nil:
		status, ctype = "400 Bad Request", "text/plain; charset=utf-8"
		body.WriteString("bad request\n")
	case method != "GET" && method != "HEAD":
		status, ctype = "405 Method Not Allowed", "text/plain; charset=utf-8"
		body.WriteString("method not allowed\n")
	case path == "/metrics":
		s.reg.WriteText(&body)
	case path == "/":
		ctype = "text/html; charset=utf-8"
		body.WriteString(`<html><head><title>sipgrep</title></head><body><a href="/metrics">metrics</a></body></html>`)
	default:
		status, ctype = "404 Not Found", "text/plain; charset=utf-8"
		body.WriteString("not found\n")
	}
	fmt.Fprintf(c, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		status, ctype, body.Len())
	if method != "HEAD" {
		c.Write(body.Bytes())
	}
}

// ListenAddr turns a --metrics argument into a listen address: a bare port
// ("9100") listens on all addresses, "host:port" and "[v6]:port" as given
func ListenAddr(arg string) (string, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return "", fmt.Errorf("empty metrics address")
	}
	if _, err := strconv.ParseUint(arg, 10, 16); err == nil {
		return ":" + arg, nil
	}
	arg = strings.TrimPrefix(arg, "http://")
	host, port, err := net.SplitHostPort(arg)
	if err != nil {
		return "", fmt.Errorf("invalid metrics address %q (use port or host:port)", arg)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", fmt.Errorf("invalid metrics port %q", port)
	}
	return net.JoinHostPort(host, port), nil
}

// Serve starts serving the registry on addr (see ListenAddr) at /metrics,
// and a short index page at /
func (r *Registry) Serve(addr string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{reg: r, ln: ln, sem: make(chan struct{}, maxConns)}
	go s.serve()
	return s, nil
}
