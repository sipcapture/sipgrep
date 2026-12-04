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

// Package cli implements the classic grep-like sipgrep 2.x behaviour on top
// of the sipgrep 3.0 capture, reassembly and HEP pipeline. It is reached
// through the "sipgrep cli ..." subcommand and keeps the original
// command-line options.
package cli

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/getopt"
	"github.com/sipcapture/sipgrep/internal/metrics"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/version"
)

// shortOpts mirrors the getopt string of sipgrep 2.x.
// timeNow is the wall clock; tests replace it.
var timeNow = time.Now

const shortOpts = "axNhCXViwmpevlDTRMGJgUs:n:c:q:H:d:A:I:O:S:F:P:f:t:j:K:Q:z:L:"

// long-only option identifiers
const (
	optOutput = 0x10000 + iota
	optJSON
	optMetrics
)

var longOpts = []getopt.LongOption{
	{Name: "output", HasArg: true, Short: optOutput},
	{Name: "json", HasArg: false, Short: optJSON},
	{Name: "metrics", HasArg: true, Short: optMetrics},
	{Name: "help", HasArg: false, Short: 'h'},
	{Name: "version", HasArg: false, Short: 'V'},
}

// output formats
const (
	formatText = iota
	formatNDJSON
	formatJSON
)

// split/stop condition types
const (
	condNone = iota
	condDuration
	condFilesize
)

type options struct {
	ignoreCase  bool
	invert      bool
	wordMatch   bool
	multiline   bool // DOTALL: a match expression may span lines
	dialogMatch bool
	showEmpty   bool
	showProto   bool
	useColor    bool
	delay       bool // -D replay offline at recorded intervals
	report      bool // -G dialog report
	cleanup     bool // dialog clean-up during trace (disabled by -g)
	ignoreBad   bool // -x
	stats       bool // -z statistics mode

	quiet  int // verbosity (sipgrep 2 "quiet" level)
	format int // formatText, formatNDJSON or formatJSON

	maxMatches int
	matchAfter int
	limitLen   int
	snaplen    int

	portrange  string
	device     string
	readFiles  []string
	dumpFile   string
	filterFile string
	homerURL   string
	listenURL  string

	fromFilter    string
	toFilter      string
	contactFilter string

	killUA string // -J/-j: reply with the stop packet to a scanner with this UA

	statsDuration int

	stopType   int
	stopValue  int
	splitType  int
	splitValue int

	bpf       string
	matchExpr string

	metricsAddr string // --metrics
}

// Run executes the sipgrep 2.x compatible grep mode.
func Run(args []string) int {
	o := &options{
		multiline:   true,
		dialogMatch: true,
		useColor:    true,
		cleanup:     true,
		quiet:       1,
		portrange:   "5060-5061",
	}

	opts, rest, err := getopt.Parse(args, shortOpts, longOpts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		usage()
		return 1
	}
	for _, op := range opts {
		switch op.Opt {
		case optMetrics:
			o.metricsAddr = op.Arg
		case 'h':
			usage()
			return 0
		case 'V':
			fmt.Printf("sipgrep: V%s\n", version.Version)
			return 0
		case optJSON:
			o.format = formatNDJSON
		case optOutput:
			switch strings.ToLower(op.Arg) {
			case "text":
				o.format = formatText
			case "ndjson", "jsonl":
				o.format = formatNDJSON
			case "json":
				o.format = formatJSON
			default:
				fmt.Fprintf(os.Stderr, "unknown output format %q: use text, ndjson or json\n", op.Arg)
				return 1
			}
		case 'i':
			o.ignoreCase = true
		case 'x':
			o.ignoreBad = true
		case 'a':
			// Reassembly is always on in 3.0; accepted for compatibility.
		case 'F':
			o.filterFile = op.Arg
		case 'S':
			o.limitLen = atoi(op.Arg)
		case 'z':
			o.quiet = 5
			o.statsDuration = atoi(op.Arg)
			o.stats = true
		case 'q':
			if t, v, ok := parseCond(op.Arg); ok {
				o.stopType, o.stopValue = t, v
			} else {
				fmt.Println("bad format, should be 'duration:NUM' or 'filesize:NUM'")
				return 1
			}
		case 'Q':
			if t, v, ok := parseCond(op.Arg); ok {
				o.splitType, o.splitValue = t, v
			} else {
				fmt.Println("bad format, should be 'duration:NUM' or 'filesize:NUM'")
				return 1
			}
		case 'J':
			o.killUA = DefaultFriendlyScannerUAC
		case 'j':
			o.killUA = op.Arg
		case 'K':
			// Mass-send to an arbitrary IP/port range is a proactive sender,
			// not a reactive defence, so it is not available in this build.
			fmt.Fprintln(os.Stderr, "-K (mass friendly-scanner stop to an arbitrary target) is not available in this build; use -J/-j to answer scanners that probe this host")
		case 'g':
			o.cleanup = false
		case 'G':
			o.report = true
			if o.quiet < 3 {
				o.quiet = 3
			}
		case 'O':
			o.dumpFile = op.Arg
		case 'P':
			o.portrange = op.Arg
		case 'I':
			o.readFiles = append(o.readFiles, op.Arg)
		case 'A':
			o.matchAfter = atoi(op.Arg) + 1
		case 'd':
			o.device = op.Arg
		case 't':
			o.toFilter = op.Arg
			o.multiline = false
		case 'f':
			o.fromFilter = op.Arg
			o.multiline = false
		case 'c':
			o.contactFilter = op.Arg
			o.multiline = false
		case 'H':
			o.homerURL = op.Arg
		case 'L':
			o.listenURL = op.Arg
		case 'n':
			o.maxMatches = atoi(op.Arg)
		case 'm':
			o.dialogMatch = false
		case 'C':
			o.useColor = false
		case 's':
			if v := atoi(op.Arg); v > 0 {
				o.snaplen = v
			}
		case 'M':
			o.multiline = false
		case 'R':
			// sipgrep 3.0 never drops privileges; accepted for compatibility.
		case 'T':
			// handled below (delta timestamps)
		case 'D':
			o.delay = true
		case 'l':
			// stdout line buffering: Go flushes per Println already.
		case 'v':
			o.invert = true
		case 'e':
			o.showEmpty = true
		case 'p':
			// promiscuous mode toggle is managed by the capture backend.
		case 'w':
			o.wordMatch = true
		case 'N':
			o.showProto = true
		case 'U':
			fmt.Fprintln(os.Stderr, "the interactive interface lives in the \"sn\" mode: run \"sipgrep sn\"")
			return 0
		}
	}

	// Timestamp printer: absolute by default, delta with -T.
	tsDelta := false
	for _, op := range opts {
		if op.Opt == 'T' {
			tsDelta = true
		}
	}

	// A missing -O with a filesize/split condition is fatal (as in 2.x).
	if (o.stopType == condFilesize || o.splitType != condNone) && o.dumpFile == "" {
		fmt.Fprintln(os.Stderr, "-O parameter missed")
		return 1
	}

	// Match expression and BPF filter operands.
	if len(rest) > 0 {
		o.matchExpr = rest[0]
		o.bpf = strings.Join(rest[1:], " ")
	}

	return o.run(tsDelta)
}

func (o *options) run(tsDelta bool) int {
	// Build the regex matchers.
	m, err := newMatcher(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile failed: %v\n", err)
		return 1
	}

	// A lone existing-file argument is almost always a forgotten -I.
	if o.matchExpr != "" && o.bpf == "" && len(o.readFiles) == 0 && o.device == "" {
		if _, statErr := os.Stat(o.matchExpr); statErr == nil {
			fmt.Fprintf(o.info(), "%s seems to be a file: You forgot -I flag?\n", o.matchExpr)
			return 0
		}
	}

	// sip.Init compiles the SIP validation regexes the capture pipeline uses
	// for TCP reassembly, even though the grep mode does its own parsing.
	sip.Init(0, false, false)
	capture.Init(0, false, false, 2)

	// HEP send (-H) and listen (-L).
	if o.homerURL != "" {
		if err := capture.EEPSetClientURL(o.homerURL); err != nil {
			fmt.Fprintf(os.Stderr, "bad homer url\n")
			return 1
		}
	}
	if o.listenURL != "" {
		if err := capture.EEPSetServerURL(o.listenURL); err != nil {
			fmt.Fprintf(os.Stderr, "Invalid EEP listen url %s\n", o.listenURL)
			return 1
		}
	}
	if err := capture.EEPInit(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}

	// Capture sources.
	for _, f := range o.readFiles {
		if err := capture.Offline(f); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if o.quiet < 2 {
			fmt.Fprintf(o.info(), "input: %s\n", f)
		}
	}
	if len(o.readFiles) == 0 {
		dev := o.device
		if dev == "" {
			dev = "any"
		}
		for _, d := range strings.Split(dev, ",") {
			if d == "" {
				continue
			}
			if err := capture.Online(d); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			if o.quiet < 2 {
				fmt.Fprintf(o.info(), "interface: %s\n", d)
			}
		}
	}
	live := len(o.readFiles) == 0

	// BPF filter: from -F file, from operand, or the portrange default.
	bpf := o.bpf
	if o.filterFile != "" {
		data, ferr := os.ReadFile(o.filterFile)
		if ferr != nil {
			fmt.Fprintf(os.Stderr, "fatal: unable to get filter from %s: %v\n", o.filterFile, ferr)
			return 1
		}
		bpf = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(string(data), "\r", " "), "\n", " "))
	}
	if bpf == "" {
		bpf = "portrange " + o.portrange
	}
	if err := capture.SetBPFFilter(bpf); err != nil {
		// Maybe the whole operand list was a BPF filter, not a match + filter.
		whole := strings.TrimSpace(o.matchExpr + " " + o.bpf)
		if o.filterFile == "" && whole != "" && capture.SetBPFFilter(whole) == nil {
			o.matchExpr = ""
			m, _ = newMatcher(o)
			bpf = whole
		} else {
			fmt.Fprintf(os.Stderr, "Couldn't install filter %s: %v\n", bpf, err)
			return 1
		}
	}
	if o.quiet < 2 {
		fmt.Fprintf(o.info(), "filter: %s\n", bpf)
		if o.matchExpr != "" {
			fmt.Fprintf(o.info(), "%smatch: %s\n", map[bool]string{true: "don't ", false: ""}[o.invert], o.matchExpr)
		}
	}

	// Output dump file (-O).
	var dumper *capture.Dumper
	if o.dumpFile != "" {
		d, derr := capture.OpenDumper(o.dumpFile, capture.LinkType())
		if derr != nil {
			fmt.Fprintf(os.Stderr, "fatal: %v\n", derr)
			return 1
		}
		dumper = d
		if o.quiet < 2 {
			fmt.Fprintf(o.info(), "output: %s\n", o.dumpFile)
		}
	}

	st := &state{
		o:         o,
		m:         m,
		dumper:    dumper,
		tsDelta:   tsDelta,
		dialogs:   map[string]*dialog{},
		statTable: map[string]*statRow{},
		start:     timeNow(),
		live:      live,
	}
	st.writeDeadline = st.start.Add(time.Duration(o.splitValue) * time.Second)
	if o.format != formatText {
		st.json = newJSONWriter(os.Stdout, o.format == formatJSON)
	}
	if o.stats && st.json == nil {
		fmt.Println("starttime;stoptime;key;method;cseq;request;count")
	}

	capture.SetPacketHandler(st.handle)
	defer capture.SetPacketHandler(nil)

	if o.metricsAddr != "" {
		addr, err := metrics.ListenAddr(o.metricsAddr)
		if err == nil {
			var srv *metrics.Server
			if srv, err = metrics.Default.Serve(addr); err == nil {
				defer srv.Close()
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Couldn't start metrics server on %s: %v\n", o.metricsAddr, err)
			return 1
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)

	if err := capture.LaunchThreads(); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to launch capture thread.")
		return 1
	}

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
loop:
	for {
		if !capture.IsRunning() {
			break
		}
		select {
		case <-sig:
			break loop
		case <-ticker.C:
			if st.stopped.Load() {
				break loop
			}
		}
	}

	capture.Deinit()
	st.finish()
	return 0
}

// info returns where informational lines (input, filter, notices) go: stdout
// for the text output, stderr for JSON so that stdout stays machine-readable.
func (o *options) info() io.Writer {
	if o.format != formatText {
		return os.Stderr
	}
	return os.Stdout
}

func usage() {
	fmt.Print(`usage: sipgrep cli <-ahNViwgGJjpevxlDTRMmqC> <-IO pcap_dump> <-n num> <-d dev> <-A num>
             <-s snaplen> <-S limitlen> <-c contact user> <-f from user>
             <-t to user> <-H capture url> <-q autostop cond.> <-Q split cond.>
             <-P portrange> <-F file> <-z duration> <--output text|ndjson|json>
             <match expression> <bpf filter>
   -h  is help/usage
   -V  is version information
   -e  is show empty packets
   -i  is ignore case
   -x  is disable bad parsing notification
   -v  is invert match
   -w  is word-regex (expression must match as a word)
   -p  is don't go into promiscuous mode
   -l  is make stdout line buffered
   -D  is replay pcap_dumps with their recorded time intervals
   -T  is print delta timestamp every time a packet is matched
   -m  is don't do dialog match
   -M  is don't do multi-line match (do single-line match instead)
   -I  is read packet stream from pcap format file pcap_dump (repeatable)
   -O  is dump matched packets in pcap format to pcap_dump
   -n  is look at only num packets
   -A  is dump num packets after a match
   -s  is set the bpf caplen
   -S  is set the limitlen on matched packets
   -C  is no colors in stdout
   -c  is search user in Contact: header (AND with match expression)
   -f  is search user in From: header (AND with match expression)
   -t  is search user in To: header (AND with match expression)
   -F  is read the bpf filter from the specified file
   -H  is homer sipcapture URL (i.e. udp:10.0.0.1:9061)
   -L  is listen for encapsulated HEP packets (i.e. udp:0.0.0.0:9061)
   -N  is show sub protocol number
   -g  is disable clean up dialogs during trace
   -G  is print dialog report during clean up (no per-packet dump)
   -J  is reply with the SipVicious stop packet to scanners that probe this host
   -j  is like -J but match this User-Agent instead of "friendly-scanner"
   -q  is auto stop condition: duration:NUM | filesize:NUM
   -Q  is pcap_dump split condition: duration:NUM | filesize:NUM
   -a  is disable packet re-assemblation (always on in 3.0)
   -P  is use specified portrange instead of default 5060-5061
   -d  is use specified device instead of the pcap default
   -z  is make statistics count maximum <duration> seconds
   --output FMT  is output format: text (default), ndjson (one JSON object
                 per line) or json (a JSON array)
   --json        is the same as --output ndjson
   --metrics [host:]port  serve Prometheus metrics at http://host:port/metrics
`)
}

func atoi(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

func parseCond(req string) (typ, val int, ok bool) {
	switch {
	case strings.HasPrefix(req, "duration:"):
		typ = condDuration
	case strings.HasPrefix(req, "filesize:"):
		typ = condFilesize
	default:
		return 0, 0, false
	}
	val = atoi(req[len("duration:"):])
	if val <= 0 {
		return 0, 0, false
	}
	return typ, val, true
}

// protoIdent maps an IP protocol number to the single-char identifier used by
// sipgrep 2.x output.
func protoIdent(p uint8) byte {
	switch p {
	case packet.ProtoTCP:
		return 'T'
	case packet.ProtoUDP:
		return 'U'
	case packet.ProtoSCTP:
		return 'S'
	default:
		return '?'
	}
}
