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

// Command sipgrep displays SIP calls message flows from a terminal.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/cli"
	"github.com/sipcapture/sipgrep/internal/getopt"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/media"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/ui"
	"github.com/sipcapture/sipgrep/internal/version"
)

func usage() {
	fmt.Printf("Modes: %[1]s [sn] <options>   sngrep-compatible interface (default)\n"+
		"       %[1]s cli <options>    classic grep-like sipgrep 2.x (\"%[1]s cli -h\")\n\n", version.Package)
	fmt.Printf("Usage: %s [-hVcivNqrmDFtPRE] [-IO pcap_dump] [-d dev] [-l limit] [-B buffer]"+
		" [-k keyfile] [--keylog keylog_file] [-f config_file] [-T text_file] [-e host:port] [-LH capture_url]"+
		" [<match expression>] [<bpf filter>]\n\n"+
		"    -h --help\t\t This usage\n"+
		"    -V --version\t Version information\n"+
		"    -d --device\t\t Use this capture device instead of default\n"+
		"    -I --input\t\t Read captured data from pcap file\n"+
		"    -O --output\t\t Write captured data to pcap file\n"+
		"    -B --buffer\t\t Set pcap buffer size in MB (default: 2)\n"+
		"    -c --calls\t\t Only display dialogs starting with INVITE\n"+
		"    -r --rtp\t\t Capture RTP packets payload\n"+
		"    -m --media-only\t Inspect RTP streams without SIP/SDP (F6 dashboard; -N for headless)\n"+
		"    -e --rtpengine\t RTPengine NG control address for F6 (default: "+media.RTPengineDefaultAddr+")\n"+
		"    -P --esp\t\t Decode SIP inside IPsec ESP with NULL encryption\n"+
		"    -l --limit\t\t Set capture limit to N dialogs\n"+
		"    -i --icase\t\t Make <match expression> case insensitive\n"+
		"    -v --invert\t\t Invert <match expression>\n"+
		"    -N --no-interface\t Don't display sipgrep interface, just capture\n"+
		"    -q --quiet\t\t Don't print captured dialogs in no interface mode\n"+
		"    -D --dump-config\t Print active configuration settings and exit\n"+
		"    -f --config\t\t Read configuration from file\n"+
		"    -F --no-config\t Do not read configuration from default config file\n"+
		"    -T --text\t\t Save pcap to text file\n"+
		"    -R --rotate\t\t Rotate calls when capture limit have been reached\n"+
		"    --memory-limit\t Keep the stored calls under this memory (K, M, G; default unit M),\n"+
		"            \t\t removing the oldest finished calls first\n"+
		"    -t --telephone-event Capture and parse RTP telephone-event packets\n"+
		"    -H --eep-send\t Homer sipcapture url (udp:X.X.X.X:XXXX or tcp:X.X.X.X:XXXX)\n"+
		"    -L --eep-listen\t Listen for encapsulated packets (udp:X.X.X.X:XXXX or tcp:X.X.X.X:XXXX)\n"+
		"    -E --eep-parse\t Enable EEP parsing in captured packets\n"+
		"    -k --keyfile\t RSA private keyfile to decrypt captured packets\n"+
		"    --keylog\t\t TLS key log file (SSLKEYLOGFILE format) to decrypt TLS 1.0-1.3,\n"+
		"            \t\t including (EC)DHE key exchange\n"+
		"    --no-rtp\t\t Don't parse RTP/RTCP packets (less CPU, no media in call flow)\n"+
		"    --output-size\t Rotate the -O file when it reaches this size (K, M, G; default unit M)\n"+
		"    --output-files\t Keep only this many rotated -O files (default: all)\n"+
		"    --text-sort\t\t Write -T messages in capture time order, not grouped by dialog\n"+
		"    --metrics\t\t Serve Prometheus metrics at http://[host:]port/metrics (e.g. 9100)\n"+
		"\n", version.Package)
}

func printVersion() {
	fmt.Printf("%s - %s - (%s)\n"+
		"Copyright (C) 2014-2026 Homer Project (http://www.sipcapture.org)\n"+
		"Based on sngrep, Copyright (C) 2013-2026 Irontec S.L.\n"+
		"License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>.\n"+
		"This is free software: you are free to change and redistribute it.\n"+
		"There is NO WARRANTY, to the extent permitted by law.\n"+
		" * Compiled with TLS decryption support (RSA private key, TLS 1.0-1.3 key log).\n"+
		" * Compiled with Wide-character support.\n"+
		" * Compiled with Go regular expressions support.\n"+
		" * Compiled with IPv6 support.\n"+
		" * Compiled with EEP/HEP support.\n"+
		"%s"+
		"\nsngrep written by Ivan Alonso [aka Kaian], Go port by the Homer Project\n",
		version.Package, version.Version, version.Commit, capture.Features())
}

var longOpts = []getopt.LongOption{
	{"help", false, 'h'}, {"version", false, 'V'}, {"device", true, 'd'},
	{"input", true, 'I'}, {"output", true, 'O'}, {"buffer", true, 'B'},
	{"keyfile", true, 'k'}, {"calls", false, 'c'}, {"rtp", false, 'r'},
	{"media-only", false, 'm'}, {"rtpengine", true, 'e'}, {"limit", true, 'l'},
	{"icase", false, 'i'}, {"invert", false, 'v'}, {"no-interface", false, 'N'},
	{"dump-config", false, 'D'}, {"rotate", false, 'R'}, {"config", true, 'f'},
	{"no-config", false, 'F'}, {"text", true, 'T'}, {"telephone-event", false, 't'},
	{"esp", false, 'P'}, {"eep-listen", true, 'L'}, {"eep-send", true, 'H'},
	{"eep-parse", false, 'E'}, {"quiet", false, 'q'},
	{"keylog", true, optKeylog},
	{"no-rtp", false, optNoRTP},
	{"output-size", true, optOutputSize}, {"output-files", true, optOutputFiles},
	{"text-sort", false, optTextSort},
	{"memory-limit", true, optMemLimit},
	{"metrics", true, optMetrics},
}

// Ids of the long options without a short option
const (
	optKeylog      = 0x10000
	optNoRTP       = 0x10001
	optOutputSize  = 0x10002
	optOutputFiles = 0x10003
	optTextSort    = 0x10004
	optMemLimit    = 0x10005
	optMetrics     = 0x10006
)

const shortOpts = "hVd:I:O:B:pqtW:k:crme:l:ivNqDL:H:ERf:FT:tP"

func main() { os.Exit(dispatch(os.Args[1:])) }

// dispatch routes to the capture mode subcommands:
//
//	sipgrep cli <opts>   classic grep-like sipgrep 2.x behaviour
//	sipgrep sn  <opts>   sngrep-compatible interface
//	sipgrep     <opts>   the mode from the "mode" config setting (default sn)
//
// An explicit cli/sn subcommand always wins over the config setting.
func dispatch(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "cli":
			return cli.Run(args[1:])
		case "sn":
			return run(args[1:])
		}
	}
	if defaultMode() == "cli" {
		return cli.Run(args)
	}
	return run(args)
}

// defaultMode returns the capture mode to use when no subcommand is given. It
// comes from the "mode" setting in the configuration file (default "sn").
func defaultMode() string {
	setting.Init(false)
	return setting.Value(setting.Mode)
}

func run(args []string) int {
	opts, rest, err := getopt.Parse(args, shortOpts, longOpts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	noConfig := false
	for _, o := range opts {
		switch o.Opt {
		case 'h':
			usage()
			return 0
		case 'V':
			printVersion()
			return 0
		case 'F':
			noConfig = true
		}
	}
	setting.Init(noConfig)

	device := setting.Value(setting.CaptureDevice)
	outfile := setting.Value(setting.CaptureOutfile)
	bufferSize := setting.IntValue(setting.CaptureBuffer)
	keyfile := setting.Value(setting.CaptureKeyfile)
	keylog := setting.Value(setting.CaptureKeylog)
	limit := setting.IntValue(setting.CaptureLimit)
	onlyCalls := setting.Enabled(setting.SIPCalls)
	noIncomplete := setting.Enabled(setting.SIPNoIncomplete)
	rtpCapture := setting.Enabled(setting.CaptureRTP)
	rotate := setting.Enabled(setting.CaptureRotate)
	var (
		textOutfile                   string
		textSort                      bool
		matchInsensitive, matchInvert bool
		noInterface, quiet, mediaOnly bool
		infiles, indevices            []string
		eepListenArg                  bool
	)
	for _, o := range opts {
		switch o.Opt {
		case 'm':
			mediaOnly = true
		case 'e':
			if !strings.Contains(o.Arg, ":") {
				fmt.Fprintln(os.Stderr, "--rtpengine expects HOST:PORT")
				return 1
			}
			media.RTPengineSetAddress(o.Arg)
		case 'd':
			for _, d := range strings.Split(o.Arg, ",") {
				if d != "" {
					indevices = append(indevices, d)
				}
			}
		case 'I':
			infiles = append(infiles, o.Arg)
		case 'O':
			outfile = o.Arg
		case 'T':
			textOutfile = o.Arg
			noInterface = true
			setting.SetValue(setting.CaptureStorage, "none")
		case 'B':
			if bufferSize = setting.Atoi(o.Arg); bufferSize == 0 {
				fmt.Fprintln(os.Stderr, "Invalid buffer size.")
				return 0
			}
			if !(bufferSize > 0 && bufferSize <= 2048) {
				fmt.Fprintln(os.Stderr, "Buffer size not in range (0 < b <= 2048).")
				return 0
			}
		case 'l':
			if limit = setting.Atoi(o.Arg); limit == 0 {
				fmt.Fprintln(os.Stderr, "Invalid limit value.")
				return 0
			}
		case 'k':
			keyfile = o.Arg
		case 'c':
			onlyCalls = true
			setting.SetValue(setting.SIPCalls, setting.On)
		case 'r':
			rtpCapture = true
			setting.SetValue(setting.CaptureRTP, setting.On)
		case 'i':
			matchInsensitive = true
		case 'v':
			matchInvert = true
		case 'N':
			noInterface = true
			setting.SetValue(setting.CaptureStorage, "none")
		case 'q':
			quiet = true
		case 'D':
			keys.Dump()
			setting.Dump()
			return 0
		case 'f':
			if err := setting.ReadOptions(o.Arg); err != nil {
				fmt.Fprintf(os.Stderr, "Unable to read configuration file %s: %v\n", o.Arg, err)
			}
		case 'R':
			rotate = true
			setting.SetValue(setting.CaptureRotate, setting.On)
		case 't':
			setting.SetValue(setting.TelephoneEvent, setting.On)
		case 'P':
			setting.SetValue(setting.CaptureESP, setting.On)
		case 'L':
			eepListenArg = true
			if err := capture.EEPSetServerURL(o.Arg); err != nil {
				fmt.Fprintf(os.Stderr, "Invalid EEP listen url %s\n", o.Arg)
				return 1
			}
		case 'H':
			if err := capture.EEPSetClientURL(o.Arg); err != nil {
				fmt.Fprintf(os.Stderr, "Invalid EEP send url %s\n", o.Arg)
				return 1
			}
		case 'E':
			setting.SetValue(setting.CaptureEEP, setting.On)
		case optKeylog:
			keylog = o.Arg
		case optNoRTP:
			setting.SetValue(setting.RTPParse, setting.Off)
		case optOutputSize:
			setting.SetValue(setting.CaptureOutSize, o.Arg)
		case optOutputFiles:
			n, err := strconv.Atoi(o.Arg)
			if err != nil || n < 0 {
				fmt.Fprintln(os.Stderr, "Invalid output files count.")
				return 1
			}
			setting.SetValue(setting.CaptureOutFiles, o.Arg)
		case optTextSort:
			textSort = true
		case optMemLimit:
			setting.SetValue(setting.CaptureMemLimit, o.Arg)
		case optMetrics:
			setting.SetValue(setting.MetricsListen, o.Arg)
		}
	}
	if rtpCapture && setting.Disabled(setting.RTPParse) {
		fmt.Fprintln(os.Stderr, "RTP parsing is disabled (--no-rtp or rtp.parse off): RTP packets will not be stored.")
	}

	// Stop capture on SIGTERM/SIGINT/SIGQUIT in no-interface mode
	sigterm := make(chan os.Signal, 1)
	signal.Notify(sigterm, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT)

	capture.SetKeyfile(keyfile)
	if keyfile != "" {
		if err := capture.TLSCheckKeyfile(keyfile); err != nil {
			fmt.Fprintf(os.Stderr, "%s does not contain a valid RSA private key.\n", keyfile)
			return 1
		}
	}
	if keylog != "" {
		if err := capture.TLSCheckKeylog(keylog); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}

	// Check if given argument is a file
	if len(args) == 1 {
		if _, err := os.Stat(args[0]); err == nil {
			fmt.Printf("%s seems to be a file: You forgot -I flag?\n", args[0])
			return 0
		}
	}

	media.SetStandalone(mediaOnly)
	sip.Init(limit, onlyCalls, noIncomplete)
	if v := setting.Value(setting.CaptureMemLimit); v != "" {
		size, err := capture.ParseSize(v)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid memory limit %s\n", v)
			return 1
		}
		sip.SetMemLimit(size)
		// Let the Go garbage collector work towards the same budget
		// (plus room for the rest of the program) instead of letting the
		// heap grow to twice the live data. GOMEMLIMIT still wins.
		if os.Getenv("GOMEMLIMIT") == "" {
			debug.SetMemoryLimit(size + size/4 + 32<<20)
		}
	}
	capture.Init(limit, rtpCapture, rotate, bufferSize)

	// Don't listen HEP when reading files, unless -L asks for both
	if len(infiles) != 0 && !eepListenArg {
		setting.SetValue(setting.EEPListen, setting.Off)
	}
	if err := capture.EEPInit(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}

	if capture.SourcesCount() == 0 && len(indevices) == 0 && len(infiles) == 0 {
		for _, d := range strings.Split(device, ",") {
			if d != "" {
				indevices = append(indevices, d)
			}
		}
	}
	for _, f := range infiles {
		if err := capture.Offline(f); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	for _, d := range indevices {
		if err := capture.Online(d); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}

	if v := setting.Value(setting.CaptureOutSize); v != "" {
		size, err := capture.ParseSize(v)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid output file size %s\n", v)
			return 1
		}
		capture.SetDumpRotation(size, setting.IntValue(setting.CaptureOutFiles))
	}
	if outfile != "" {
		d, err := capture.OpenDumper(outfile, capture.LinkType())
		if err != nil {
			fmt.Fprintf(os.Stderr, "Couldn't open output dump file %s: %v\n", outfile, err)
		} else {
			capture.SetDumper(d, outfile)
		}
	}

	// Match expression and BPF filter
	if len(rest) > 0 {
		matchExpr := rest[0]
		bpf := strings.Join(rest[1:], " ")
		if err := capture.SetBPFFilter(bpf); err != nil {
			// Maybe all arguments are a BPF filter
			matchExpr = ""
			bpf = strings.Join(rest, " ")
			if err := capture.SetBPFFilter(bpf); err != nil {
				fmt.Fprintf(os.Stderr, "Couldn't install filter %s: %v\n", bpf, err)
				return 1
			}
		}
		if matchExpr != "" {
			if !sip.SetMatchExpression(matchExpr, matchInsensitive, matchInvert) {
				fmt.Fprintf(os.Stderr, "Unable to parse expression %s\n", matchExpr)
				return 1
			}
		}
	}

	if addr := setting.Value(setting.MetricsListen); addr != "" {
		srv, err := startMetrics(addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Couldn't start metrics server on %s: %v\n", addr, err)
			return 1
		}
		defer srv.Close()
	}

	if err := capture.LaunchThreads(); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to launch capture thread.")
		return 1
	}

	if !noInterface {
		// Leave the interface cleanly on termination signals
		signal.Notify(sigterm, syscall.SIGHUP)
		go func() {
			<-sigterm
			ui.Terminate()
		}()
		if err := ui.Run(mediaOnly); err != nil {
			capture.Deinit()
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	} else {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		stopped := false
		printStatus := func() {
			if mediaOnly {
				st := media.SnapshotStats()
				fmt.Printf("\rMedia flows: %d; RTP packets: %d; estimated gaps: %d   ", st.Count, st.Packets, st.Loss)
			} else {
				packet.Lock()
				n := sip.CountUnrotated()
				packet.Unlock()
				fmt.Printf("\rDialog count: %d", n)
			}
		}
		for !stopped {
			// Wait for all sources to finish (initial delay lets threads start)
			if !capture.IsRunning() {
				break
			}
			if !quiet {
				printStatus()
			}
			select {
			case <-sigterm:
				stopped = true
			case <-ticker.C:
			}
		}
		if !quiet {
			if mediaOnly {
				st := media.SnapshotStats()
				fmt.Printf("\nMedia-only capture complete: %d flows observed.\n", st.Count)
			} else {
				packet.Lock()
				n := sip.CountUnrotated()
				packet.Unlock()
				fmt.Printf("\rDialog count: %d\n", n)
			}
		}
	}

	if textOutfile != "" {
		f, err := os.Create(textOutfile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Couldn't open sip output file")
			return 0
		}
		packet.Lock()
		var msgs []*sip.Msg
		for _, call := range sip.Calls() {
			msgs = append(msgs, call.Msgs...)
		}
		if textSort {
			// Messages of all dialogs in capture time order (sngrep #408)
			sort.SliceStable(msgs, func(i, j int) bool {
				return msgs[i].Packet.Time().Before(msgs[j].Packet.Time())
			})
		}
		for _, msg := range msgs {
			fmt.Fprint(f, msg.TextDump())
		}
		packet.Unlock()
		f.Close()
	}
	capture.Deinit()
	return 0
}
