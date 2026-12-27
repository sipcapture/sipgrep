package cli

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// The -G report and the -z statistics do not pass control characters of a
// message to the terminal
func TestReportNoTerminalEscapes(t *testing.T) {
	const esc = "\x1b]0;x\x07\u009b2J"
	msg := []byte("INVITE sip:b@h SIP/2.0\r\nCall-ID: c" + esc + "@h\r\nCSeq: 1 INVITE" + esc +
		"\r\nFrom: \"Zoë\" <sip:a@h>" + esc + "\r\nTo: <sip:b@h>" + esc + "\r\nUser-Agent: ua" + esc +
		"\r\nContent-Length: 0\r\n\r\n")
	st := newState(&options{multiline: true, dialogMatch: true, stats: true, report: true, quiet: 3})
	ts := time.Unix(1700000000, 0)
	st.process(pkt(msg, ts), msg, ts)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	st.dumpStats(0, 0)
	for _, d := range st.dialogs {
		st.printReport(d)
	}
	os.Stdout = old
	w.Close()
	out, _ := io.ReadAll(r)
	if len(st.dialogs) != 1 || !strings.Contains(string(out), "Zoë") {
		t.Fatalf("unexpected report: %q", out)
	}
	if strings.ContainsAny(string(out), "\x1b\x07\u009b") {
		t.Errorf("control characters in the output: %q", out)
	}
}
