package capture

import (
	"fmt"
	"hash/fnv"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

func TestBenchFile(t *testing.T) {
	file := os.Getenv("BENCHFILE")
	if file == "" {
		t.Skip()
	}
	setting.Init(true)
	if os.Getenv("BENCHPORTMATCH") != "" {
		setting.SetValue(setting.RTPPortMatch, "on")
	}
	sip.Init(0, false, false)
	Init(0, os.Getenv("BENCHRTP") != "", false, 0)
	t.Cleanup(Close)
	st := time.Now()
	if err := Offline(file); err != nil {
		t.Fatal(err)
	}
	LaunchThreads()
	time.Sleep(5 * time.Millisecond)
	for IsRunning() {
		time.Sleep(2 * time.Millisecond)
	}
	el := time.Since(st)
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	packet.Lock()
	n := sip.Count()
	packet.Unlock()
	h := fnv.New64a()
	nstreams, npkts := 0, uint32(0)
	for _, c := range sip.Calls() {
		fmt.Fprintf(h, "%s %d %d|", c.CallID, len(c.Msgs), c.State)
		for _, st := range c.Streams {
			fmt.Fprintf(h, "%v %v %d %d %d;", st.Src, st.Dst, st.PktCnt, st.FmtCode, st.Type)
			nstreams++
			npkts += st.PktCnt
		}
	}
	t.Logf("hash=%x streams=%d streampkts=%d active=%d", h.Sum64(), nstreams, npkts, len(sip.ActiveCalls()))
	t.Logf("calls=%d time=%v heap=%dMB totalalloc=%dMB mallocs=%d", n, el, ms.HeapAlloc>>20, ms.TotalAlloc>>20, ms.Mallocs)
}
