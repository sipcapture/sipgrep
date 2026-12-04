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

package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUploadCommandLine(t *testing.T) {
	if got := uploadCommandLine("curl -F file=@%f https://x/up", "/tmp/a b's.pcap"); got != `curl -F file=@'/tmp/a b'\''s.pcap' https://x/up` {
		t.Errorf("with %%f: %s", got)
	}
	if got := uploadCommandLine("scp", "/tmp/a.pcap"); got != `scp '/tmp/a.pcap'` {
		t.Errorf("without %%f: %s", got)
	}
}

// sngrep #166: saved files are handed to a command (CloudShark or any
// other service)
func TestUploadFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "my call's.pcap")
	os.WriteFile(file, []byte("data"), 0o600)
	dest := filepath.Join(dir, "uploaded")
	out, err := UploadFile("cp %f "+shellQuote(dest)+" && echo stored as https://x/42", file)
	if err != nil || out != "stored as https://x/42" {
		t.Fatalf("upload: %q, %v", out, err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "data" {
		t.Errorf("uploaded %q", b)
	}
	if _, err := UploadFile("echo denied >&2; exit 3 #", file); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("failing command: %v", err)
	}
	old := UploadTimeout
	UploadTimeout = 200 * time.Millisecond
	defer func() { UploadTimeout = old }()
	if _, err := UploadFile("sleep 5 # %f", file); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("slow command: %v", err)
	}
}
