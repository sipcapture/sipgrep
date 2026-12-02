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
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/sipcapture/sipgrep/internal/setting"
)

// Upload of saved files (sngrep #166 asked for CloudShark; any service or
// storage works with a command). The capture.uploadcmd setting is a shell
// command run after a file is saved with F2 and after each rotation of the
// -O file. %f in it is replaced by the file path (quoted for the shell);
// without %f the path is added at the end. Examples:
//
//	set capture.uploadcmd curl -sS -F file=@%f https://example.com/upload
//	set capture.uploadcmd scp %f archive:/srv/pcap/

// UploadTimeout is how long an upload command may run
var UploadTimeout = 5 * time.Minute

// UploadCommand returns the configured upload command ("" when unset)
func UploadCommand() string {
	return strings.TrimSpace(setting.Value(setting.CaptureUploadCmd))
}

// shellQuote quotes s as one word for sh
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// uploadCommandLine builds the shell command line uploading file
func uploadCommandLine(cmdline, file string) string {
	if strings.Contains(cmdline, "%f") {
		return strings.ReplaceAll(cmdline, "%f", shellQuote(file))
	}
	return cmdline + " " + shellQuote(file)
}

// UploadFile runs the upload command for file and returns its output
// (the last non-empty line, for messages). It fails when the command exits
// with an error or runs longer than UploadTimeout.
func UploadFile(cmdline, file string) (string, error) {
	if cmdline == "" {
		return "", errors.New("no upload command")
	}
	ctx, cancel := context.WithTimeout(context.Background(), UploadTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", uploadCommandLine(cmdline, file))
	// children of the shell may keep the output open after it is killed
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	last := lastLine(string(out))
	if ctx.Err() == context.DeadlineExceeded {
		return last, fmt.Errorf("upload of %s timed out after %s", file, UploadTimeout)
	}
	if err != nil {
		if last != "" {
			return last, fmt.Errorf("upload of %s failed: %v: %s", file, err, last)
		}
		return last, fmt.Errorf("upload of %s failed: %v", file, err)
	}
	return last, nil
}

// lastLine returns the last non-empty line of s, at most 200 characters
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	l := strings.TrimSpace(lines[len(lines)-1])
	if len(l) > 200 {
		l = l[:200]
	}
	return l
}

// uploads tracks the background upload of rotated -O files
var uploads sync.WaitGroup

// uploadRotated uploads a rotated -O file in the background. The next
// rotation renames the rotated files, so it waits for this upload first
// (see uploadWait).
func uploadRotated(file string) {
	cmdline := UploadCommand()
	if cmdline == "" {
		return
	}
	uploads.Add(1)
	go func() {
		defer uploads.Done()
		if _, err := UploadFile(cmdline, file); err != nil {
			cfg.dumpErr.Store(err.Error())
		}
	}()
}

// uploadWait waits for the upload of the last rotated file
func uploadWait() { uploads.Wait() }
