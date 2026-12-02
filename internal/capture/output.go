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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// -O output rotation by size (sngrep #465). When the output file reaches
// the size limit it is renamed with a number before its extension
// (out.pcap -> out.1.pcap, the previous out.1.pcap -> out.2.pcap...) and a
// new out.pcap is started, like logrotate. With a file count only the
// newest rotated files are kept.

// ParseSize parses a size with an optional K, M or G suffix (powers of
// 1024). A plain number is in megabytes.
func ParseSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	s = strings.TrimSuffix(s, "B")
	mult := int64(1 << 20)
	if s != "" {
		switch s[len(s)-1] {
		case 'K':
			mult = 1 << 10
			s = s[:len(s)-1]
		case 'M':
			s = s[:len(s)-1]
		case 'G':
			mult = 1 << 30
			s = s[:len(s)-1]
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/mult {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n * mult, nil
}

// SetDumpRotation sets the size limit of the -O file (0 = no rotation) and
// how many rotated files are kept (0 = all)
func SetDumpRotation(maxSize int64, maxFiles int) {
	cfg.dumpMaxSize = maxSize
	cfg.dumpMaxFiles = maxFiles
}

// rotatedName returns the name of the n-th rotated file of path
func rotatedName(path string, n int) string {
	dir, base := filepath.Split(path)
	ext := ""
	for _, e := range []string{".pcapng.gz", ".pcap.gz", ".gz", ".pcapng", ".pcap"} {
		if strings.HasSuffix(base, e) && len(base) > len(e) {
			ext = e
			break
		}
	}
	if ext == "" {
		ext = filepath.Ext(base)
		if ext == base {
			ext = ""
		}
	}
	// dir keeps its separator: the path stays as the user wrote it
	return dir + fmt.Sprintf("%s.%d%s", strings.TrimSuffix(base, ext), n, ext)
}

// rotateDumpFile closes the -O file, shifts the rotated files and opens a
// new one. Caller holds the capture lock.
func rotateDumpFile() {
	path := cfg.dumpFile
	link := cfg.dumper.link
	cfg.dumper.Close()
	cfg.dumper = nil
	uploadWait()
	last := cfg.dumpMaxFiles
	if last <= 0 {
		// Keep all: find the first free number
		last = 1
		for {
			if _, err := os.Stat(rotatedName(path, last)); err != nil {
				break
			}
			last++
		}
	} else {
		os.Remove(rotatedName(path, last))
	}
	for i := last - 1; i >= 1; i-- {
		os.Rename(rotatedName(path, i), rotatedName(path, i+1))
	}
	if err := os.Rename(path, rotatedName(path, 1)); err != nil {
		cfg.dumpErr.Store(fmt.Sprintf("Couldn't rotate output file %s: %v", path, err))
	} else {
		uploadRotated(rotatedName(path, 1))
	}
	d, err := OpenDumper(path, link)
	if err != nil {
		cfg.dumpErr.Store(fmt.Sprintf("Couldn't open output file %s: %v", path, err))
		return
	}
	cfg.dumper = d
	cfg.dumpInfo, _ = os.Stat(path)
}
