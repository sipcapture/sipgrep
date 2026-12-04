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

package setting

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type optionType int

const (
	optColumn optionType = iota
	optAlias
)

type option struct {
	typ   optionType
	opt   string
	value string
}

var options []option

// BindHook is called for "bind" and "unbind" lines of configuration files.
// It is registered by the keys package to avoid an import cycle.
var BindHook func(action, key string, unbind bool)

// UserConfigFile returns the user configuration file path used for reading
// and saving settings, and the backup file name.
func UserConfigFile() (string, string, bool) {
	if rc := os.Getenv("SIPGREPRC"); rc != "" {
		return rc, rc + ".old", true
	}
	if rc := os.Getenv("SNGREPRC"); rc != "" {
		return rc, rc + ".old", true
	}
	if home := os.Getenv("HOME"); home != "" {
		return home + "/.sipgreprc", home + "/.sipgreprc.old", true
	}
	return "", "", false
}

// Init initializes configuration options and reads configuration files
func Init(noConfig bool) {
	// Use $HOME directory as default savepath
	if home := os.Getenv("HOME"); home != "" {
		SetValue(SavePath, home)
	} else if pwd, err := os.Getwd(); err == nil {
		SetValue(SavePath, pwd)
	}

	// Initialize settings
	SetValue(FilterMethods, "REGISTER,INVITE,SUBSCRIBE,NOTIFY,OPTIONS,PUBLISH,MESSAGE,INFO,REFER,UPDATE,KDMQ")

	// Add Call list column options
	SetOptionValue("cl.column0", "index")
	SetOptionValue("cl.column1", "method")
	SetOptionValue("cl.column2", "sipfrom")
	SetOptionValue("cl.column3", "sipto")
	SetOptionValue("cl.column4", "msgcnt")
	SetOptionValue("cl.column5", "src")
	SetOptionValue("cl.column6", "dst")
	SetOptionValue("cl.column7", "state")

	if noConfig {
		return
	}

	// System wide configuration (sngrep files are also read for compatibility)
	for _, f := range []string{"/etc/sngreprc", "/usr/local/etc/sngreprc", "/etc/sipgreprc", "/usr/local/etc/sipgreprc"} {
		ReadOptions(f)
	}

	// User configuration
	if rc := os.Getenv("SIPGREPRC"); rc != "" {
		ReadOptions(rc)
	} else if rc := os.Getenv("SNGREPRC"); rc != "" {
		ReadOptions(rc)
	} else if home := os.Getenv("HOME"); home != "" {
		if ReadOptions(home+"/.sipgreprc") != nil {
			ReadOptions(home + "/.sngreprc")
		}
	}
}

// ReadOptions parses a configuration file
func ReadOptions(fname string) error {
	fh, err := os.Open(fname)
	if err != nil {
		return err
	}
	defer fh.Close()

	scanner := bufio.NewScanner(fh)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		ParseOptionLine(scanner.Text())
	}
	return nil
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv replaces ${NAME} references with the value of the environment
// variable NAME. Only the braced form is expanded, and unset variables are
// kept as written, so a "$" in a value (a regular expression anchor, for
// example) is never touched.
func expandEnv(value string) string {
	if !strings.Contains(value, "${") {
		return value
	}
	return envRef.ReplaceAllStringFunc(value, func(ref string) string {
		if v, ok := os.LookupEnv(ref[2 : len(ref)-1]); ok {
			return v
		}
		return ref
	})
}

// ParseOptionLine handles a single configuration line
func ParseOptionLine(line string) {
	if len(line) == 0 || line[0] == '#' {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return
	}
	typ, opt := fields[0], fields[1]
	// Value is the rest of the line after the option (until tab or end)
	rest := strings.TrimLeft(line, " \t")
	rest = strings.TrimLeft(rest[len(typ):], " \t")
	rest = strings.TrimLeft(rest[len(opt):], " ")
	value := rest
	if i := strings.IndexByte(value, '\t'); i >= 0 {
		value = value[:i]
	}
	value = expandEnv(value)
	if value == "" {
		return
	}

	switch strings.ToLower(typ) {
	case "set":
		if id := IDFromName(opt); id >= 0 {
			SetValue(id, value)
		} else {
			SetOptionValue(opt, value)
		}
	case "alias":
		SetAliasValue(opt, value)
	case "bind":
		if BindHook != nil {
			BindHook(opt, value, false)
		}
	case "unbind":
		if BindHook != nil {
			BindHook(opt, value, true)
		}
	}
}

// OptionValue returns the value of a non-setting option ("" if not set)
func OptionValue(opt string) (string, bool) {
	mu.RLock()
	defer mu.RUnlock()
	for _, o := range options {
		if o.typ == optColumn && strings.EqualFold(o.opt, opt) {
			return o.value, true
		}
	}
	return "", false
}

// OptionIntValue returns numeric value of an option, -1 if not set
func OptionIntValue(opt string) int {
	if v, ok := OptionValue(opt); ok {
		return atoi(v)
	}
	return -1
}

// SetOptionValue stores an option value
func SetOptionValue(opt, value string) {
	mu.Lock()
	defer mu.Unlock()
	for i := range options {
		if options[i].typ == optColumn && strings.EqualFold(options[i].opt, opt) {
			options[i].value = value
			return
		}
	}
	options = append(options, option{optColumn, opt, value})
}

// ClearColumnOptions removes all cl.column options
func ClearColumnOptions() {
	mu.Lock()
	defer mu.Unlock()
	kept := options[:0]
	for _, o := range options {
		if o.typ == optColumn && strings.HasPrefix(strings.ToLower(o.opt), "cl.column") {
			continue
		}
		kept = append(kept, o)
	}
	options = kept
}

// SetAliasValue stores an address alias
func SetAliasValue(address, alias string) {
	mu.Lock()
	defer mu.Unlock()
	options = append(options, option{optAlias, address, alias})
}

// AliasValue returns the alias for an address or the address itself
func AliasValue(address string) string {
	mu.RLock()
	defer mu.RUnlock()
	for _, o := range options {
		if o.typ == optAlias && o.opt == address {
			return o.value
		}
	}
	return address
}

// AliasValueVsPort returns the alias for address:port or address
func AliasValueVsPort(address string, port uint16) string {
	mu.RLock()
	defer mu.RUnlock()
	addrPort := fmt.Sprintf("%s:%d", address, port)
	for _, o := range options {
		if o.typ != optAlias {
			continue
		}
		if o.opt == addrPort || o.opt == address {
			return o.value
		}
	}
	return address
}

// SaveUserConfig rewrites the user configuration file keeping all non "set"
// lines (and optionally cl.column lines) and appending the given lines.
func SaveUserConfig(keep func(line string) bool, extra []string) (string, error) {
	userconf, tmpfile, ok := UserConfigFile()
	if !ok {
		return "", fmt.Errorf("user has no $SIPGREPRC or $HOME dir")
	}
	os.Remove(tmpfile)
	os.Rename(userconf, tmpfile)

	fo, err := os.Create(userconf)
	if err != nil {
		return userconf, err
	}
	defer fo.Close()

	if fi, err := os.Open(tmpfile); err == nil {
		scanner := bufio.NewScanner(fi)
		for scanner.Scan() {
			line := scanner.Text()
			if keep(line) {
				fmt.Fprintln(fo, line)
			}
		}
		fi.Close()
	}
	for _, l := range extra {
		fmt.Fprintln(fo, l)
	}
	return userconf, nil
}
