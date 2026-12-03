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

package ui

import (
	"fmt"
	"os"
	"strings"

	"github.com/sipcapture/sipgrep/internal/audio"
	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
	"github.com/sipcapture/sipgrep/internal/theme"
)

const (
	fldAudioPath = iota
	fldAudioFile
	fldAudioMono
	fldAudioStereo
	fldAudioSave
	fldAudioCancel
	fldAudioCount
)

// saveAudioUI saves the audio of a RTP stream as a WAV file
type saveAudioUI struct {
	uiBase
	fields []*Field
	form   *Form
	stream *sip.Stream
	stereo bool
}

func (u *saveAudioUI) create() {
	capture.SetPaused(true)
	u.panelCreate(13, 68)
	f := make([]*Field, fldAudioCount)
	f[fldAudioPath] = NewField(1, 52, 3, 13)
	f[fldAudioFile] = NewField(1, 47, 4, 13)
	f[fldAudioMono] = NewField(1, 1, 7, 4)
	f[fldAudioStereo] = NewField(1, 1, 8, 4)
	f[fldAudioSave] = NewField(1, 10, u.height-2, 20)
	f[fldAudioCancel] = NewField(1, 10, u.height-2, 40)
	if !setting.Enabled(setting.SavePathEditable) {
		f[fldAudioPath].Active = false
	}
	f[fldAudioPath].Back = AUnderline
	f[fldAudioFile].Back = AUnderline
	u.fields = f
	u.form = NewForm(f)
	u.form.Win = u.win
	f[fldAudioPath].SetValue(setting.Value(setting.SavePath))
	f[fldAudioSave].SetValue("[  Save  ]")
	f[fldAudioCancel].SetValue("[ Cancel ]")
	u.form.SetCurrent(f[fldAudioFile])
	u.stream, u.stereo = nil, false
}

func (u *saveAudioUI) destroy() {
	capture.SetPaused(false)
	HideCursor()
	u.stream = nil
}

func (u *saveAudioUI) redraw() bool { return false }

func (u *saveAudioUI) resize() { u.recenter() }

func (u *saveAudioUI) help() {}

// wavFileName is the default file name of a stream audio
func wavFileName(s *sip.Stream) string {
	clean := func(ip string) string { return strings.NewReplacer(":", "-", "/", "-").Replace(ip) }
	return fmt.Sprintf("rtp_%s_%d-%s_%d.wav", clean(s.Src.IP), s.Src.Port, clean(s.Dst.IP), s.Dst.Port)
}

func (u *saveAudioUI) setStream(s *sip.Stream) {
	u.stream = s
	u.fields[fldAudioFile].SetValue(wavFileName(s))
	u.fields[fldAudioFile].EndLine()
	if s.Reverse() == nil {
		u.fields[fldAudioStereo].Active = false
	}
}

func (u *saveAudioUI) draw() error {
	win := u.win
	win.Erase()
	win.AttrSet(ColorPair(theme.BlueOnDef))
	titleFootBox(win)
	win.MvAddCh(6, 2, ACSULCorner)
	win.HLine(6, 3, ACSHLine, 62)
	win.MvAddCh(6, 65, ACSURCorner)
	win.VLine(7, 2, ACSVLine, 2)
	win.VLine(7, 65, ACSVLine, 2)
	win.MvAddCh(9, 2, ACSLLCorner)
	win.HLine(9, 3, ACSHLine, 62)
	win.MvAddCh(9, 65, ACSLRCorner)
	win.AttrSet(ANormal)
	win.MvPrint(1, 24, "Save RTP audio (WAV)")
	win.MvPrint(3, 3, "Path:")
	win.MvPrint(4, 3, "Filename:")
	win.AttrSet(ColorPair(theme.BlueOnDef))
	win.MvPrint(6, 4, " Channels ")
	win.AttrSet(ANormal)
	s := u.stream
	if s != nil {
		win.MvPrint(7, 7, truncate(fmt.Sprintf("this direction (mono)  %s -> %s  %s",
			s.Src.String(), s.Dst.String(), s.Format()), 57))
		if u.fields[fldAudioStereo].Active {
			win.MvPrint(8, 7, "both directions (stereo, left = this, right = reverse)")
		} else {
			win.MvPrint(8, 7, "both directions (no reverse stream)")
		}
	}
	win.MvPrint(10, 3, "G.711 (PCMU/PCMA) only. Gaps are filled with silence.")
	f := u.fields
	win.MvPrint(7, 3, "( )")
	win.MvPrint(8, 3, "( )")
	f[fldAudioMono].SetValue(mark(!u.stereo))
	f[fldAudioStereo].SetValue(mark(u.stereo))
	if !f[fldAudioStereo].Active {
		f[fldAudioStereo].SetValue("-")
	}
	f[fldAudioSave].Back = ANormal
	f[fldAudioCancel].Back = ANormal
	cur := u.form.Current
	if cur == fldAudioSave || cur == fldAudioCancel {
		f[cur].Back = AReverse
	}
	u.form.Draw()
	if fl := u.form.CurrentField(); fl != nil && (cur == fldAudioPath || cur == fldAudioFile) {
		y, x := fl.CursorPos()
		ShowCursor(u.win.y+y, u.win.x+x)
	} else {
		HideCursor()
	}
	return nil
}

func (u *saveAudioUI) handleMouse(key int) int {
	y, x, ok := mousePos(u.win)
	if !ok || !lastMouse.click {
		return keyHandled
	}
	field, _ := u.form.FieldAt(y, x)
	if field == nil {
		return keyHandled
	}
	u.form.SetCurrent(field)
	switch u.form.Index(field) {
	case fldAudioPath, fldAudioFile:
		return u.handleKey(keys.ActionKey(keys.ActionEnd))
	case fldAudioSave, fldAudioCancel:
		return u.handleKey(keys.ActionKey(keys.ActionConfirm))
	default:
		return u.handleKey(keys.ActionKey(keys.ActionSelect))
	}
}

func (u *saveAudioUI) handleKey(key int) int {
	idx := u.form.Current
	fl := u.form.CurrentField()
	editable := idx == fldAudioPath || idx == fldAudioFile
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionPrintable:
			if editable {
				fl.Insert(rune(key))
				break
			}
			continue
		case keys.ActionNextField:
			u.form.Next()
			u.form.CurrentField().EndLine()
		case keys.ActionPrevField:
			u.form.Prev()
			u.form.CurrentField().EndLine()
		case keys.ActionRight:
			fl.Right()
		case keys.ActionLeft:
			fl.Left()
		case keys.ActionBegin:
			fl.BegLine()
		case keys.ActionEnd:
			fl.EndLine()
		case keys.ActionDelete:
			if editable {
				fl.DelChar()
			}
		case keys.ActionBackspace:
			if editable {
				fl.DelPrev()
			}
		case keys.ActionClear:
			if editable {
				fl.Clear()
			}
		case keys.ActionSelect:
			switch idx {
			case fldAudioMono:
				u.stereo = false
			case fldAudioStereo:
				u.stereo = true
			case fldAudioFile, fldAudioPath:
				fl.Insert(rune(key))
			}
		case keys.ActionConfirm:
			if idx != fldAudioCancel {
				if u.saveToFile() != 0 {
					return keyHandled
				}
			}
			uiDestroy(u)
			return keyHandled
		default:
			continue
		}
		break
	}
	if action == keys.ERR {
		return keyNotHandled
	}
	return keyHandled
}

// saveToFile writes the WAV file; returns 0 on success
func (u *saveAudioUI) saveToFile() int {
	if u.stream == nil {
		return 1
	}
	savepath := u.fields[fldAudioPath].Value()
	if savepath != "" && !strings.HasSuffix(savepath, "/") {
		savepath += "/"
	}
	savefile := u.fields[fldAudioFile].Value()
	if savefile == "" {
		dialogRun("Please enter a valid filename")
		return 1
	}
	if !strings.HasSuffix(strings.ToLower(savefile), ".wav") {
		savefile += ".wav"
	}
	fullfile := savepath + savefile
	if _, err := os.Stat(fullfile); err == nil {
		if dialogConfirm("Overwrite confirmation", "Selected file already exists.\n Do you want to overwrite it?", "Yes,No") != 0 {
			return 1
		}
	}
	f, err := os.Create(fullfile)
	if err != nil {
		dialogRun("Error: %s", err)
		return 1
	}
	exp, err := sip.ExportWAV(f, u.stream, u.stereo && u.fields[fldAudioStereo].Active)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(fullfile)
		dialogRun("Error: %s", err)
		return 1
	}
	saved := fmt.Sprintf("Saved %s of audio to %s (%s)", exp.Duration.Round(10*1e6), savefile, audioSummary(exp))
	if cmd := capture.UploadCommand(); cmd != "" {
		progress := dialogProgressRun("Uploading %s...", savefile)
		out, err := capture.UploadFile(cmd, fullfile)
		progress.destroy()
		if err != nil {
			dialogRun("%s, but %s", saved, err)
			return 1
		}
		if out != "" {
			dialogRun("%s and uploaded: %s", saved, out)
			return 0
		}
	}
	dialogRun("%s", saved)
	return 0
}

func audioSummary(exp sip.AudioExport) string {
	var st audio.Stats
	for _, t := range exp.Tracks {
		st.Decoded += t.Decoded
		st.Lost += t.Lost
		st.Reordered += t.Reordered
		st.Duplicates += t.Duplicates
		st.Unsupported += t.Unsupported
	}
	s := fmt.Sprintf("%d packets, %d lost, %d reordered, %d duplicated", st.Decoded, st.Lost, st.Reordered, st.Duplicates)
	if st.Unsupported > 0 {
		s += fmt.Sprintf(", %d not G.711", st.Unsupported)
	}
	return s
}
