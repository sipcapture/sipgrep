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

// Package theme defines the color pairs used by the user interface.
package theme

// Pair identifies a color pair
type Pair int

// Available color pairs
const (
	Default Pair = iota
	CyanOnDef
	YellowOnDef
	MagentaOnDef
	GreenOnDef
	RedOnDef
	BlueOnDef
	WhiteOnDef
	DefOnCyan
	DefOnBlue
	WhiteOnBlue
	BlackOnCyan
	WhiteOnCyan
	YellowOnCyan
	BlueOnCyan
	BlueOnWhite
	CyanOnBlack
	CyanOnWhite
	PairCount
)

// Color is a color pair with optional bold attribute
type Color struct {
	Pair Pair
	Bold bool
}
