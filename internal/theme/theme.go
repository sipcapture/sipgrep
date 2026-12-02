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
