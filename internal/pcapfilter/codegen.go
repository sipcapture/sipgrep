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

package pcapfilter

import (
	"errors"

	"golang.org/x/net/bpf"
)

// A filter is compiled to a tree of boolean nodes whose leaves are tests:
// some instructions that leave a value in A (and maybe X), and a
// conditional jump on it.
type node interface{}

type (
	nAnd   struct{ a, b node }
	nOr    struct{ a, b node }
	nNot   struct{ a node }
	nConst struct{ v bool }
	nTest  struct {
		pre  []bpf.Instruction
		cond bpf.JumpTest
		val  uint32
		useX bool // compare A with X instead of val
	}
)

var (
	nTrue  = nConst{true}
	nFalse = nConst{false}
)

// and returns the conjunction of the nodes, folding constants
func and(ns ...node) node {
	var r node = nTrue
	for _, n := range ns {
		switch {
		case n == nil:
		case r == nFalse || n == nFalse:
			r = nFalse
		case r == nTrue:
			r = n
		case n == nTrue:
		default:
			r = nAnd{r, n}
		}
	}
	return r
}

// or returns the disjunction of the nodes, folding constants
func or(ns ...node) node {
	var r node = nFalse
	for _, n := range ns {
		switch {
		case n == nil:
		case r == nTrue || n == nTrue:
			r = nTrue
		case r == nFalse:
			r = n
		case n == nFalse:
		default:
			r = nOr{r, n}
		}
	}
	return r
}

func not(n node) node {
	switch n {
	case nTrue:
		return nFalse
	case nFalse:
		return nTrue
	}
	if nn, ok := n.(nNot); ok {
		return nn.a
	}
	return nNot{n}
}

// test returns a leaf comparing A, loaded by pre, with val
func test(pre []bpf.Instruction, cond bpf.JumpTest, val uint32) node {
	return nTest{pre: pre, cond: cond, val: val}
}

// cmp compares the packet field of size bytes at off with val
func cmp(off uint32, size int, cond bpf.JumpTest, val uint32) node {
	return test([]bpf.Instruction{bpf.LoadAbsolute{Off: off, Size: size}}, cond, val)
}

// cmpMask compares the packet field of size bytes at off, masked, with val
func cmpMask(off uint32, size int, mask, val uint32) node {
	if mask == 0 {
		return nTrue
	}
	pre := []bpf.Instruction{bpf.LoadAbsolute{Off: off, Size: size}}
	if mask != 1<<(8*uint(size))-1 && !(size == 4 && mask == 0xffffffff) {
		pre = append(pre, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: mask})
	}
	return test(pre, bpf.JumpEqual, val&mask)
}

// intermediate code with symbolic labels
type irKind int

const (
	irPlain irKind = iota
	irCond
	irJump
	irLabel
)

type ir struct {
	kind irKind
	ins  bpf.Instruction
	cond bpf.JumpTest
	val  uint32
	useX bool
	t, f int // labels
}

type codegen struct {
	code   []ir
	labels int
}

func (g *codegen) label() int { g.labels++; return g.labels }

func (g *codegen) place(l int) { g.code = append(g.code, ir{kind: irLabel, t: l}) }

// emit generates the code of n that jumps to t when n is true and to f
// when false. All labels are placed after the code that jumps to them.
func (g *codegen) emit(n node, t, f int) {
	switch n := n.(type) {
	case nAnd:
		l := g.label()
		g.emit(n.a, l, f)
		g.place(l)
		g.emit(n.b, t, f)
	case nOr:
		l := g.label()
		g.emit(n.a, t, l)
		g.place(l)
		g.emit(n.b, t, f)
	case nNot:
		g.emit(n.a, f, t)
	case nConst:
		if n.v {
			g.code = append(g.code, ir{kind: irJump, t: t})
		} else {
			g.code = append(g.code, ir{kind: irJump, t: f})
		}
	case nTest:
		for _, in := range n.pre {
			g.code = append(g.code, ir{kind: irPlain, ins: in})
		}
		g.code = append(g.code, ir{kind: irCond, cond: n.cond, val: n.val, useX: n.useX, t: t, f: f})
	}
}

// maxInsns is the size limit of a classic BPF program in the kernel
const maxInsns = 4096

var errTooBig = errors.New("filter expression too complex")

// assemble resolves the labels of the code, with a final accept (return
// snaplen) and reject (return 0)
func assemble(root node, snaplen uint32) ([]bpf.Instruction, error) {
	g := &codegen{}
	accept, reject := g.label(), g.label()
	g.emit(root, accept, reject)
	g.place(accept)
	g.code = append(g.code, ir{kind: irPlain, ins: bpf.RetConstant{Val: snaplen}})
	g.place(reject)
	g.code = append(g.code, ir{kind: irPlain, ins: bpf.RetConstant{Val: 0}})

	for {
		// drop jumps to the next instruction
		code := g.code[:0]
		for i, c := range g.code {
			if c.kind == irJump && jumpsToNext(g.code[i+1:], c.t) {
				continue
			}
			code = append(code, c)
		}
		g.code = code

		pos := map[int]int{}
		slot := 0
		for _, c := range g.code {
			if c.kind == irLabel {
				pos[c.t] = slot
			} else {
				slot++
			}
		}
		if slot > maxInsns {
			return nil, errTooBig
		}
		// A conditional jump reaches at most 255 instructions ahead:
		// send a farther one through an unconditional jump.
		fixed := true
		slot = 0
		for i, c := range g.code {
			if c.kind == irLabel {
				continue
			}
			if c.kind == irCond {
				for _, tgt := range []*int{&g.code[i].t, &g.code[i].f} {
					if pos[*tgt]-slot-1 > 255 {
						// put "L: ja target" right after this jump, with
						// a jump over it for the other branch
						l := g.label()
						tramp := []ir{{kind: irLabel, t: l}, {kind: irJump, t: *tgt}}
						*tgt = l
						skip := g.label()
						ins := append([]ir{{kind: irJump, t: skip}}, tramp...)
						ins = append(ins, ir{kind: irLabel, t: skip})
						g.code = append(g.code[:i+1], append(ins, g.code[i+1:]...)...)
						fixed = false
						break
					}
				}
				if !fixed {
					break
				}
			}
			slot++
		}
		if !fixed {
			continue
		}

		prog := make([]bpf.Instruction, 0, slot)
		slot = 0
		for _, c := range g.code {
			switch c.kind {
			case irLabel:
				continue
			case irPlain:
				prog = append(prog, c.ins)
			case irJump:
				prog = append(prog, bpf.Jump{Skip: uint32(pos[c.t] - slot - 1)})
			case irCond:
				st, sf := uint8(pos[c.t]-slot-1), uint8(pos[c.f]-slot-1)
				if c.useX {
					prog = append(prog, bpf.JumpIfX{Cond: c.cond, SkipTrue: st, SkipFalse: sf})
				} else {
					prog = append(prog, bpf.JumpIf{Cond: c.cond, Val: c.val, SkipTrue: st, SkipFalse: sf})
				}
			}
			slot++
		}
		return prog, nil
	}
}

// jumpsToNext tells if label l is placed before the next instruction
func jumpsToNext(rest []ir, l int) bool {
	for _, c := range rest {
		if c.kind != irLabel {
			return false
		}
		if c.t == l {
			return true
		}
	}
	return false
}
