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
	"fmt"
	"strings"

	"golang.org/x/net/bpf"
)

// namedConst are the names usable in arithmetic, as in tcpdump
var namedConst = map[string]uint32{
	"tcpflags": 13, "tcp-fin": 0x01, "tcp-syn": 0x02, "tcp-rst": 0x04, "tcp-push": 0x08,
	"tcp-ack": 0x10, "tcp-urg": 0x20, "tcp-ece": 0x40, "tcp-cwr": 0x80,
	"icmptype": 0, "icmpcode": 1,
	"icmp-echoreply": 0, "icmp-unreach": 3, "icmp-sourcequench": 4, "icmp-redirect": 5,
	"icmp-echo": 8, "icmp-routeradvert": 9, "icmp-routersolicit": 10, "icmp-timxceed": 11,
	"icmp-paramprob": 12, "icmp-tstamp": 13, "icmp-tstampreply": 14, "icmp-ireq": 15,
	"icmp-ireqreply": 16, "icmp-maskreq": 17, "icmp-maskreply": 18,
	"icmp6type": 0, "icmp6code": 1,
	"icmp6-destinationunreach": 1, "icmp6-packettoobig": 2, "icmp6-timeexceeded": 3,
	"icmp6-parameterproblem": 4, "icmp6-echo": 128, "icmp6-echoreply": 129,
	"icmp6-routersolicit": 133, "icmp6-routeradvert": 134, "icmp6-neighborsolicit": 135,
	"icmp6-neighboradvert": 136, "icmp6-redirect": 137,
}

// arithmetic expressions
type (
	aConst struct{ v uint32 }
	aLen   struct{}
	aLoad  struct {
		proto string
		idx   interface{}
		size  int
	}
	aBin struct {
		op   bpf.ALUOp
		l, r interface{}
	}
	aNeg struct{ x interface{} }
)

var arithOps = []map[string]bpf.ALUOp{
	{"|": bpf.ALUOpOr, "^": bpf.ALUOpXor},
	{"&": bpf.ALUOpAnd},
	{"<<": bpf.ALUOpShiftLeft, ">>": bpf.ALUOpShiftRight},
	{"+": bpf.ALUOpAdd, "-": bpf.ALUOpSub},
	{"*": bpf.ALUOpMul, "/": bpf.ALUOpDiv, "%": bpf.ALUOpMod},
}

var relOps = map[string]bpf.JumpTest{
	"=": bpf.JumpEqual, "==": bpf.JumpEqual, "!=": bpf.JumpNotEqual,
	"<": bpf.JumpLessThan, "<=": bpf.JumpLessOrEqual,
	">": bpf.JumpGreaterThan, ">=": bpf.JumpGreaterOrEqual,
}

// mirrored swaps the sides of a comparison
var mirrored = map[bpf.JumpTest]bpf.JumpTest{
	bpf.JumpEqual: bpf.JumpEqual, bpf.JumpNotEqual: bpf.JumpNotEqual,
	bpf.JumpLessThan: bpf.JumpGreaterThan, bpf.JumpGreaterThan: bpf.JumpLessThan,
	bpf.JumpLessOrEqual: bpf.JumpGreaterOrEqual, bpf.JumpGreaterOrEqual: bpf.JumpLessOrEqual,
}

// parseRelation parses "arith relop arith"
func (p *parser) parseRelation() (node, error) {
	l, err := p.parseArith(0)
	if err != nil {
		return nil, err
	}
	t := p.next()
	cond, ok := relOps[t.s]
	if !ok || t.kind != tPunct {
		return nil, fmt.Errorf("syntax error at %s: expected a comparison", t)
	}
	r, err := p.parseArith(0)
	if err != nil {
		return nil, err
	}
	g := &arithGen{p: p}
	lc, lConst := l.(aConst)
	rc, rConst := r.(aConst)
	if lConst && rConst {
		return nConst{evalCond(cond, lc.v, rc.v)}, nil
	}
	if lConst {
		l, r, cond = r, l, mirrored[cond]
		rc, rConst = lc, true
	}
	var n nTest
	if rConst {
		pre, err := g.code(l)
		if err != nil {
			return nil, err
		}
		n = nTest{pre: pre, cond: cond, val: rc.v}
	} else {
		pr, err := g.code(r)
		if err != nil {
			return nil, err
		}
		s, err := g.alloc()
		if err != nil {
			return nil, err
		}
		pl, err := g.code(l)
		if err != nil {
			return nil, err
		}
		pre := append(pr, bpf.StoreScratch{Src: bpf.RegA, N: s})
		pre = append(pre, pl...)
		pre = append(pre, bpf.LoadScratch{Dst: bpf.RegX, N: s})
		n = nTest{pre: pre, cond: cond, useX: true}
	}
	return and(append(g.guards, n)...), nil
}

func evalCond(c bpf.JumpTest, a, b uint32) bool {
	switch c {
	case bpf.JumpEqual:
		return a == b
	case bpf.JumpNotEqual:
		return a != b
	case bpf.JumpLessThan:
		return a < b
	case bpf.JumpLessOrEqual:
		return a <= b
	case bpf.JumpGreaterThan:
		return a > b
	}
	return a >= b
}

func (p *parser) parseArith(level int) (interface{}, error) {
	if level == len(arithOps) {
		return p.parseArithUnary()
	}
	l, err := p.parseArith(level + 1)
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		op, ok := arithOps[level][t.s]
		if !ok || t.kind != tPunct {
			return l, nil
		}
		p.next()
		r, err := p.parseArith(level + 1)
		if err != nil {
			return nil, err
		}
		lc, lok := l.(aConst)
		rc, rok := r.(aConst)
		if lok && rok {
			v, err := evalOp(op, lc.v, rc.v)
			if err != nil {
				return nil, err
			}
			l = aConst{v}
			continue
		}
		if rok && rc.v == 0 && (op == bpf.ALUOpDiv || op == bpf.ALUOpMod) {
			return nil, fmt.Errorf("division by zero")
		}
		l = aBin{op, l, r}
	}
}

func evalOp(op bpf.ALUOp, a, b uint32) (uint32, error) {
	switch op {
	case bpf.ALUOpAdd:
		return a + b, nil
	case bpf.ALUOpSub:
		return a - b, nil
	case bpf.ALUOpMul:
		return a * b, nil
	case bpf.ALUOpDiv, bpf.ALUOpMod:
		if b == 0 {
			return 0, fmt.Errorf("division by zero")
		}
		if op == bpf.ALUOpDiv {
			return a / b, nil
		}
		return a % b, nil
	case bpf.ALUOpAnd:
		return a & b, nil
	case bpf.ALUOpOr:
		return a | b, nil
	case bpf.ALUOpXor:
		return a ^ b, nil
	case bpf.ALUOpShiftLeft:
		if b >= 32 {
			return 0, nil
		}
		return a << b, nil
	}
	if b >= 32 {
		return 0, nil
	}
	return a >> b, nil
}

func (p *parser) parseArithUnary() (interface{}, error) {
	t := p.next()
	if t.kind == tPunct {
		switch t.s {
		case "-":
			x, err := p.parseArithUnary()
			if err != nil {
				return nil, err
			}
			if c, ok := x.(aConst); ok {
				return aConst{-c.v}, nil
			}
			return aNeg{x}, nil
		case "(":
			x, err := p.parseArith(0)
			if err != nil {
				return nil, err
			}
			if !p.next().is(")") {
				return nil, fmt.Errorf("syntax error: missing ')'")
			}
			return x, nil
		}
		return nil, fmt.Errorf("syntax error at %s", t)
	}
	if t.kind == tEOF {
		return nil, fmt.Errorf("syntax error: unexpected end of filter")
	}
	s := strings.ToLower(t.s)
	if n, ok := parseNum(s); ok {
		return aConst{n}, nil
	}
	if n, ok := namedConst[s]; ok {
		return aConst{n}, nil
	}
	if s == "len" {
		return aLen{}, nil
	}
	if isProtoQual(s) && p.peek().is("[") {
		p.next()
		idx, err := p.parseArith(0)
		if err != nil {
			return nil, err
		}
		size := 1
		if p.peek().is(":") {
			p.next()
			n, err := p.number()
			if err != nil {
				return nil, err
			}
			// Assign a constant. n is a uint32 from ParseUint, and int is
			// narrower than uint32 on 32-bit platforms.
			switch n {
			case 1:
				size = 1
			case 2:
				size = 2
			case 4:
				size = 4
			default:
				return nil, fmt.Errorf("data size must be 1, 2, or 4")
			}
		}
		if !p.next().is("]") {
			return nil, fmt.Errorf("syntax error: missing ']'")
		}
		return aLoad{proto: s, idx: idx, size: size}, nil
	}
	return nil, fmt.Errorf("syntax error at %s: expected a value", t)
}

// arithGen generates the code of arithmetic expressions, leaving the
// value in A. The protocol checks of packet data loads are collected in
// guards.
type arithGen struct {
	p      *parser
	guards []node
	scr    int
}

// scratch memory words of classic BPF
const memWords = 16

func (g *arithGen) alloc() (int, error) {
	if g.scr >= memWords {
		return 0, errTooBig
	}
	g.scr++
	return g.scr - 1, nil
}

func (g *arithGen) code(e interface{}) ([]bpf.Instruction, error) {
	switch e := e.(type) {
	case aConst:
		return []bpf.Instruction{bpf.LoadConstant{Dst: bpf.RegA, Val: e.v}}, nil
	case aLen:
		return []bpf.Instruction{bpf.LoadExtension{Num: bpf.ExtLen}}, nil
	case aNeg:
		c, err := g.code(e.x)
		if err != nil {
			return nil, err
		}
		return append(c, bpf.NegateA{}), nil
	case aBin:
		if rc, ok := e.r.(aConst); ok {
			c, err := g.code(e.l)
			if err != nil {
				return nil, err
			}
			return append(c, bpf.ALUOpConstant{Op: e.op, Val: rc.v}), nil
		}
		c, err := g.code(e.r)
		if err != nil {
			return nil, err
		}
		s, err := g.alloc()
		if err != nil {
			return nil, err
		}
		c = append(c, bpf.StoreScratch{Src: bpf.RegA, N: s})
		cl, err := g.code(e.l)
		if err != nil {
			return nil, err
		}
		c = append(c, cl...)
		return append(c, bpf.LoadScratch{Dst: bpf.RegX, N: s}, bpf.ALUOpX{Op: e.op}), nil
	case aLoad:
		return g.load(e)
	}
	return nil, fmt.Errorf("bad expression")
}

func (g *arithGen) load(e aLoad) ([]bpf.Instruction, error) {
	p := g.p
	nl := p.nl()
	var base uint32
	variable := false // base is the IPv4 header length after nl
	switch e.proto {
	case "ether", "link":
		if p.link.kind == kCooked {
			return nil, fmt.Errorf("%s[] is not supported on this link type", e.proto)
		}
	case "ip":
		g.guards = append(g.guards, p.linkProto(etIPv4))
		base = nl
	case "ip6":
		g.guards = append(g.guards, p.linkProto(etIPv6))
		base = nl
	case "arp":
		g.guards = append(g.guards, p.linkProto(etARP))
		base = nl
	case "rarp":
		g.guards = append(g.guards, p.linkProto(etRARP))
		base = nl
	case "icmp6":
		g.guards = append(g.guards, p.ip6Proto(protoICMPv6))
		base = nl + 40
	case "tcp", "udp", "sctp", "icmp", "igmp":
		proto := map[string]uint32{"tcp": protoTCP, "udp": protoUDP, "sctp": protoSCTP, "icmp": protoICMP, "igmp": protoIGMP}[e.proto]
		g.guards = append(g.guards, p.ipProto(proto), p.ipFirstFrag())
		variable = true
	default:
		return nil, fmt.Errorf("%s[] is not supported", e.proto)
	}
	if c, ok := e.idx.(aConst); ok {
		if variable {
			return []bpf.Instruction{bpf.LoadMemShift{Off: nl}, bpf.LoadIndirect{Off: nl + c.v, Size: e.size}}, nil
		}
		return []bpf.Instruction{bpf.LoadAbsolute{Off: base + c.v, Size: e.size}}, nil
	}
	c, err := g.code(e.idx)
	if err != nil {
		return nil, err
	}
	if variable {
		s, err := g.alloc()
		if err != nil {
			return nil, err
		}
		c = append(c, bpf.StoreScratch{Src: bpf.RegA, N: s}, bpf.LoadMemShift{Off: nl},
			bpf.LoadScratch{Dst: bpf.RegA, N: s}, bpf.ALUOpX{Op: bpf.ALUOpAdd})
		base = nl
	}
	return append(c, bpf.TAX{}, bpf.LoadIndirect{Off: base, Size: e.size}), nil
}
