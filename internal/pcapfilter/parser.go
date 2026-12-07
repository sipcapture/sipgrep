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
	"net"
	"strconv"
	"strings"

	"golang.org/x/net/bpf"
)

// lookupIP resolves host names (replaced in tests)
var lookupIP = net.LookupIP

const (
	etIPv4 = 0x0800
	etARP  = 0x0806
	etRARP = 0x8035
	etIPv6 = 0x86dd

	protoICMP   = 1
	protoIGMP   = 2
	protoTCP    = 6
	protoUDP    = 17
	protoFrag6  = 44
	protoICMPv6 = 58
	protoSCTP   = 132
)

// directions
const (
	dirDefault = iota // src or dst
	dirSrc
	dirDst
	dirSrcAndDst
)

// qual holds the qualifiers of a primitive: proto dir type
type qual struct {
	proto string // "", ether, ip, ip6, arp, rarp, tcp, udp, sctp
	dir   int
	typ   string // host, net, port, portrange, proto
}

type parser struct {
	toks  []token
	i     int
	link  Link
	shift uint32 // added to link offsets after "vlan"
	last  *qual  // qualifiers of the last primitive, for "port 1 or 2"
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) peekN(n int) token {
	if p.i+n < len(p.toks) {
		return p.toks[p.i+n]
	}
	return p.toks[len(p.toks)-1]
}
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tEOF {
		p.i++
	}
	return t
}

func (t token) is(s string) bool { return t.kind != tEOF && t.s == s }

func (p *parser) errf(format string, a ...interface{}) error {
	return fmt.Errorf("syntax error at %s: %s", p.peek(), fmt.Sprintf(format, a...))
}

func isProtoQual(s string) bool {
	switch s {
	case "ether", "link", "ip", "ip6", "arp", "rarp", "tcp", "udp", "sctp", "icmp", "icmp6", "igmp":
		return true
	}
	return false
}

func isDirQual(s string) bool { return s == "src" || s == "dst" }

func isTypeQual(s string) bool {
	switch s {
	case "host", "net", "port", "portrange", "proto":
		return true
	}
	return false
}

func isKeyword(s string) bool {
	if isProtoQual(s) || isDirQual(s) || isTypeQual(s) {
		return true
	}
	switch s {
	case "and", "or", "not", "less", "greater", "len", "vlan", "mask",
		"gateway", "broadcast", "multicast":
		return true
	}
	return false
}

// expr := unary { (and | && | or | ||) unary }
//
// As in libpcap, "and" and "or" have the same precedence and associate
// left to right: "a or b and c" is "(a or b) and c".
func (p *parser) parseExpr() (node, error) {
	l, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		isOr := t.is("or") || t.is("||")
		if !isOr && !t.is("and") && !t.is("&&") {
			return l, nil
		}
		p.next()
		r, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		if isOr {
			l = or(l, r)
		} else {
			l = and(l, r)
		}
	}
}

func (p *parser) parseUnary() (node, error) {
	if p.peek().is("not") || p.peek().is("!") {
		p.next()
		n, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return not(n), nil
	}
	return p.parsePrimary()
}

func isRelOp(t token) bool {
	if t.kind != tPunct {
		return false
	}
	switch t.s {
	case "=", "==", "!=", "<", "<=", ">", ">=":
		return true
	}
	return false
}

func isArithOp(t token) bool {
	if t.kind != tPunct {
		return false
	}
	switch t.s {
	case "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>":
		return true
	}
	return false
}

func (p *parser) parsePrimary() (node, error) {
	t := p.peek()
	if t.is("(") {
		// a parenthesized expression, or arithmetic as in "(len - 4) > 10"
		save := *p
		p.next()
		n, err := p.parseExpr()
		if err == nil && p.peek().is(")") {
			p.next()
			if nt := p.peek(); !isRelOp(nt) && !isArithOp(nt) {
				return n, nil
			}
		}
		*p = save
		return p.parseRelation()
	}
	if t.kind == tPunct {
		if t.is("-") {
			return p.parseRelation()
		}
		return nil, p.errf("unexpected token")
	}
	if t.kind == tEOF {
		return nil, fmt.Errorf("syntax error: unexpected end of filter")
	}
	s := strings.ToLower(t.s)
	if _, isNum := parseNum(s); isNum {
		if nt := p.peekN(1); isRelOp(nt) || isArithOp(nt) {
			return p.parseRelation()
		}
		return p.continued()
	}
	if _, ok := namedConst[s]; ok && (isRelOp(p.peekN(1)) || isArithOp(p.peekN(1))) {
		return p.parseRelation()
	}
	switch s {
	case "len":
		return p.parseRelation()
	case "less", "greater":
		p.next()
		n, err := p.number()
		if err != nil {
			return nil, err
		}
		cond := bpf.JumpLessOrEqual
		if s == "greater" {
			cond = bpf.JumpGreaterOrEqual
		}
		return test([]bpf.Instruction{bpf.LoadExtension{Num: bpf.ExtLen}}, cond, n), nil
	case "vlan":
		p.next()
		return p.vlan()
	case "gateway", "broadcast", "multicast":
		return nil, fmt.Errorf("%q is not supported in capture filters", s)
	}
	if isProtoQual(s) && p.peekN(1).is("[") {
		return p.parseRelation()
	}
	if isProtoQual(s) || isDirQual(s) || isTypeQual(s) {
		return p.qualified()
	}
	if isKeyword(s) {
		return nil, p.errf("unexpected keyword")
	}
	return p.continued()
}

// continued handles a bare value: it takes the qualifiers of the previous
// primitive ("host a or b")
func (p *parser) continued() (node, error) {
	if p.last == nil {
		return nil, p.errf("expected a qualifier")
	}
	q := *p.last
	id := p.next()
	return p.primitive(q, strings.TrimPrefix(id.s, "\\"))
}

// qualified parses "[proto] [dir] [type] value", or a protocol alone
func (p *parser) qualified() (node, error) {
	var q qual
	if s := strings.ToLower(p.peek().s); isProtoQual(s) {
		q.proto = s
		p.next()
	}
	if s := strings.ToLower(p.peek().s); isDirQual(s) {
		p.next()
		q.dir = dirSrc
		if s == "dst" {
			q.dir = dirDst
		}
		if op := p.peek(); (op.is("or") || op.is("and") || op.is("||") || op.is("&&")) &&
			isDirQual(strings.ToLower(p.peekN(1).s)) && strings.ToLower(p.peekN(1).s) != s {
			p.next()
			p.next()
			q.dir = dirDefault
			if op.is("and") || op.is("&&") {
				q.dir = dirSrcAndDst
			}
		}
	}
	if s := strings.ToLower(p.peek().s); p.peek().kind == tWord && isTypeQual(s) {
		q.typ = s
		p.next()
	}
	if q.typ == "" && q.dir == dirDefault {
		// a protocol alone: "tcp", "ip6"
		if q.proto == "" {
			return nil, p.errf("expected a qualifier")
		}
		return p.protoAlone(q.proto)
	}
	if q.typ == "" {
		q.typ = "host"
	}
	t := p.peek()
	if t.kind != tWord || isKeyword(strings.ToLower(t.s)) && q.typ != "proto" {
		return nil, p.errf("expected a %s", q.typ)
	}
	p.next()
	qq := q
	p.last = &qq
	return p.primitive(q, strings.TrimPrefix(t.s, "\\"))
}

func (p *parser) number() (uint32, error) {
	t := p.next()
	n, ok := parseNum(t.s)
	if !ok {
		return 0, fmt.Errorf("syntax error at %s: expected a number", t)
	}
	return n, nil
}

// parseNum parses a decimal, hex (0x) or octal (0) number
func parseNum(s string) (uint32, bool) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// nl returns the offset of the network layer header
func (p *parser) nl() uint32 { return p.link.netOff + p.shift }

// sll2Proto returns the offset of the protocol of a Linux cooked v2 frame:
// at the start of the header, or after the last VLAN tag behind it
func (p *parser) sll2Proto() uint32 {
	if p.shift == 0 {
		return 0
	}
	return 18 + p.shift
}

// linkProto tests the network protocol (ethertype) of the packet
func (p *parser) linkProto(et uint32) node {
	switch p.link.kind {
	case kEther:
		return cmp(12+p.shift, 2, bpf.JumpEqual, et)
	case kSLL:
		return cmp(14+p.shift, 2, bpf.JumpEqual, et)
	case kSLL2:
		return cmp(p.sll2Proto(), 2, bpf.JumpEqual, et)
	case kCooked:
		return test([]bpf.Instruction{bpf.LoadExtension{Num: bpf.ExtProto}}, bpf.JumpEqual, et)
	case kIPv4:
		if et == etIPv4 {
			return nTrue
		}
		return nFalse
	case kIPv6:
		if et == etIPv6 {
			return nTrue
		}
		return nFalse
	}
	// IP version in the first nibble
	var v uint32
	switch et {
	case etIPv4:
		v = 0x40
	case etIPv6:
		v = 0x60
	default:
		return nFalse
	}
	return test([]bpf.Instruction{
		bpf.LoadAbsolute{Off: p.nl(), Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
	}, bpf.JumpEqual, v)
}

// ipProto tests the protocol of an IPv4 packet
func (p *parser) ipProto(proto uint32) node {
	return and(p.linkProto(etIPv4), cmp(p.nl()+9, 1, bpf.JumpEqual, proto))
}

// ip6Proto tests the next header of an IPv6 packet, also after a fragment
// header
func (p *parser) ip6Proto(proto uint32) node {
	nl := p.nl()
	return and(p.linkProto(etIPv6), or(
		cmp(nl+6, 1, bpf.JumpEqual, proto),
		and(cmp(nl+6, 1, bpf.JumpEqual, protoFrag6), cmp(nl+40, 1, bpf.JumpEqual, proto))))
}

// ipFirstFrag tests that an IPv4 packet is not a fragment after the first
func (p *parser) ipFirstFrag() node {
	return not(test([]bpf.Instruction{bpf.LoadAbsolute{Off: p.nl() + 6, Size: 2}}, bpf.JumpBitsSet, 0x1fff))
}

func (p *parser) protoAlone(proto string) (node, error) {
	switch proto {
	case "ip":
		return p.linkProto(etIPv4), nil
	case "ip6":
		return p.linkProto(etIPv6), nil
	case "arp":
		return p.linkProto(etARP), nil
	case "rarp":
		return p.linkProto(etRARP), nil
	case "tcp":
		return or(p.ipProto(protoTCP), p.ip6Proto(protoTCP)), nil
	case "udp":
		return or(p.ipProto(protoUDP), p.ip6Proto(protoUDP)), nil
	case "sctp":
		return or(p.ipProto(protoSCTP), p.ip6Proto(protoSCTP)), nil
	case "icmp":
		return p.ipProto(protoICMP), nil
	case "igmp":
		return p.ipProto(protoIGMP), nil
	case "icmp6":
		return p.ip6Proto(protoICMPv6), nil
	}
	return nil, fmt.Errorf("syntax error: %q needs a qualifier", proto)
}

// vlan parses "vlan [id]"
func (p *parser) vlan() (node, error) {
	var id *uint32
	if n, ok := parseNum(p.peek().s); ok && p.peek().kind == tWord {
		p.next()
		if n > 4095 {
			return nil, fmt.Errorf("VLAN id %d greater than maximum 4095", n)
		}
		id = &n
	}
	if p.link.kernel {
		// the kernel has removed the tag
		n := not(test([]bpf.Instruction{bpf.LoadExtension{Num: bpf.ExtVLANTagPresent}}, bpf.JumpEqual, 0))
		if id != nil {
			n = and(n, test([]bpf.Instruction{bpf.LoadExtension{Num: bpf.ExtVLANTag},
				bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0x0fff}}, bpf.JumpEqual, *id))
		}
		return n, nil
	}
	var off uint32
	switch p.link.kind {
	case kEther:
		off = 12 + p.shift
	case kSLL:
		off = 14 + p.shift
	case kSLL2:
		off = p.sll2Proto()
	default:
		return nil, fmt.Errorf("vlan is not supported on this link type")
	}
	tci := off + 2
	if p.link.kind == kSLL2 && p.shift == 0 {
		// the protocol is at the start of the header, the tag after it
		tci = 20
	}
	n := or(cmp(off, 2, bpf.JumpEqual, 0x8100), cmp(off, 2, bpf.JumpEqual, 0x88a8), cmp(off, 2, bpf.JumpEqual, 0x9100))
	if id != nil {
		n = and(n, cmpMask(tci, 2, 0x0fff, *id))
	}
	p.shift += 4
	return n, nil
}

// primitive builds the test of a qualified value
func (p *parser) primitive(q qual, id string) (node, error) {
	switch q.typ {
	case "host":
		return p.host(q, id)
	case "net":
		return p.net(q, id)
	case "port", "portrange":
		return p.port(q, id)
	case "proto":
		return p.protoNum(q, id)
	}
	return nil, fmt.Errorf("syntax error: unknown qualifier %q", q.typ)
}

func dirNode(dir int, src, dst func() node) node {
	switch dir {
	case dirSrc:
		return src()
	case dirDst:
		return dst()
	case dirSrcAndDst:
		return and(src(), dst())
	}
	return or(src(), dst())
}

func (p *parser) host(q qual, id string) (node, error) {
	if q.proto == "ether" {
		return p.etherHost(q.dir, id)
	}
	var ips []net.IP
	if ip := net.ParseIP(id); ip != nil {
		ips = []net.IP{ip}
	} else if n, ok := parseNum(id); ok {
		// a number is an IPv4 address, as in libpcap
		ips = []net.IP{net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))}
	} else {
		var err error
		if ips, err = lookupIP(id); err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("unknown host '%s'", id)
		}
	}
	var res node = nFalse
	matched := false
	for _, ip := range ips {
		n, err := p.addr(q, ip, nil)
		if err != nil {
			if len(ips) == 1 {
				return nil, err
			}
			continue
		}
		matched = true
		res = or(res, n)
	}
	if !matched {
		return nil, fmt.Errorf("no address of '%s' fits the qualifiers", id)
	}
	return res, nil
}

// addr tests an address with an optional mask against the IP (and ARP)
// source and/or destination
func (p *parser) addr(q qual, ip net.IP, mask net.IPMask) (node, error) {
	nl := p.nl()
	if ip4 := ip.To4(); ip4 != nil {
		m := uint32(0xffffffff)
		if mask != nil {
			m = be32(mask[len(mask)-4:])
		}
		a := be32(ip4)
		v4 := func(et uint32, src, dst uint32) node {
			return and(p.linkProto(et), dirNode(q.dir,
				func() node { return cmpMask(nl+src, 4, m, a) },
				func() node { return cmpMask(nl+dst, 4, m, a) }))
		}
		switch q.proto {
		case "", "ip", "arp", "rarp":
		default:
			return nil, fmt.Errorf("'%s' modifier applied to %s", q.proto, q.typ)
		}
		var res node = nFalse
		if q.proto == "" || q.proto == "ip" {
			res = or(res, v4(etIPv4, 12, 16))
		}
		if q.proto == "" || q.proto == "arp" {
			res = or(res, v4(etARP, 14, 24))
		}
		if q.proto == "" || q.proto == "rarp" {
			res = or(res, v4(etRARP, 14, 24))
		}
		return res, nil
	}
	if q.proto != "" && q.proto != "ip6" {
		return nil, fmt.Errorf("'%s' modifier applied to IPv6 %s", q.proto, q.typ)
	}
	ip16 := ip.To16()
	if mask == nil {
		mask = net.CIDRMask(128, 128)
	}
	v6 := func(off uint32) node {
		var n node = nTrue
		for w := 0; w < 4; w++ {
			n = and(n, cmpMask(off+uint32(4*w), 4, be32(mask[4*w:]), be32(ip16[4*w:])))
		}
		return n
	}
	return and(p.linkProto(etIPv6), dirNode(q.dir,
		func() node { return v6(nl + 8) }, func() node { return v6(nl + 24) })), nil
}

func (p *parser) etherHost(dir int, id string) (node, error) {
	if p.link.kind != kEther {
		return nil, fmt.Errorf("ether host is only supported on Ethernet")
	}
	mac, err := net.ParseMAC(id)
	if err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("bad ethernet address '%s'", id)
	}
	m := func(off uint32) node {
		return and(cmp(off, 4, bpf.JumpEqual, be32(mac)), cmp(off+4, 2, bpf.JumpEqual, uint32(mac[4])<<8|uint32(mac[5])))
	}
	return dirNode(dir, func() node { return m(6) }, func() node { return m(0) }), nil
}

func (p *parser) net(q qual, id string) (node, error) {
	if q.proto == "ether" {
		return nil, fmt.Errorf("ether net is not supported")
	}
	addr, bits := id, -1
	if i := strings.IndexByte(id, '/'); i >= 0 {
		addr = id[:i]
		b, err := strconv.Atoi(id[i+1:])
		if err != nil {
			return nil, fmt.Errorf("bad network '%s'", id)
		}
		bits = b
	}
	var mask net.IPMask
	var ip net.IP
	if strings.Contains(addr, ":") {
		if ip = net.ParseIP(addr); ip == nil {
			return nil, fmt.Errorf("bad IPv6 network '%s'", id)
		}
		if bits < 0 {
			bits = 128
		}
		if bits > 128 {
			return nil, fmt.Errorf("mask length must be <= 128")
		}
		mask = net.CIDRMask(bits, 128)
	} else {
		parts := strings.Split(addr, ".")
		if len(parts) > 4 {
			return nil, fmt.Errorf("bad network '%s'", id)
		}
		b := make([]byte, 4)
		for i, s := range parts {
			n, err := strconv.ParseUint(s, 10, 8)
			if err != nil {
				return nil, fmt.Errorf("bad network '%s'", id)
			}
			b[i] = byte(n)
		}
		ip = net.IPv4(b[0], b[1], b[2], b[3])
		if p.peek().is("mask") {
			if bits >= 0 {
				return nil, fmt.Errorf("syntax error: both / and mask in '%s'", id)
			}
			p.next()
			m := net.ParseIP(p.next().s)
			if m == nil || m.To4() == nil {
				return nil, fmt.Errorf("bad mask")
			}
			mask = net.IPMask(m.To4())
		} else {
			if bits < 0 {
				bits = 8 * len(parts)
			}
			if bits > 32 {
				return nil, fmt.Errorf("mask length must be <= 32")
			}
			mask = net.CIDRMask(bits, 32)
		}
	}
	if !ip.Mask(mask).Equal(ip) {
		return nil, fmt.Errorf("non-network bits set in \"%s\"", id)
	}
	return p.addr(q, ip, mask)
}

// portNames are well known ports, looked up before the system database
var portNames = map[string]uint32{
	"sip": 5060, "sip-tls": 5061, "sips": 5061, "http": 80, "https": 443, "domain": 53, "dns": 53,
	"ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "ntp": 123, "snmp": 161, "ldap": 389,
	"rtsp": 554, "mgcp": 2427, "diameter": 3868, "stun": 3478, "iax": 4569, "h323": 1720,
	"radius": 1812, "syslog": 514, "bootps": 67, "bootpc": 68, "tftp": 69,
}

func lookupPort(s string) (uint32, error) {
	if n, ok := parseNum(s); ok {
		if n > 65535 {
			return 0, fmt.Errorf("illegal port number %d > 65535", n)
		}
		return n, nil
	}
	if n, ok := portNames[strings.ToLower(s)]; ok {
		return n, nil
	}
	for _, nw := range []string{"udp", "tcp"} {
		if n, err := net.LookupPort(nw, s); err == nil {
			return uint32(n), nil
		}
	}
	return 0, fmt.Errorf("unknown port '%s'", s)
}

func (p *parser) port(q qual, id string) (node, error) {
	lo, hi := uint32(0), uint32(0)
	var err error
	if q.typ == "portrange" {
		i := strings.LastIndexByte(id, '-')
		if i < 0 {
			// one port, as libpcap allows
			id, i = id+"-"+id, len(id)
		}
		if i == 0 {
			return nil, fmt.Errorf("bad port range '%s'", id)
		}
		if lo, err = lookupPort(id[:i]); err != nil {
			return nil, err
		}
		if hi, err = lookupPort(id[i+1:]); err != nil {
			return nil, err
		}
		if lo > hi {
			lo, hi = hi, lo
		}
	} else {
		if lo, err = lookupPort(id); err != nil {
			return nil, err
		}
		hi = lo
	}
	var protos []uint32
	v4, v6 := true, true
	switch q.proto {
	case "":
		protos = []uint32{protoUDP, protoTCP, protoSCTP}
	case "tcp":
		protos = []uint32{protoTCP}
	case "udp":
		protos = []uint32{protoUDP}
	case "sctp":
		protos = []uint32{protoSCTP}
	case "ip":
		protos, v6 = []uint32{protoUDP, protoTCP, protoSCTP}, false
	case "ip6":
		protos, v4 = []uint32{protoUDP, protoTCP, protoSCTP}, false
	default:
		return nil, fmt.Errorf("'%s' modifier applied to %s", q.proto, q.typ)
	}
	nl := p.nl()
	portCmp := func(pre []bpf.Instruction) node {
		if lo == hi {
			return test(pre, bpf.JumpEqual, lo)
		}
		return and(test(pre, bpf.JumpGreaterOrEqual, lo), test(pre, bpf.JumpLessOrEqual, hi))
	}
	var res node = nFalse
	for _, proto := range protos {
		if v4 {
			at := func(off uint32) func() node {
				return func() node {
					return portCmp([]bpf.Instruction{bpf.LoadMemShift{Off: nl}, bpf.LoadIndirect{Off: nl + off, Size: 2}})
				}
			}
			res = or(res, and(p.ipProto(proto), p.ipFirstFrag(), dirNode(q.dir, at(0), at(2))))
		}
	}
	for _, proto := range protos {
		if v6 {
			at := func(off uint32) func() node {
				return func() node {
					return portCmp([]bpf.Instruction{bpf.LoadAbsolute{Off: nl + 40 + off, Size: 2}})
				}
			}
			res = or(res, and(p.linkProto(etIPv6), cmp(nl+6, 1, bpf.JumpEqual, proto), dirNode(q.dir, at(0), at(2))))
		}
	}
	return res, nil
}

var ipProtoNames = map[string]uint32{
	"icmp": protoICMP, "igmp": protoIGMP, "ipip": 4, "tcp": protoTCP, "egp": 8, "pup": 12, "udp": protoUDP,
	"idp": 22, "tp": 29, "ip6": 41, "rsvp": 46, "gre": 47, "esp": 50, "ah": 51, "icmp6": protoICMPv6,
	"eigrp": 88, "ospf": 89, "mtp": 92, "encap": 98, "pim": 103, "comp": 108, "vrrp": 112, "carp": 112,
	"l2tp": 115, "sctp": protoSCTP, "udplite": 136,
}

var etherProtoNames = map[string]uint32{
	"ip": etIPv4, "ip6": etIPv6, "arp": etARP, "rarp": etRARP, "vlan": 0x8100, "mpls": 0x8847,
	"pppoed": 0x8863, "pppoes": 0x8864, "lldp": 0x88cc,
}

// protoNum handles "ip proto N", "ip6 proto N", "proto N", "ether proto N"
func (p *parser) protoNum(q qual, id string) (node, error) {
	names := ipProtoNames
	if q.proto == "ether" {
		names = etherProtoNames
	}
	n, ok := parseNum(id)
	if !ok {
		if n, ok = names[strings.ToLower(id)]; !ok {
			return nil, fmt.Errorf("unknown protocol '%s'", id)
		}
	}
	switch q.proto {
	case "ether":
		if n > 0xffff {
			return nil, fmt.Errorf("ethernet type %d > 65535", n)
		}
		return p.linkProto(n), nil
	case "ip":
		return p.ipProto(n), nil
	case "ip6":
		return p.ip6Proto(n), nil
	case "":
		return or(p.ipProto(n), p.ip6Proto(n)), nil
	}
	return nil, fmt.Errorf("'%s' modifier applied to proto", q.proto)
}

func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
