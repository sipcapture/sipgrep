#!/usr/bin/env python3
"""Writes sll2.pcap and sll2.pcapng: sll.pcap (Linux cooked v1) with every
frame turned into Linux cooked v2 (LINKTYPE_LINUX_SLL2, 276), what
tcpdump -i any writes since libpcap 1.10."""
import struct

def frames(path):
    d = open(path, 'rb').read()
    assert struct.unpack('<I', d[20:24])[0] == 113
    off = 24
    while off < len(d):
        sec, usec, caplen, wire = struct.unpack('<IIII', d[off:off + 16])
        yield sec, usec, wire, d[off + 16:off + 16 + caplen]
        off += 16 + caplen

def sll2(f):
    pkttype, hatype, alen = struct.unpack('>HHH', f[:6])
    proto = f[14:16]
    return proto + b'\0\0' + struct.pack('>IHBB', 1, hatype, pkttype, alen) + f[6:14] + f[16:]

out = [(s, u, w + 4, sll2(f)) for s, u, w, f in frames('sll.pcap')]

with open('sll2.pcap', 'wb') as o:
    o.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 276))
    for s, u, w, f in out:
        o.write(struct.pack('<IIII', s, u, len(f), w) + f)

def block(typ, body):
    body += b'\0' * (-len(body) % 4)
    n = 12 + len(body)
    return struct.pack('<II', typ, n) + body + struct.pack('<I', n)

with open('sll2.pcapng', 'wb') as o:
    o.write(block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)))
    o.write(block(1, struct.pack('<HHI', 276, 0, 65535)))
    for s, u, w, f in out:
        ts = s * 1000000 + u
        o.write(block(6, struct.pack('<IIIII', 0, ts >> 32, ts & 0xffffffff, len(f), w) + f))
