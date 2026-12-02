#!/usr/bin/env python3
"""Generate synthetic capture files used by the sipgrep tests.

Usage: gen_testdata.py OUTDIR

Creates rtp.pcap, tcp.pcap, ws.pcap, vlan.pcap, sll.pcap, esp.pcap and,
when the openssl command is available, tls.pcap + tls.key (SIP over TLS
1.2 with RSA key exchange, so it can be decrypted with the private key).
"""
import os
import ssl
import struct
import subprocess
import sys
import tempfile

T0 = 1700000000.0
A, B = '10.0.0.1', '10.0.0.2'


def csum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


def ip4(a):
    return bytes(int(x) for x in a.split('.'))


class Capture:
    def __init__(self, link=1):
        self.link = link
        self.pkts = []
        self.ipid = 1

    def l2(self, ethertype, data, tags=()):
        if self.link == 113:  # Linux cooked capture
            return struct.pack('!HHH8sH', 0, 1, 6, b'\x00\x11\x22\x33\x44\x55\0\0', ethertype) + data
        hdr = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb'
        for tpid, vid in tags:
            hdr += struct.pack('!HH', tpid, vid)
        return hdr + struct.pack('!H', ethertype) + data

    def ipv4(self, t, src, dst, proto, payload, tags=()):
        h = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), self.ipid, 0, 64,
                        proto, 0, ip4(src), ip4(dst))
        self.ipid += 1
        h = h[:10] + struct.pack('!H', csum(h)) + h[12:]
        self.pkts.append((t, self.l2(0x0800, h + payload, tags)))

    def udp(self, t, src, sport, dst, dport, payload, tags=()):
        u = struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload
        self.ipv4(t, src, dst, 17, u, tags)

    def tcp(self, t, src, sport, dst, dport, seq, ack, flags, payload=b''):
        h = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
        self.ipv4(t, src, dst, 6, h + payload)

    def write(self, path):
        self.pkts.sort(key=lambda p: p[0])
        with open(path, 'wb') as f:
            f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, self.link))
            for t, d in self.pkts:
                us = int(round((t - int(t)) * 1e6))
                f.write(struct.pack('<IIII', int(t), us, len(d), len(d)))
                f.write(d)


def sipmsg(src, first, cseq, body='', totag='', ctype=True, transport='UDP', callid='abc123@10.0.0.1'):
    extra = 'Content-Type: application/sdp\r\n' if body and ctype else ''
    return (f"{first}\r\nVia: SIP/2.0/{transport} {src}:5060;branch=z9hG4bK{cseq.split()[0]}{len(first)}\r\n"
            f"From: <sip:alice@{A}>;tag=111\r\nTo: <sip:bob@{B}>{totag}\r\nCall-ID: {callid}\r\n"
            f"CSeq: {cseq}\r\nContact: <sip:x@{src}:5060>\r\n{extra}"
            f"Content-Length: {len(body)}\r\n\r\n{body}").encode()


def sdp(addr, port):
    return (f"v=0\r\no=- 1 1 IN IP4 {addr}\r\ns=-\r\nc=IN IP4 {addr}\r\nt=0 0\r\n"
            f"m=audio {port} RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\n"
            f"a=rtpmap:101 telephone-event/8000\r\n")


def dialog(c, send, tags=()):
    """A complete INVITE dialog; send(t, src, dst, payload)"""
    send(T0, A, B, sipmsg(A, f"INVITE sip:bob@{B} SIP/2.0", '1 INVITE', sdp(A, 4000)))
    send(T0 + 0.01, B, A, sipmsg(B, "SIP/2.0 100 Trying", '1 INVITE'))
    send(T0 + 0.5, B, A, sipmsg(B, "SIP/2.0 180 Ringing", '1 INVITE', totag=';tag=222'))
    send(T0 + 1.0, B, A, sipmsg(B, "SIP/2.0 200 OK", '1 INVITE', sdp(B, 5000), totag=';tag=222'))
    send(T0 + 1.01, A, B, sipmsg(A, f"ACK sip:bob@{B} SIP/2.0", '1 ACK', totag=';tag=222'))
    send(T0 + 5.0, A, B, sipmsg(A, f"BYE sip:bob@{B} SIP/2.0", '2 BYE', totag=';tag=222'))
    send(T0 + 5.05, B, A, sipmsg(B, "SIP/2.0 200 OK", '2 BYE', totag=';tag=222'))


def gen_rtp(path):
    c = Capture()
    dialog(c, lambda t, s, d, p: c.udp(t, s, 5060, d, 5060, p))

    def rtp(t, src, sport, dst, dport, seq, ts, ssrc, pt=0, payload=b'\xff' * 160, marker=0):
        c.udp(t, src, sport, dst, dport,
              struct.pack('!BBHII', 0x80, (marker << 7) | pt, seq, ts, ssrc) + payload)

    for i in range(150):
        t = T0 + 1.1 + i * 0.02
        if i not in (40, 41, 77):  # three lost packets A -> B
            rtp(t, A, 4000, B, 5000, 1000 + i, i * 160, 0x11111111)
        rtp(t + 0.005, B, 5000, A, 4000, 2000 + i, i * 160, 0x22222222)
    # RFC4733 DTMF '5'
    for k, (dur, end) in enumerate([(160, 0), (320, 0), (480, 1), (480, 1)]):
        ev = struct.pack('!BBH', 5, (0x80 if end else 0) | 10, dur)
        rtp(T0 + 4.2 + k * 0.02, A, 4000, B, 5000, 1150 + k, 150 * 160, 0x11111111,
            pt=101, payload=ev, marker=1 if k == 0 else 0)
    # RTCP sender report from B with a report block about A's stream
    body = struct.pack('!I', 0x22222222) + struct.pack('!IIIII', 0, 0, 0, 150, 24000)
    body += struct.pack('!IBBHIIII', 0x11111111, 5, 0, 3, 1149, 12, 0, 0)
    c.udp(T0 + 4.5, B, 5001, A, 4001, struct.pack('!BBH', 0x81, 200, (len(body) + 4) // 4 - 1) + body)
    c.write(path)


def gen_tcp(path):
    c = Capture()
    seq = {A: 1000, B: 5000}
    c.tcp(T0 - 0.2, A, 40000, B, 5060, 999, 0, 0x02)
    c.tcp(T0 - 0.19, B, 5060, A, 40000, 4999, 1000, 0x12)
    c.tcp(T0 - 0.18, A, 40000, B, 5060, 1000, 5000, 0x10)
    msgs = []
    dialog(c, lambda t, s, d, p: msgs.append((t, s, d, p)))
    for n, (t, s, d, p) in enumerate(msgs):
        p = p.replace(b'SIP/2.0/UDP', b'SIP/2.0/TCP')
        sport, dport = (40000, 5060) if s == A else (5060, 40000)
        o = B if s == A else A
        if n == 0:
            # INVITE split in three segments
            for k, part in enumerate((p[:100], p[100:300], p[300:])):
                c.tcp(t + k * 0.001, s, sport, d, dport, seq[s], seq[o], 0x18, part)
                seq[s] += len(part)
        elif n == 1:
            # 100 Trying and 180 Ringing in the same segment
            nxt = msgs[2][3]
            c.tcp(t, s, sport, d, dport, seq[s], seq[o], 0x18, p + nxt)
            seq[s] += len(p) + len(nxt)
        elif n == 2:
            continue
        else:
            c.tcp(t, s, sport, d, dport, seq[s], seq[o], 0x18, p)
            seq[s] += len(p)
    c.write(path)


def ws_frame(payload, mask=None):
    hdr = bytes([0x81])
    n = len(payload)
    mbit = 0x80 if mask else 0
    if n < 126:
        hdr += bytes([mbit | n])
    else:
        hdr += bytes([mbit | 126]) + struct.pack('!H', n)
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        hdr += mask
    return hdr + payload


def gen_ws(path):
    c = Capture()
    seq = {A: 1000, B: 5000}
    up = (b"GET / HTTP/1.1\r\nHost: b\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: sip\r\n"
          b"Sec-WebSocket-Version: 13\r\n\r\n")
    resp = (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: sip\r\n\r\n")
    c.tcp(T0 - 0.1, A, 40000, B, 8080, seq[A], seq[B], 0x18, up)
    seq[A] += len(up)
    c.tcp(T0 - 0.09, B, 8080, A, 40000, seq[B], seq[A], 0x18, resp)
    seq[B] += len(resp)

    def send(t, s, d, p):
        p = p.replace(b'SIP/2.0/UDP', b'SIP/2.0/WS')
        o = B if s == A else A
        f = ws_frame(p, b'\x01\x02\x03\x04' if s == A else None)
        sport, dport = (40000, 8080) if s == A else (8080, 40000)
        c.tcp(t, s, sport, d, dport, seq[s], seq[o], 0x18, f)
        seq[s] += len(f)
    dialog(c, send)
    c.write(path)


def gen_vlan(path):
    c = Capture()
    tags = [(), ((0x8100, 100),), ((0x88a8, 10), (0x8100, 20))]
    n = [0]

    def send(t, s, d, p):
        c.udp(t, s, 5060, d, 5060, p, tags[n[0] % 3])
        n[0] += 1
    dialog(c, send)
    c.write(path)


def gen_sll(path):
    c = Capture(link=113)
    dialog(c, lambda t, s, d, p: c.udp(t, s, 5060, d, 5060, p))
    c.write(path)


def gen_esp(path):
    c = Capture()
    seqn = [1]

    def send(t, s, d, p):
        u = struct.pack('!HHHH', 5060, 5060, 8 + len(p), 0) + p
        pad = (2 - (len(u) + 2) % 4) % 4
        esp = struct.pack('!II', 0x1234, seqn[0]) + u + bytes(range(1, pad + 1)) + bytes([pad, 17])
        esp += b'\xaa' * 12  # ICV (HMAC-SHA1-96)
        seqn[0] += 1
        c.ipv4(t, s, d, 50, esp)
    dialog(c, send)
    c.write(path)


def gen_tls(path, keypath, ciphers='AES128-SHA', options=(1 << 0) | (1 << 19), newkey=True):
    tmp = tempfile.mkdtemp()
    cert = os.path.join(tmp, 'cert.pem')
    if newkey:
        subprocess.run(['openssl', 'genrsa', '-traditional', '-out', keypath, '2048'],
                       check=True, capture_output=True)
    subprocess.run(['openssl', 'req', '-x509', '-new', '-key', keypath, '-out', cert,
                    '-days', '3650', '-subj', '/CN=sipgrep-test'], check=True, capture_output=True)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, keypath)
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    for ctx in (sctx, cctx):
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(ciphers + ':@SECLEVEL=0')
        # options: 1 << 0 disables extended master secret, 1 << 19
        # disables encrypt-then-mac (OpenSSL SSL_OP_NO_* bits)
        ctx.options |= options | ssl.OP_NO_TICKET
    cin, cout, sin, sout = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    cli = cctx.wrap_bio(cin, cout, server_side=False)
    srv = sctx.wrap_bio(sin, sout, server_side=True)
    c = Capture()
    seq = {A: 1000, B: 5000}
    t = [T0 - 0.5]
    c.tcp(T0 - 0.6, A, 40000, B, 5061, 999, 0, 0x02)
    c.tcp(T0 - 0.59, B, 5061, A, 40000, 4999, 1000, 0x12)
    c.tcp(T0 - 0.58, A, 40000, B, 5061, 1000, 5000, 0x10)

    def flush():
        moved = False
        for bio, s, d, sport, dport, peer in ((cout, A, B, 40000, 5061, sin), (sout, B, A, 5061, 40000, cin)):
            data = bio.read()
            if data:
                o = B if s == A else A
                c.tcp(t[0], s, sport, d, dport, seq[s], seq[o], 0x18, data)
                seq[s] += len(data)
                t[0] += 0.001
                peer.write(data)
                moved = True
        return moved

    for side in (cli, srv) * 10:
        try:
            side.do_handshake()
        except ssl.SSLWantReadError:
            pass
        flush()

    def send(tt, s, d, p):
        t[0] = tt
        p = p.replace(b'SIP/2.0/UDP', b'SIP/2.0/TLS')
        (cli if s == A else srv).write(p)
        flush()
        try:
            (srv if s == A else cli).read(65535)
        except ssl.SSLWantReadError:
            pass
    dialog(c, send)
    c.write(path)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    gen_rtp(os.path.join(out, 'rtp.pcap'))
    gen_tcp(os.path.join(out, 'tcp.pcap'))
    gen_ws(os.path.join(out, 'ws.pcap'))
    gen_vlan(os.path.join(out, 'vlan.pcap'))
    gen_sll(os.path.join(out, 'sll.pcap'))
    gen_esp(os.path.join(out, 'esp.pcap'))
    key = os.path.join(out, 'tls.key')
    gen_tls(os.path.join(out, 'tls.pcap'), key)
    # OpenSSL defaults: extended master secret and encrypt-then-mac
    gen_tls(os.path.join(out, 'tls_ems_etm.pcap'), key, 'AES256-SHA256', 0, newkey=False)
    gen_tls(os.path.join(out, 'tls_gcm.pcap'), key, 'AES256-GCM-SHA384', 0, newkey=False)
    gen_tls(os.path.join(out, 'tls_gcm128.pcap'), key, 'AES128-GCM-SHA256', 0, newkey=False)


if __name__ == '__main__':
    main()
