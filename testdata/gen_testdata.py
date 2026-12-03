#!/usr/bin/env python3
"""Generate synthetic capture files used by the sipgrep tests.

Usage: gen_testdata.py OUTDIR

Creates rtp.pcap, rtp_audio.pcap (gen_testdata.py --audio FILE makes only
that one), tcp.pcap, ws.pcap, vlan.pcap, sll.pcap, esp.pcap and,
when the openssl command is available, tls.pcap + tls.key (SIP over TLS
1.2 with RSA key exchange, so it can be decrypted with the private key),
tls_resume_*.pcap (resumed RSA sessions) and tls12_*/tls13_* captures with
their .keylog files ((EC)DHE and TLS 1.3, decrypted with the key log only;
tls13_dsb.pcapng embeds the key log in a Decryption Secrets Block).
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

    def write_ng(self, path, keylog=b''):
        """pcapng with the TLS key log in a Decryption Secrets Block"""
        def block(typ, body):
            body += b'\0' * (-len(body) % 4)
            return struct.pack('<II', typ, len(body) + 12) + body + struct.pack('<I', len(body) + 12)
        self.pkts.sort(key=lambda p: p[0])
        with open(path, 'wb') as f:
            f.write(block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)))
            f.write(block(1, struct.pack('<HHI', self.link, 0, 65535)))
            if keylog:
                f.write(block(0x0A, struct.pack('<II', 0x544c534b, len(keylog)) + keylog))
            for t, d in self.pkts:
                us = int(round(t * 1e6))
                f.write(block(6, struct.pack('<IIIII', 0, us >> 32, us & 0xffffffff, len(d), len(d)) + d))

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


def lin2ulaw(x):
    """G.711 mu-law encoder (ITU-T G.711)"""
    sign = 0x80 if x < 0 else 0
    x = min(abs(x), 32635) + 0x84
    exp = 7
    while exp > 0 and not x & (0x4000 >> (7 - exp)):
        exp -= 1
    return ~(sign | (exp << 4) | ((x >> (exp + 3)) & 0x0f)) & 0xff


def lin2alaw(x):
    """G.711 A-law encoder (ITU-T G.711)"""
    sign = 0x80 if x >= 0 else 0
    if x < 0:
        x = -x - 1
    x = min(x, 32767)
    if x < 256:
        v = x >> 4
    else:
        exp = 1
        while exp < 7 and x >= (256 << exp):
            exp += 1
        v = (exp << 4) | ((x >> (exp + 3)) & 0x0f)
    return (sign | v) ^ 0x55


def tone(freq, n0, count, enc):
    import math
    return bytes(enc(int(12000 * math.sin(2 * math.pi * freq * (n0 + k) / 8000))) for k in range(count))


def gen_rtp_audio(path):
    """G.711 call for the WAV export: A->B 440 Hz PCMU with a 16 bit
    sequence and 32 bit timestamp wrap, a lost, a reordered and a duplicated
    packet, a RFC 4733 event and a SSRC change; B->A 1 kHz PCMA"""
    c = Capture()
    dialog(c, lambda t, s, d, p: c.udp(t, s, 5060, d, 5060, p))

    def rtp(us, src, sport, dst, dport, seq, ts, ssrc, pt, payload):
        c.udp(T0 + 1.1 + us / 1e6, src, sport, dst, dport,
              struct.pack('!BBHII', 0x80, pt, seq & 0xffff, ts & 0xffffffff, ssrc) + payload)

    sent = []
    for i in range(150):
        us = i * 20000
        if i < 100:
            ssrc, seq, ts = 0xAAAA0001, 65500 + i, 0xFFFFF000 + i * 160
        else:
            ssrc, seq, ts = 0xAAAA0002, i, 12345 + (i - 100) * 160
        if i == 50:
            continue  # lost
        if 120 <= i < 124:  # DTMF '1' instead of audio
            ev = struct.pack('!BBH', 1, 0x0a | (0x80 if i == 123 else 0), (i - 119) * 160)
            sent.append((us, seq, 12345 + 20 * 160, ssrc, 101, ev))
            continue
        pkt = (us, seq, ts, ssrc, 0, tone(440, i * 160, 160, lin2ulaw))
        if i == 60:
            pkt = (61 * 20000 + 1000,) + pkt[1:]  # arrives after 61
        if i == 70:
            sent.append(pkt)  # duplicate
            pkt = (us + 3000,) + pkt[1:]
        if i % 7 == 3:
            pkt = (us + 4000,) + pkt[1:]  # late (jitter)
        sent.append(pkt)
    for us, seq, ts, ssrc, pt, pl in sorted(sent, key=lambda p: p[0]):
        rtp(us, A, 4000, B, 5000, seq, ts, ssrc, pt, pl)
    for i in range(150):
        rtp(i * 20000 + 5000, B, 5000, A, 4000, 3000 + i, 8000 + i * 160, 0xBBBB0001, 8,
            tone(1000, i * 160, 160, lin2alaw))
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


def gen_tls(path, keypath, ciphers='AES128-SHA', options=(1 << 0) | (1 << 19), newkey=True,
            tls13=False, keylog=None, resume=None, pcapng=False):
    """SIP dialog over TLS from 10.0.0.1:40000 to 10.0.0.2:5061.

    keylog: write the client secrets to this file (SSLKEYLOGFILE format);
    with pcapng the secrets are embedded in the file instead.
    resume: 'id' or 'ticket': a first connection from port 40002 creates a
    TLS 1.2 session that the dialog connection resumes."""
    tmp = tempfile.mkdtemp()
    cert = os.path.join(tmp, 'cert.pem')
    if newkey:
        subprocess.run(['openssl', 'genrsa', '-traditional', '-out', keypath, '2048'],
                       check=True, capture_output=True)
    subprocess.run(['openssl', 'req', '-x509', '-new', '-key', keypath, '-out', cert,
                    '-days', '3650', '-subj', '/CN=sipgrep-test'], check=True, capture_output=True)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, keypath)
    if ciphers.startswith('DHE-'):
        dh = os.path.join(tmp, 'dh.pem')
        subprocess.run(['openssl', 'genpkey', '-genparam', '-algorithm', 'DH', '-pkeyopt',
                        'group:ffdhe2048', '-out', dh], check=True, capture_output=True)
        sctx.load_dh_params(dh)
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    klog = keylog
    if pcapng:
        klog = os.path.join(tmp, 'keys.log')
    if klog:
        if os.path.exists(klog):
            os.unlink(klog)
        cctx.keylog_filename = klog
    for ctx in (sctx, cctx):
        if tls13:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        else:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers(ciphers + ':@SECLEVEL=0')
        # options: 1 << 0 disables extended master secret, 1 << 19
        # disables encrypt-then-mac (OpenSSL SSL_OP_NO_* bits)
        ctx.options |= options
        if resume != 'ticket':
            ctx.options |= ssl.OP_NO_TICKET
    c = Capture()

    def connect(cport, t, session=None):
        cin, cout, sin, sout = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
        cli = cctx.wrap_bio(cin, cout, server_side=False, session=session)
        srv = sctx.wrap_bio(sin, sout, server_side=True)
        seq = {A: 1000, B: 5000}
        c.tcp(t - 0.1, A, cport, B, 5061, 999, 0, 0x02)
        c.tcp(t - 0.09, B, 5061, A, cport, 4999, 1000, 0x12)
        c.tcp(t - 0.08, A, cport, B, 5061, 1000, 5000, 0x10)
        tt = [t]

        def flush():
            for bio, s, d, sport, dport, peer in ((cout, A, B, cport, 5061, sin), (sout, B, A, 5061, cport, cin)):
                data = bio.read()
                if data:
                    o = B if s == A else A
                    c.tcp(tt[0], s, sport, d, dport, seq[s], seq[o], 0x18, data)
                    seq[s] += len(data)
                    tt[0] += 0.001
                    peer.write(data)

        for side in (cli, srv) * 10:
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
            flush()
        return cli, srv, tt, flush

    if resume:
        cli, srv, tt, flush = connect(40002, T0 - 2)
        sess = cli.session
        cli, srv, t, flush = connect(40000, T0 - 0.5, session=sess)
        assert cli.session_reused, 'session not resumed'
    else:
        cli, srv, t, flush = connect(40000, T0 - 0.5)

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
    if pcapng:
        with open(klog, 'rb') as f:
            c.write_ng(path, f.read())
    else:
        c.write(path)


def gen_tls_keylog(out):
    """SIP over TLS decrypted with key log files (no private key)"""
    key = os.path.join(out, 'tls_keylog.key')
    first = True
    for name, ciphers in (('ecdhe_gcm', 'ECDHE-RSA-AES128-GCM-SHA256'),
                          ('ecdhe_cbc', 'ECDHE-RSA-AES256-SHA384'),
                          ('ecdhe_chacha', 'ECDHE-RSA-CHACHA20-POLY1305'),
                          ('dhe_gcm', 'DHE-RSA-AES256-GCM-SHA384')):
        gen_tls(os.path.join(out, f'tls12_{name}.pcap'), key, ciphers, 0, newkey=first,
                keylog=os.path.join(out, f'tls12_{name}.keylog'))
        first = False
    # TLS 1.3 cipher suites can only be chosen with the OpenSSL config
    for name, suite in (('aes128', 'TLS_AES_128_GCM_SHA256'), ('aes256', 'TLS_AES_256_GCM_SHA384'),
                        ('chacha', 'TLS_CHACHA20_POLY1305_SHA256')):
        conf = os.path.join(tempfile.mkdtemp(), 'openssl.cnf')
        with open(conf, 'w') as f:
            f.write('openssl_conf = c\n[c]\nssl_conf = s\n[s]\nsystem_default = d\n'
                    f'[d]\nCiphersuites = {suite}\n')
        subprocess.run([sys.executable, __file__, '--tls13', os.path.join(out, f'tls13_{name}.pcap'),
                        key, os.path.join(out, f'tls13_{name}.keylog')],
                       check=True, env=dict(os.environ, OPENSSL_CONF=conf))
    gen_tls(os.path.join(out, 'tls13_dsb.pcapng'), key, tls13=True, pcapng=True, newkey=False)
    os.unlink(key)


def gen_tls_resume(out):
    """TLS 1.2 RSA sessions resumed by session ID and session ticket"""
    key = os.path.join(out, 'tls.key')
    gen_tls(os.path.join(out, 'tls_resume_id.pcap'), key, newkey=False, resume='id')
    gen_tls(os.path.join(out, 'tls_resume_ticket.pcap'), key, newkey=False, resume='ticket')


def main():
    if len(sys.argv) == 5 and sys.argv[1] == '--tls13':
        gen_tls(sys.argv[2], sys.argv[3], newkey=False, tls13=True, keylog=sys.argv[4])
        return
    if len(sys.argv) == 3 and sys.argv[1] == '--audio':
        gen_rtp_audio(sys.argv[2])
        return
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    gen_rtp_audio(os.path.join(out, 'rtp_audio.pcap'))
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
    gen_tls_resume(out)
    gen_tls_keylog(out)


if __name__ == '__main__':
    main()
