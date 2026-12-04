# sipgrep 3.0: Go port of sngrep

sipgrep 3.0 is a rewrite in Go of [sngrep](https://github.com/irontec/sngrep)
1.10.0 by Ivan Alonso (Kaian) and Irontec S.L., with all its features. The
original C code is GPLv3, so this port is GPLv3 too and keeps the credits of
the original authors (see `NOTICE`).

The 3.0 command line, configuration settings, key bindings and screens follow
sngrep, not the sipgrep 2.x (ngrep based) tool.

This file lists what has been ported, how it was checked and where the port
behaves differently on purpose.

## Feature status

| Area | sngrep source | Go package | Status |
|------|---------------|------------|--------|
| Command line options (`-hVdIOBcrmePlivNqDfFTRtHLEk`), match expression, BPF filter | `main.c` | `cmd/sipgrep` | done |
| Settings, `sngreprc`/`sipgreprc` files, aliases, key bindings | `setting.c`, `option.c`, `keybinding.c` | `internal/setting`, `internal/keys` | done |
| Live capture (libpcap), several devices, BPF | `capture.c` | `internal/capture` | done (AF_PACKET on Linux, /dev/bpf on macOS/BSD, Go filter compiler; libpcap with -tags libpcap) |
| Offline pcap / pcapng / gzip / stdin input, several files | `capture.c` | `internal/capture` | done (pure Go) |
| Output pcap (`-O`), SIGUSR1 reopen for log rotation | `capture.c` | `internal/capture` | done |
| Link types: Ethernet, VLAN, Linux cooked v1/v2, loopback, raw IP, PPP, 802.11, IPoIB, NFLOG, ... | `capture.c` | `internal/capture` | done |
| IPv4/IPv6 fragment reassembly, IP-in-IP tunnels | `capture.c` | `internal/capture` | done |
| TCP reassembly, several SIP messages per segment | `capture.c` | `internal/capture` | done |
| SIP over WebSocket (WS/WSS) | `capture.c` | `internal/capture` | done |
| SIP inside IPsec ESP with NULL encryption (`-P`) | `capture.c` | `internal/capture` | done |
| TLS decryption with RSA private key (`-k`) | `capture_openssl.c`, `capture_gnutls.c` | `internal/capture` | done (pure Go, no OpenSSL) |
| TLS decryption with a key log (`--keylog`, SSLKEYLOGFILE, pcapng secrets) | (new) | `internal/capture/tls_keylog.go` | done: TLS 1.0-1.3, (EC)DHE, ChaCha20 |
| HEP/EEP v2 and v3 send (`-H`) and listen (`-L`, UDP and TCP) | `capture_eep.c` | `internal/capture` | done |
| SIP parsing, dialogs, call states, X-Call-ID, retransmissions | `sip.c`, `sip_call.c`, `sip_msg.c` | `internal/sip` | done |
| SDP and RTP/RTCP streams, RTP stats, RFC4733 telephone events | `sip.c`, `media.c`, `rtp.c` | `internal/sip` | done |
| Display filters, call state filters | `filter.c` | `internal/sip` | done |
| Dialog limit and rotation (`-l`, `-R`) | `sip.c` | `internal/sip` | done |
| Media inspector (`-m`, F6) and RTPengine NG client | `media_inspector.c`, `rtpengine.c` | `internal/media` | done |
| Text dump (`-T`) | `capture.c` | `internal/sip` | done |
| Call list, call flow, raw, message diff | `curses/ui_*.c` | `internal/ui` | done |
| Filter, save (pcap, pcap+RTP, txt, csv), column selection, settings, stats, media dashboard | `curses/ui_*.c` | `internal/ui` | done |
| Mouse support, help windows, color themes, syntax highlighting | `curses/*.c` | `internal/ui` | done |

The terminal interface uses [tcell](https://github.com/gdamore/tcell) instead
of ncurses. Windows, panels and forms are small Go types in
`internal/ui/curses.go` and `internal/ui/form.go` that mimic the ncurses calls
used by sngrep, so each panel stays close to its C version.

## Capture modes (`cli` / `sn`)

sipgrep 3.0 keeps the classic grep-like behaviour of the old C sipgrep 2.x
(ngrep based) tool as a subcommand, so both tools live in one binary:

| Command | Behaviour | Options |
|---------|-----------|---------|
| `sipgrep sn <options>` | sngrep-compatible interface and headless capture (the 3.0 default) | sngrep options (`main.c`) |
| `sipgrep cli <options>` | classic headless, line-oriented SIP grep | sipgrep 2.x options |
| `sipgrep <options>` | same as `sn`, so existing 3.0 invocations keep working | sngrep options |

The `cli` mode is a Go reimplementation of `src/sipgrep.c` (on the `2.x` branch) in
`internal/cli`, built on the 3.0 capture, reassembly, HEP and pcap pipeline
(via `capture.SetPacketHandler`) rather than wrapping the C code. It supports
the regex match expression with `-i`/`-v`/`-w`/`-M`, the `-f`/`-t`/`-c`
From/To/Contact header filters, colourised per-line output (`-C` to disable),
dialog following and the `-G` CDR report (`-g`, `-m`), the `-z` statistics
CSV, `-A`/`-n`/`-S`/`-T`, `-I`/`-O`/`-P`/`-F`, HEP duplication (`-H`), the
`-q` auto-stop and `-Q` pcap split conditions, and the `-D` offline replay.

Deliberate differences from sipgrep 2.x in `cli` mode:

- Friendly-scanner defence: `-J` and `-j` are ported. When a host probes the
  local machine with the SipVicious User-Agent (`friendly-scanner`, or the one
  given with `-j`), sipgrep replies to that source with the SipVicious stop
  message — a well-formed `200 OK` carrying the sentinel From tag SipVicious
  recognises as a request to stop scanning that host (not an exploit). It is
  only ever sent in reply to a host that is actively scanning you. The `-K`
  option (mass-send that message to an arbitrary IP/port range) is a proactive
  sender rather than a reactive defence and is **not** ported; it prints a
  notice and is ignored.
- Reassembly is always on; `-a` (disable reassembly) is accepted but ignored.
- `-R` (do not drop privileges) is a no-op: the Go build never drops
  privileges.
- `-m` (disable dialog matching) still applies the regex match per message,
  so the match expression is honoured (the C tool printed every message).
- Regex matching uses Go's RE2 (`regexp`), not PCRE2, so backreferences and
  other PCRE-only constructs are unavailable; the `-w` word match and the
  header filters were rewritten for RE2.
- New in 3.0: `--output ndjson|json` (`--json` for short) prints the
  messages, `-G` dialog CDRs and `-z` statistics as structured JSON records
  instead of text (see README). The text output is unchanged and the default.

## How it was checked

- **Text dumps**: `sipgrep -N -q -I file -T out.txt` gives byte-identical
  output to sngrep 1.10.0 for the sngrep test captures (`aaa`, `ipip`,
  `ipv6frag`) and for synthetic captures with RTP, Linux cooked, WebSocket
  and ESP, plus match expressions, `-c`, `-v -i`, BPF
  filters and `-l`. These are the golden files in `testdata/golden` used by
  `go test ./cmd/sipgrep`. `testdata/gen_testdata.py` creates the synthetic
  captures. Golden files of captures sngrep can't read correctly (QinQ VLAN,
  pipelined TCP messages, TLS) were checked by hand against the plain text
  dialog.
- **Screens**: the interface was compared with sngrep in tmux, sending the
  same keys to both programs and diffing the captured screens (call list,
  sort menu, call flow with SDP modes, compressed and RTP views, raw, diff,
  filters, save, columns, settings, stats, help, media inspector). They match
  except for the bug fixes listed below. `internal/ui/ui_test.go` drives all
  the panels with a simulated terminal.
- **HEP**: unit tests for v2/v3 encode and decode (IPv4, IPv6, passwords) and
  an end to end run (`-I file -H udp:...` into `-L udp:...`) that gives the
  same text dump as reading the file.
- **Live capture**: checked on the loopback device with a BPF filter.
- **TLS**: four captures created with OpenSSL (AES128-SHA, AES256-SHA256 with
  extended master secret and encrypt-then-mac, AES256-GCM-SHA384,
  AES128-GCM-SHA256) are fully decrypted. sngrep 1.10.0 decrypts none of
  them (see below).
  Key log captures (ECDHE AES-GCM, AES-CBC-SHA384 and ChaCha20, DHE
  AES-GCM, the three TLS 1.3 suites and a pcapng with a Decryption Secrets
  Block) and resumed RSA sessions (session ID and ticket) are decrypted too.
- `go test -race ./...` and `go vet`.

## Differences from sngrep 1.10.0

Bug fixes and improvements:

- **TLS**: handshake records with several messages (what OpenSSL sends) are
  parsed, encryption is tracked per direction, application data split across
  records is concatenated, and AES-CBC-SHA256 (0x3C, 0x3D) and
  AES128-GCM-SHA256 (0x9C) ciphers, the extended master secret (RFC 7627)
  and encrypt-then-mac (RFC 7366) are supported. TLS 1.3 and (EC)DHE key
  exchanges can't be decrypted with a private key, but can with a key log
  (`--keylog file` or `capture.keylog` in the configuration, NSS
  SSLKEYLOGFILE format, read again as the application appends to it, and
  it may not exist yet when sipgrep starts; key
  logs embedded in pcapng files are used too). Resumed sessions (session ID
  and session ticket) reuse the keys of the connection that created them,
  TLS records split across TCP segments are joined, and connections whose
  TCP handshake was not captured are decrypted when the TLS handshake was.
- **RTCP**: report blocks of sender reports are read at the right offset
  (sngrep reads them 4 bytes late because of C struct padding, showing the
  highest sequence as cumulative lost and so on).
- **VLAN**: QinQ (802.1ad, double tagged) frames are decoded.
- **IP**: IPv6 inside IPv4 tunnels, and IPv4 packets with a zero total length
  (TCP segmentation offload captures).
- **WebSocket**: frames shorter than 126 bytes are decoded when the frame
  header is consistent (sngrep only decodes extended length frames).
- **HEP**: the capture id of HEPv3 is 32 bits, the authentication key chunk
  is only sent when a password is set, and IPv6 HEP packets are saved with
  IPv6 headers.
- **pcapng**: files with several interfaces of different link types.
- **TCP**: when a segment holds several complete SIP messages, all of them
  are parsed at once. sngrep keeps the rest in the reassembly buffer until
  the next segment of the flow arrives, so those messages get a wrong time
  and the last one of a connection is never shown.
- The pending TCP reassembly list is capped, so a flood of partial messages
  can't use unbounded memory.
- **Message diff**: no character is lost when a line wraps.
- **Filter dialog**: unchecking all methods removes the method filter.
- **Settings dialog**: "Save" keeps the other `set` lines of the user
  configuration file (sngrep drops all of them except column settings).
- **Column selection**: custom column widths are kept when columns are
  changed or saved.
- **Save dialog**: on an error the dialog stays open so the name or path can
  be fixed; CSV export always escapes values starting with `= + - @`.
- **Call flow**: RFC4733 event arrows are filtered with their stream state.
- **Call flow display**: in-dialog INVITEs are labeled RE-INVITE
  (`cf.reinvite`, sngrep #180); Left/Right scroll the columns horizontally
  when they don't fit, keeping the times visible, and moving to a message
  brings its columns into view (#210); UTF-8 text, wide characters
  included, is shown instead of dots in the preview, raw and diff panels
  (`cr.utf8`, #211); `cf.mergealias` puts all the addresses sharing an
  alias in one column, ports kept apart (#182, #504); with merged columns
  (`cf.splitcallid`, key `s`) the ports are drawn on the arrows (#244);
  SIP over TCP/TLS/WS retransmissions are hidden (`cf.hidetcpretrans`,
  #102).
- The interface leaves the terminal in a clean state on SIGTERM and SIGHUP.
- **Live capture**: the `any` device (the default) is opened without
  promiscuous mode; libpcap only warns that `any` can't be promiscuous,
  but gopacket fails on any warning. `-B` values of 2048 MB and more are
  capped instead of overflowing. When the kernel can't allocate the
  capture buffer ("Cannot allocate memory", sngrep #426) the device is
  opened again with half the buffer, down to 128 KB, with a warning.
- **Big segments**: frames and reassembled TCP payloads up to the snaplen
  are handled, and the 64 KB SIP size limit applies to each message, so
  GRO/loopback segments with many messages and SIP messages over 10 KB are
  parsed (sngrep drops anything over 20 KB per frame and 10 KB per
  segment).
- **Several `-I` files** are read in time order by one reader (sngrep
  reads them in parallel, mixing and losing messages).
- **BPF filters** also accept non-first IP fragments, so `port 5060` does
  not break reassembly.
- **SIP parsing**: bare LF line endings and whitespace before the header
  colon are accepted; all X-Call-ID headers relate a call.
- **Saving TLS** (`-O`, F2): decrypted messages are written as plain TCP,
  so the file can be read again.
- `-L` can be combined with `-I`; `${NAME}` in configuration values is
  replaced by the environment variable; the settings dialog has the call
  list PgUp/PgDown step; `-V` shows the git revision of `go build`.
- **TERM**: vt100/vt220 style, empty and unknown terminal types use xterm.
- Configuration: `$SIPGREPRC`, `~/.sipgreprc` and `/etc/sipgreprc` are read,
  falling back to the sngrep names (`$SNGREPRC`, `~/.sngreprc`,
  `/etc/sngreprc`) so existing configurations keep working.

Open sngrep pull requests (checked 2026-12-02), all covered in 3.0:

- #596 gzip pcap through funopen: Go reads `.pcap.gz` natively on every OS.
- #564 several VLAN tags (QinQ): any number of 802.1Q/802.1ad tags is
  skipped (`testdata/vlan.pcap`).
- #539 environment variables in the config: `${NAME}` is expanded in every
  `set` and `alias` value, not only `savepath`
  (`internal/setting/options_test.go`).
- #133 RTP streams from SDP: a media-level `c=` and `a=rtcp:` apply to the
  stream of their `m=` line; retransmissions don't create streams.
- #130 RTP arrow direction: arrows go from the real source to the real
  destination of the stream.
- #97 h/l in confirmation dialogs: dialogs use the key bindings, where
  h/l are left/right.
- #90 README year: not applicable.

Features requested in sngrep issues:

- **Header columns** (#167): `hdr:Name` shows any SIP header in the call
  list (`set cl.column8 hdr:X-Tenant`, or F10 then Tab in the column
  selection); `cl.headers` lists headers offered in the column selection.
- **STIR/SHAKEN** (#463): the Identity header (PASSporT JWT) is decoded;
  `attest`, `idorig` and `iddest` columns. The signature is not verified.
- **Transactions limit** (#429): `sip.maxtransactions` keeps the first
  transaction of a dialog and the newest N-1.
- **RTP through NAT/DMZ** (#115): `rtp.portmatch on` matches RTP, RTCP and
  T.38 to the SDP by port when the addresses don't match.
- **No RTP parsing** (#486): `--no-rtp` / `rtp.parse off`.
- **RTCP summary** (#285, #412): the stream preview shows SR/RR/XR counts,
  last/max/mean fraction lost, jitter in ms and the round trip time from
  LSR/DLSR as seen at the capture point.
- **T.38 fax** (#320): `m=image udptl t38` media and UDPTL streams are shown
  in the call flow as `T38`.
- The call flow no longer hangs when two RTP streams start at the same time.
- **SIP over SCTP** (#510): DATA and I-DATA chunks, several messages bundled
  in one packet and messages fragmented over several packets. The call
  list and raw view show the transport as `SCTP`.
- **GRE and ERSPAN** (#245): SIP and RTP inside GRE (with key, checksum or
  sequence), gretap (transparent Ethernet bridging) and ERSPAN type I, II
  and III mirrors are decapsulated. A BPF filter applies to the outer
  packet, so use `proto gre` (or no filter) for mirrored traffic.
- **RTP over TCP** (#490): RFC 4571 framed RTP/RTCP on TCP connections of
  streams announced with `TCP/RTP/AVP` in SDP, also when a frame is split
  over segments or a segment holds several frames.
- **SRTP with SDES keys** (#439): `a=crypto` keys of the SDP (plain SIP,
  or SIP over TLS decrypted with `--keylog` or the server key) decrypt
  SRTP and SRTCP: AES_CM_128/192/256 with HMAC_SHA1_80/32 and
  AEAD_AES_128/256_GCM. The key of each stream is found by its
  authentication tag. DTMF (RFC 4733) and RTCP reports are read from the
  decrypted packets, streams are shown as SRTP/SRTCP, and saved files
  (`-r` with `-O`, F2 with RTP) hold the decrypted RTP as plain UDP.
  Checked with the libsrtp and RFC 7714 test vectors. DTLS-SRTP keys are
  not in the SDP and can't be used.
- **Upload command** (#166): `capture.uploadcmd` runs a shell command
  on each file saved with F2 (the result is shown in the save dialog) and
  on each rotated `-O` file, in the background (the next rotation and
  exit wait for it). `%f` is the quoted file path. CloudShark or any other
  service is reached with curl, scp and the like.
- **Custom colors** (#435): `theme.fg`, `theme.bg`, `theme.barfg`,
  `theme.accent` and `theme.bar` in the configuration replace colors of
  the selected theme with palette numbers, names or `#rrggbb` (see
  `config/sipgreprc`).
- **HEP from several agents** (#428): with `capture.dedup on` (default) the
  same packet received in HEP from several capture agents within 200 ms
  is kept once (same addresses, ports, protocol and payload); SIP
  retransmissions are 500 ms or more apart and are kept. Packets are
  remembered for 5 s after they arrive, so an agent that lags behind
  another (or pcap files replayed with `-H` at full speed) is handled.
- **`-O` rotation by size** (#465): `--output-size 100M` (`capture.outsize`)
  renames the file to `out.1.pcap` (older ones shift to `out.2.pcap`...)
  when it reaches the size and starts a new one; `--output-files N`
  (`capture.outfiles`) keeps only the newest N rotated files.
- **Text dump in time order** (#408): `--text-sort` writes the `-T` messages
  of all dialogs sorted by capture time instead of grouped by dialog.
- A frame that carries several messages (SCTP bundling, RTP over TCP) is
  written once to `-O` files.
- **Prometheus metrics** (new in sipgrep 3.0, not in sngrep): `--metrics
  [host:]port` (`metrics.listen`) serves capture, HEP, SIP, dialog/call and
  RTP counters at `/metrics` (`internal/metrics`, README "Prometheus
  metrics"). Also in `sipgrep cli`, where HEP packets received with `-L`
  now go through the grep mode like captured ones (they went to the sngrep
  storage before and were not printed).

Known differences and limitations:

- Live capture doesn't use libpcap by default: AF_PACKET (TPACKET_V3) on
  Linux and /dev/bpf on macOS and the BSDs, with its own tcpdump filter
  compiler (`internal/pcapfilter`), which covers host/net/port/portrange/
  proto, vlan, less/greater and packet data arithmetic but not gateway,
  broadcast, multicast, mpls, pppoe, geneve, vxlan and the wlan/fddi/tr
  qualifiers. `-tags libpcap` (with cgo) uses libpcap instead, and is the
  default on Solaris and illumos; without cgo they read capture files and
  HEP only. Windows amd64/386 capture with Npcap without cgo: gopacket
  loads wpcap.dll at run time, `any` merges the adapters (live_any.go) and
  devices can be named by their Windows name or IP (live_pcap_windows.go).
  `scripts/build-static.sh` builds a minimal libpcap from source and links a
  fully static binary with libpcap.
- Box drawing uses Unicode characters, so it looks the same on every
  terminal.
