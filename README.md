# sipgrep 3.0

sipgrep is a terminal tool to capture, display and troubleshoot SIP signaling
over IP networks.

Version 3.0 is a **fusion of two tools, rewritten in Go as one**: the classic
grep-like **sipgrep** and **[sngrep](https://github.com/irontec/sngrep)**.
These two SIP tools, with a shared ancestry, are reunited here as equals in a
single static binary — neither bolted onto the other. You pick the face you
want with a subcommand:

- `sipgrep cli <options>` — the classic headless, line-oriented SIP **grep**:
  regex match expressions, From/To/Contact filters, colourised output,
  dialog/CDR reports, statistics and HEP duplication.
- `sipgrep sn <options>` — the full interactive **sngrep** experience by Ivan
  Alonso (Kaian) and Irontec S.L.: call list, call flow diagrams, raw
  messages, message diff, filters, RTP stream analysis, HEP/EEP, TLS
  decryption and pcap export.

Both lineages are first-class: everything sngrep does and everything the old
sipgrep did lives in the same 3.0 binary — you just choose the mode. When no
subcommand is given, the mode comes from the `mode` setting in the config
file (`set mode sn` or `set mode cli`); it defaults to `sn`, so out of the
box plain `sipgrep ...` opens the sngrep interface and existing 3.0 commands
keep working unchanged. An explicit `sipgrep sn ...` or `sipgrep cli ...`
always overrides the setting. The whole
thing builds to a single static binary with no ncurses or OpenSSL dependency.
See [PORTING.md](PORTING.md) for what was ported, how it was tested and the
differences from both sngrep and sipgrep 2.x.

The original ngrep based sipgrep 2.x C sources are still available on the
[`master`](https://github.com/sipcapture/sipgrep/tree/master) branch.

## How we got here (or: the circle is complete)

Once upon a time there was sipgrep. sipgrep inspired
[sngrep](https://github.com/irontec/sngrep), and sngrep grew up to be the SIP
tool everybody keeps open in a terminal. Now the two are rewritten in Go and
fused into a single tool, as equals: sipgrep's grep and sngrep's live
interface, side by side in one binary. The circle is complete, the two tools
are reunited, and the snake has politely bitten its own tail.

Why? sngrep is so loved that its issue tracker has turned into a small ocean,
and its author, Ivan Alonso (Kaian), was swimming in it mostly alone. This
port is our way of throwing him a lifebuoy and taking some of that load off
his shoulders, not of taking anything away from him.

A huge thank you to Kaian for years of brilliant work on sngrep. Every call
flow arrow in here was drawn by him first.

How it started: during the Kamailio Dev Meeting someone said, as a joke,
that it would be nice to rewrite sngrep in Go. Nobody told us it was a joke,
so it was done the same evening.

## Build

Go 1.26 or later is needed.

```
# default: static binary without cgo and libpcap; live capture with
# AF_PACKET on Linux, /dev/bpf on macOS, FreeBSD, OpenBSD, NetBSD, DragonFly,
# Npcap on Windows
make                                    # or: CGO_ENABLED=0 go build -o sipgrep ./cmd/sipgrep

# with libpcap, for its full filter syntax (needs cgo and libpcap headers)
sudo apt-get install libpcap-dev        # Debian/Ubuntu
make libpcap                            # or: go build -tags libpcap -o sipgrep ./cmd/sipgrep
```

`make platforms` lists the cross builds and `make cross` builds them all
into `dist/` (Linux amd64, arm64, 386, arm, ppc64le, s390x, riscv64,
mips64le; macOS, Windows, FreeBSD, DragonFly, OpenBSD, NetBSD, Solaris,
illumos); `make linux`, `make darwin`, `make windows`, `make openbsd` and
so on build one system.

| System | `make` (and `make cross` from Linux) | `make libpcap` on that system |
|---|---|---|
| Linux | AF_PACKET live capture, static | libpcap |
| macOS, FreeBSD, DragonFly, OpenBSD, NetBSD | /dev/bpf live capture (static except macOS and OpenBSD, which require libc) | libpcap of the system |
| Solaris, illumos | `make` uses libpcap there; cross builds read files (`-I`) and HEP (`-L`) only | libpcap, if installed |
| Windows amd64, 386 | live capture with [Npcap](https://npcap.com), loaded at run time: no cgo and no Npcap SDK to build; without Npcap installed, files and HEP only | not needed |
| Windows arm64 | files and HEP only | — |

### Capture without libpcap

The default build captures on Linux through an AF_PACKET socket with a TPACKET_V3 ring, and on macOS and
the BSDs through a `/dev/bpf` device, and compiles capture filters to BPF
with its own compiler (`internal/pcapfilter`), which the CI checks against
libpcap on thousands of packets. On Linux `-d any`, `-B` (with the retry on
a smaller buffer when memory is short), promiscuous mode and VLAN tags work
as with libpcap. On macOS and the BSDs `any` (the default device) opens a `/dev/bpf` on
every interface that is up and merges them into one stream of Linux cooked
frames, with the duplicate filter for packets seen on several interfaces;
interfaces that come up later (a VPN) are not added until a restart. `-B`
is capped by the kernel (`debug.bpf_maxbufsize` on macOS,
`net.bpf.maxbufsize` on FreeBSD), and capture needs root or read access to `/dev/bpf*`.

The filter compiler understands what is used for SIP: `host`, `net`
(`/len`, `mask`, `net 10.1`), `port`, `portrange`, with `src`, `dst`,
`src or dst`, `src and dst`; `ip`, `ip6`, `arp`, `rarp`, `tcp`, `udp`,
`sctp`, `icmp`, `icmp6`, `igmp`; `ip proto`, `ip6 proto`, `proto`,
`ether proto`, `ether host/src/dst`; `vlan [id]`; `less`, `greater`, `len`;
`and`, `or`, `not` and parentheses; bare values after a primitive
(`port 5060 or 5061`); and packet data with arithmetic
(`ip[6:2] & 0x1fff != 0`, `tcp[tcpflags] & tcp-syn != 0`,
`udp[8:4] = 0x494e5649`). As in libpcap, `tcp[]`, `udp[]` and the like
are IPv4 only.

Not supported, use the libpcap build for them: `gateway`, `broadcast`,
`multicast`, `mpls`, `pppoed`/`pppoes`, `geneve`, `vxlan`, `ifname`/`on`,
`inbound`/`outbound`, the `wlan`, `fddi`, `tr`, `atalk`, `decnet`, `iso`,
`llc`, `netbeui` qualifiers, and filters on link types other than
Ethernet, Linux cooked and raw IP.

### Windows

`sipgrep-windows-amd64.exe` (and `-386.exe`) captures live through
[Npcap](https://npcap.com), which is not part of sipgrep: install it
yourself from npcap.com (the free edition allows up to 5 systems; its
licence does not let us ship it with sipgrep). The binary loads
`wpcap.dll` from `System32\Npcap` when it starts; without Npcap it still
reads capture files (`-I`) and HEP (`-L`), and `sipgrep -V` tells whether
Npcap was found. Run it as Administrator if Npcap was installed with
"Restrict Npcap driver's access to Administrators only".

Npcap has no `any` device: `-d any` (the default) opens every adapter
that is connected and has an address, plus the Npcap loopback adapter, and
merges them as on macOS. A device can be given as Npcap names it
(`\Device\NPF_{GUID}`), by its Windows name (`-d Ethernet`, `-d Wi-Fi`),
its description, one of its IP addresses, its number in the list, or
`-d loopback`; an unknown name prints the list of devices. Live capture on
Windows is tested in CI only up to the point where Npcap would be needed,
since Npcap can't be installed there unattended.

### Static binary with libpcap

The default build is already static. For libpcap's filter syntax in a
static binary, `make static-libpcap` (`scripts/build-static.sh`) builds
libpcap from source without dbus, rdma,
libnl, bluetooth, usb and remote capture, and links it and glibc statically.
The result runs on any Linux of the same architecture, with no libraries
installed. It needs git, gcc, make, autoconf, flex and bison
(`sudo apt-get install flex bison autoconf` on Ubuntu).

```
scripts/build-static.sh                 # writes ./sipgrep
```

Host and protocol names in libpcap filters (`host example.com`) go through
glibc NSS, which may not work in a static binary on other systems, so use IP
addresses and numbers in filters. The default build resolves names in Go.
The CI builds the release binaries (the default build) for linux amd64 and
arm64 on every push, and checks that the static libpcap build still works.

### deb and rpm packages

`scripts/build-packages.sh <binary> <amd64|arm64> [outdir]` wraps a binary
into `.deb` and `.rpm` packages (needs `dpkg-deb` and `rpmbuild`). They install
`/usr/bin/sipgrep`, `/etc/sipgreprc`, the man page (`docs/sipgrep.1`) and
bash, zsh and fish completions (`completions/`), and have no runtime
dependencies, since the binary is static.

The CI builds the packages for amd64 and arm64 only when a GitHub release or
pre-release is published with a tag that starts with `3.` (`3.0.1`,
`v3.1.0`, `3.1.0-rc1`), and attaches them, the static binaries, a
`SHA256SUMS` file and an SPDX SBOM to that release. Tag `3.0.1` gives package
version `3.0.1-1`, and `3.0.1-rc1` gives `3.0.1~rc1-1`, which sorts below
`3.0.1`.

### Container image

The `Dockerfile` builds the static binary into an empty image (about 18 MB).
A published 3.x release is pushed to `ghcr.io/sipcapture/sipgrep:<tag>`
(and `:latest` for a final release).

```
docker run --rm -it --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN ghcr.io/sipcapture/sipgrep -d any
docker run --rm -v "$PWD:/data" ghcr.io/sipcapture/sipgrep cli -C -I /data/capture.pcap INVITE
```

### Homebrew

`packaging/homebrew/sipgrep.rb` is a formula that builds from the release
source. Copy it to `Formula/sipgrep.rb` of a `homebrew-tap` repository to
install with `brew install <owner>/tap/sipgrep`.

Run the tests with `go test ./...`, or `make test` for both capture builds
(`make test-pcapcompare` compares the filter compiler with libpcap).

## Usage

```
sipgrep                                  # capture on all devices
sipgrep -d eth0 port 5060                # one device, with a BPF filter
sipgrep -I capture.pcap                  # read a pcap / pcapng / .gz file
sipgrep -I a.pcap -I b.pcap              # several files
sipgrep -c -I capture.pcap               # only dialogs starting with INVITE
sipgrep -i 'from:.*alice' port 5060      # match expression, case insensitive
sipgrep -r -O out.pcap                   # capture RTP too and save to a file
sipgrep -O out.pcap --output-size 100M --output-files 10   # rotate the file by size
sipgrep -k server.key -I tls.pcap        # decrypt SIP over TLS (RSA key exchange)
sipgrep --keylog keys.log -d eth0        # decrypt TLS 1.0-1.3 with an SSLKEYLOGFILE
sipgrep -L udp:0.0.0.0:9060              # receive HEP/EEP packets
sipgrep -d eth0 -H udp:10.0.0.1:9060     # send captured packets as HEP
sipgrep -N -q -I in.pcap -T out.txt      # no interface, text dump
sipgrep -N -q -I in.pcap -T out.txt --text-sort   # text dump in time order, all dialogs
sipgrep -m                               # RTP media inspector (F6)
sipgrep --no-rtp -d eth0                 # SIP only, don't parse RTP
sipgrep -r --memory-limit 512M -d eth0   # long capture: keep stored calls under 512 MB
sipgrep -N -q -L udp:0.0.0.0:9060 --metrics 9100   # headless HEP collector with Prometheus metrics
```

On long captures the stored calls grow without end until `-l`/`capture.limit`
(20000 dialogs by default) is reached, and 20000 dialogs with RTP can take
gigabytes. `--memory-limit SIZE` (or `set capture.memlimit 512M` in the
config file; K, M or G, default unit M) sets a memory budget instead: when
the SIP messages and captured RTP packets kept in memory pass it, sipgrep
removes the oldest finished calls (and dialogs that are not calls) first,
then the oldest active calls, until usage is back under 90% of the budget.
Locked calls are never removed. The size is an estimate of what the stored
calls hold (packets, messages, SDP media and RTP streams, checked against the
Go heap in the tests), not the whole process: the garbage collector is also
told to keep the heap near the budget, and the program itself needs a few
tens of MB more. Example: 20000 calls from a file take 278 MB RSS without a
budget, 117 MB with `--memory-limit 64M`. Both limits can be used together.

`sipgrep -h` lists all options. They are the same as sngrep's.

### Classic grep mode (`sipgrep cli`)

The classic headless, line-oriented behaviour of the old C sipgrep 2.x lives
in the `cli` subcommand, with its original options. `sipgrep` with no
subcommand is the sngrep interface above unless you set `mode cli` in the
config file; `sipgrep sn` and `sipgrep cli` select a mode explicitly whatever
the config says.

```
sipgrep cli -I capture.pcap              # dump SIP dialogs from a pcap
sipgrep cli -d eth0 port 5060            # live capture with a BPF filter
sipgrep cli -I capture.pcap INVITE       # only messages matching a regex
sipgrep cli -i -f alice -t bob           # From/To header filters, case insensitive
sipgrep cli -I capture.pcap -G           # print a dialog CDR report
sipgrep cli -I capture.pcap -z 60        # method/response statistics (CSV)
sipgrep cli -d eth0 -O out.pcap INVITE   # save matched packets to a pcap
sipgrep cli -d eth0 -H udp:10.0.0.1:9060 # duplicate captured SIP as HEP
sipgrep cli --json -d eth0 | jq .       # one JSON object per message (NDJSON)
```

#### JSON / NDJSON output

`--output ndjson` (or the short `--json`) writes one JSON object per line
instead of the coloured text, so the output streams straight into `jq`, ELK,
Loki or anything else that reads JSON lines. `--output json` writes the same
objects as one JSON array; `--output text` is the default. In JSON mode the
informational lines (`input:`, `filter:`, `match:`) go to stderr, so stdout is
always valid JSON.

```
sipgrep cli --json -d eth0 INVITE | jq -r '[.ts, .src_ip, .method // .status, .call_id] | @tsv'
sipgrep cli --json -I capture.pcap -G | jq 'select(.connected) | .duration_sec'
sipgrep cli --output json -I capture.pcap > messages.json
```

Each record has a `type`:

- `message`, one per printed SIP message: `ts` (RFC 3339, UTC, microseconds),
  `ts_us`, `transport`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `request`,
  `method` and `ruri` or `status` and `reason`, `call_id`, `cseq`,
  `cseq_method`, `from`, `from_user`, `from_tag`, `to`, `to_user`, `to_tag`,
  `user_agent`, `size` and the raw `payload`. Trailing packets printed by `-A`
  carry `"context": true`.
- `dialog`, one per dialog with `-G`: `call_id`, `kind` (Call, Registration,
  ...), `from`/`to` and their users, `user_agent`, `init_ts`, `ring_ts`,
  `answer_ts`, `end_ts`, `last_ts`, `pdd_sec`, `wta_sec`, `duration_sec`,
  `sdt_sec`, `connected`, `registered`, `terminated`, `reason` and `status`.
  For a dialog still open, durations run to its last message.
- `stats`, one per counter row with `-z`: `start`, `stop`, `key`, `method`,
  `cseq_method`, `request`, `count`.

`sipgrep cli -h` lists the grep-mode options. Coming from sngrep or
sipgrep 2.x? [MIGRATING.md](MIGRATING.md) lists what to change (very
little); `PORTING.md` has every deliberate difference (matching uses Go's RE2
instead of PCRE2, `-K` is not included).

### Prometheus metrics (`--metrics`)

`--metrics [host:]port` serves counters in the Prometheus text format at
`http://host:port/metrics`, in both modes (`sipgrep --metrics 9100 ...` and
`sipgrep cli --metrics 9100 ...`), or set `metrics.listen` in the config
file. It is off unless asked for. A bare port listens on all addresses; use
`127.0.0.1:9100` to keep it local. The endpoint is plain HTTP without
authentication, as usual for exporters. Typical use is a headless collector:

```
sipgrep -N -q -L udp:0.0.0.0:9060 --metrics 9100        # HEP from Homer agents
sipgrep -N -q -d eth0 --metrics 127.0.0.1:9100 port 5060 # live capture
```

| Metric | Type | Labels | Meaning |
|--------|------|--------|---------|
| `sipgrep_capture_packets_total` | counter | `source` (`device`, `file`, `hep`) | Packets read, after the BPF filter |
| `sipgrep_capture_bytes_total` | counter | `source` | Their bytes |
| `sipgrep_capture_kernel_received_total` | counter | `device` | Packets the kernel capture socket received (AF_PACKET, /dev/bpf or libpcap stats) |
| `sipgrep_capture_kernel_dropped_total` | counter | `device` | Packets the kernel dropped because the buffer (`-B`) was full |
| `sipgrep_capture_duplicates_total` | counter | | Duplicate frames dropped by `capture.dedup` (`-d any`) |
| `sipgrep_hep_invalid_total` | counter | | HEP packets on `-L` that could not be decoded (or had a wrong password) |
| `sipgrep_hep_duplicates_total` | counter | | HEP packets already received from another agent |
| `sipgrep_sip_requests_total` | counter | `method` | SIP requests; unknown methods are `OTHER` |
| `sipgrep_sip_responses_total` | counter | `code` | SIP responses by status code |
| `sipgrep_sip_retransmissions_total` | counter | | Retransmissions in stored dialogs |
| `sipgrep_dialogs_created_total` | counter | | Dialogs stored (after the match expression and `-c`) |
| `sipgrep_dialogs_rotated_total` | counter | | Dialogs dropped to make room when the limit (`-l`) is reached |
| `sipgrep_dialogs_evicted_total` | counter | | Dialogs dropped to stay under `--memory-limit` |
| `sipgrep_dialogs` | gauge | | Dialogs stored now |
| `sipgrep_stored_bytes` | gauge | | Estimated memory held by the stored calls (what `--memory-limit` bounds) |
| `sipgrep_calls` | gauge | `state` | Stored INVITE dialogs by state: `call_setup`, `in_call` (the active calls), `cancelled`, `rejected`, `diverted`, `busy`, `completed` |
| `sipgrep_rtp_packets_total` | counter | | RTP/RTCP packets matched to a stream from SDP |
| `sipgrep_rtp_streams` | gauge | | RTP/RTCP streams of the stored dialogs |
| `sipgrep_rtp_streams_active` | gauge | | Streams that received packets in the last seconds |
| `sipgrep_build_info` | gauge | `version`, `commit` | Always 1 |
| `sipgrep_start_time_seconds` | gauge | | Start time (Unix seconds) |

SIP requests and responses are counted for every SIP message seen, before
the match expression and `-c` filters; the dialog, call and stream metrics
describe what sipgrep keeps in memory, so they are bounded by the capture
limit (`-l`, `capture.limit`). In `cli` mode only the capture, HEP and SIP
message counters are reported. Label values are bounded (known methods,
codes 100-699), so the number of series stays small. The server is a small
built-in HTTP responder, not `net/http`, to keep the static binary small.

## Keys

| Key | Action |
|-----|--------|
| Up/Down, PgUp/PgDn, Home/End | Move |
| Enter | Call flow of the selected dialog |
| F4 / x | Extended call flow (all dialogs of the call) |
| R | Raw messages |
| Space | Select dialogs (shown together in the call flow) |
| F2 / s | Save capture (pcap, pcap with RTP, txt, csv) |
| F3 / / | Display filter |
| F5 / Ctrl-L | Clear the list |
| F6 / v | RTP media dashboard |
| F7 / f | Filter dialog (methods, addresses, payload) |
| F8 / o | Settings |
| F10 / t | Column selection |
| i | Capture statistics |
| < > z | Sort by previous/next column, swap order |
| p | Pause capture |
| F1 / h | Help |
| Esc / q | Back / quit |

In the call flow, `F3`/`m` toggles media (RTP streams), `D` shows only SDP
messages, `s` compresses the columns, `t` toggles the raw preview, `F2`/`d`
cycles the SDP display, `Enter` shows the raw message, and `Space` on two
messages opens the message diff. Key bindings can be changed in the
configuration file.

## Configuration

Settings are read from `/etc/sipgreprc`, `~/.sipgreprc` and `$SIPGREPRC`
(the sngrep names `/etc/sngreprc`, `~/.sngreprc` and `$SNGREPRC` are used when
the sipgrep ones don't exist, so existing sngrep setups keep working).
[config/sipgreprc](config/sipgreprc) documents all settings, aliases and key
bindings. `sipgrep -D` prints the active configuration.

## License

GPLv3 or later, see [COPYING](COPYING) and [NOTICE](NOTICE).
