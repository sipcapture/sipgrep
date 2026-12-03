# Moving to sipgrep 3

sipgrep 3 replaces two tools with one binary: **sngrep** (the interactive
interface) and **sipgrep 2.x** (the grep-like C tool). This page lists what
you have to change, if anything. [PORTING.md](PORTING.md) has the full list
of differences and how they were checked.

## Quick answer

| You used | Now run | Notes |
|----------|---------|-------|
| `sngrep <options>` | `sipgrep <options>` or `sipgrep sn <options>` | same options, keys and config settings |
| `sipgrep <options>` (2.x) | `sipgrep cli <options>` | same options, see below |
| scripts that call the 2.x `sipgrep` without a subcommand | add `set mode cli` to `/etc/sipgreprc` or `~/.sipgreprc` | plain `sipgrep` then starts the grep mode |

Run `sipgrep -h` and `sipgrep cli -h` for the option lists, and
`man sipgrep` when installed from a package.

## From sngrep

- **Config files**: `/etc/sipgreprc`, `~/.sipgreprc` and `$SIPGREPRC` are
  read. When they don't exist, `/etc/sngreprc`, `~/.sngreprc` and
  `$SNGREPRC` are used, so an existing sngrep setup keeps working. Settings,
  aliases and key bindings have the same names.
- **Options**: all sngrep 1.10 options work as before. New ones:
  `--keylog` (TLS 1.0-1.3 with an SSLKEYLOGFILE), `--no-rtp`,
  `--output-size` and `--output-files` (rotate `-O`), `--text-sort`.
- **No libpcap needed**: the default build captures with AF_PACKET (Linux),
  /dev/bpf (macOS, BSD) or Npcap (Windows). The capture filter syntax is
  the common BPF subset; for rare primitives (`gateway`, `mpls`, `vxlan`...)
  build with `make libpcap`.
- **TLS**: no OpenSSL or GnuTLS. RSA key exchange works with `-k` as before,
  and many more ciphers and TLS 1.3 work with `--keylog`.
- **Regular expressions** (match expression, display filters) use Go's RE2
  instead of PCRE: backreferences and lookarounds are not available.

## From sipgrep 2.x

Put `cli` after `sipgrep`; the options are the 2.x ones:

```
sipgrep -d eth0 -i invite            # 2.x
sipgrep cli -d eth0 -i invite        # 3.x
```

What changed in `cli` mode:

- **Regular expressions** use RE2 instead of PCRE2, so backreferences and
  lookarounds are not available. Ordinary expressions, `-i`, `-v`, `-w` and
  the `-f`/`-t`/`-c` header filters behave as before.
- `-a` (disable reassembly) is accepted and ignored: TCP and IP fragment
  reassembly are always on.
- `-R` (don't drop privileges) is accepted and ignored: sipgrep 3 never
  changes user.
- `-m` (no dialog matching) still applies the match expression to each
  message (2.x printed every message).
- `-J` and `-j` answer only hosts that are actively scanning this machine.
  `-K` (send the stop message to an address range of your choice) is not
  available and prints a notice.
- Output is unchanged apart from the colours of the `-G` report, which now
  follow `-C`.

The interactive interface that 2.x never had is one keystroke away:
`sipgrep sn -I capture.pcap`.

## Packages

The deb and rpm packages install `/usr/bin/sipgrep`, `/etc/sipgreprc`, the
man page and shell completions for bash, zsh and fish. They don't conflict
with the `sngrep` package, so both can stay installed while you switch.
