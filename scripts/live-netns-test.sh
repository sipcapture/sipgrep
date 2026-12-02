#!/bin/bash
# Live test of sipgrep capture inside a user + network namespace:
#   unshare -rn bash scripts/live-netns-test.sh ./sipgrep-go ./sipgrep-pcap
# veth pair to a nested peer namespace, VLAN 100 on top, an active-backup
# bond, IP fragments. Counts INVITEs captured by each binary.
set -u
BINS=("$@")
READER=${BINS[0]}
ip link set lo up
unshare -n sleep 900 & PEER=$!
sleep 0.5
P="nsenter -t $PEER -n"
$P ip link set lo up
ip link add veth0 type veth peer name veth1
ip link set veth1 netns $PEER
ip addr add 10.9.0.1/24 dev veth0; ip link set veth0 up
$P ip addr add 10.9.0.2/24 dev veth1; $P ip link set veth1 up
VLAN=1
{ ip link add link veth0 name veth0.100 type vlan id 100 && ip addr add 10.9.100.1/24 dev veth0.100 && ip link set veth0.100 up &&
  $P ip link add link veth1 name veth1.100 type vlan id 100 && $P ip addr add 10.9.100.2/24 dev veth1.100 && $P ip link set veth1.100 up; } || { echo "VLAN: not available"; VLAN=0; }
BOND=1
ip link add veth2 type veth peer name veth3 && ip link set veth3 netns $PEER
{ ip link add bond0 type bond mode active-backup && ip link set veth2 master bond0 && ip addr add 10.9.200.1/24 dev bond0 &&
  ip link set veth2 up && ip link set bond0 up; } || { echo "BOND: not available"; BOND=0; }
$P ip addr add 10.9.200.2/24 dev veth3; $P ip link set veth3 up
sleep 3

cat > /tmp/nst_send.py <<'EOF'
import socket, sys, time
dst, port, n, size, tag = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(n):
    body = "a=x:" + "y" * max(0, size - 300) + "\r\n" if size > 300 else ""
    m = (f"INVITE sip:bob@{dst} SIP/2.0\r\nVia: SIP/2.0/UDP 10.9.0.2:{port};branch=z9hG4bK{tag}{i}\r\n"
         f"From: <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\nCall-ID: {tag}-{i}@x\r\nCSeq: 1 INVITE\r\n"
         f"Content-Length: {len(body)}\r\n\r\n{body}")
    s.sendto(m.encode(), (dst, port)); time.sleep(0.02)
EOF

send() { $P python3 /tmp/nst_send.py "$@"; }
frames() { python3 -c "
import struct,sys;d=open(sys.argv[1],'rb').read();o=24;n=0
while o+16<=len(d): l=struct.unpack('<I',d[o+8:o+12])[0];o+=16+l;n+=1
print(n)" "$1"; }

# run <name> <expected INVITEs> <dev> <sipgrep args...> -- <sender commands via send ...>
run() {
	name=$1 want=$2 dev=$3; shift 3
	args=(); while [ "$1" != "--" ]; do args+=("$1"); shift; done; shift
	for bin in "${BINS[@]}"; do
		out=/tmp/nst_$(basename $bin)_$name.pcap; rm -f $out
		$bin -N -q -F -d $dev "${args[@]}" -O $out '' 'udp port 5060' & pid=$!
		sleep 1.5
		eval "$@"
		sleep 1.5; kill -INT $pid; wait $pid 2>/dev/null
		got=$($READER -N -F -I $out -T /dev/stdout 2>/dev/null | grep -c '^INVITE')
		res=FAIL; [ "$got" = "$want" ] && res=ok
		printf '%-6s %-14s %-12s dev=%-9s invites=%s/%s frames=%s\n' $res $(basename $bin) $name $dev $got $want $(frames $out)
	done
}

T=$RANDOM
run veth        5 veth0 -- "send 10.9.0.1 5060 5 200 v$T; send 10.9.0.1 5070 3 200 x$T"
run any         5 any   -- "send 10.9.0.1 5060 5 200 a$T; send 10.9.0.1 5070 3 200 y$T"
run frag        3 veth0 -- "send 10.9.0.1 5060 3 5000 f$T"
run frag-any    3 any   -- "send 10.9.0.1 5060 3 5000 g$T"
run buf1        5 veth0 -B 1 -- "send 10.9.0.1 5060 5 200 b$T"
run buf512      5 veth0 -B 512 -- "send 10.9.0.1 5060 5 200 c$T"
if [ $VLAN = 1 ]; then
	run vlan-trunk 4 veth0     -- "send 10.9.100.1 5060 4 200 t$T"
	run vlan-sub   4 veth0.100 -- "send 10.9.100.1 5060 4 200 s$T"
	run vlan-any   4 any       -- "send 10.9.100.1 5060 4 200 u$T"
	run vlan-frag  2 veth0     -- "send 10.9.100.1 5060 2 5000 w$T"
fi
if [ $BOND = 1 ]; then
	run bond      4 bond0 -- "send 10.9.200.1 5060 4 200 d$T"
	run bond-any  4 any   -- "send 10.9.200.1 5060 4 200 e$T"
fi
for bin in "${BINS[@]}"; do
	echo "== $(basename $bin) bad filter:"; timeout 5 $bin -N -q -F -d veth0 '' 'gateway x' 2>&1 | head -2
done
kill $PEER
