#!/usr/bin/env bash
# Run ONLY in fresh network + mount namespaces, not in the host namespace.
set -euo pipefail
[[ ${AWG_RELAY_ISOLATED:-} == 1 ]] || { echo 'Use: sudo unshare --net --mount --fork env AWG_RELAY_ISOLATED=1 bash tests/integration.sh'; exit 1; }
if ip -o addr show | grep -q 'scope global'; then echo 'Refusing to test in a network namespace with existing addresses'; exit 1; fi
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
tmp=$(mktemp -d /tmp/awg-relay-test.XXXXXX)
cleanup() {
  for ns in awg-test-client awg-test-exit; do
    ip netns pids "$ns" | xargs -r kill || true
    ip netns del "$ns" || true
  done
  rm -rf -- "$tmp"
}
trap cleanup EXIT
export AWG_RELAY_CONFIG=$tmp/config.json AWG_RELAY_STATE_DIR=$tmp/state
ip netns add awg-test-client
ip netns add awg-test-exit
ip link add front type veth peer name eth0 netns awg-test-client
ip link add back type veth peer name eth0 netns awg-test-exit
ip addr add 198.18.0.1/24 dev front
ip addr add 198.19.0.1/24 dev back
ip link set lo up; ip link set front up; ip link set back up
ip netns exec awg-test-client ip addr add 198.18.0.2/24 dev eth0
ip netns exec awg-test-client ip link set lo up
ip netns exec awg-test-client ip link set eth0 up
ip netns exec awg-test-exit ip addr add 198.19.0.2/24 dev eth0
ip netns exec awg-test-exit ip link set lo up
ip netns exec awg-test-exit ip link set eth0 up
# No return route to the client on exit: replies require correct SNAT.
iptables -P FORWARD DROP
iptables -N KEEP_ME
iptables -A KEEP_ME -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -j KEEP_ME
sentinel=$(iptables -S KEEP_ME)
ip netns exec awg-test-exit python3 "$root/tests/echo.py" 52080 &
ip netns exec awg-test-exit python3 "$root/tests/echo.py" 52081 B &
sleep .2
python3 "$root/src/awg_relay.py" add first --listen-port 12000 --listen-ip 198.18.0.1 --interface front --target-host 198.19.0.2 --target-port 52080 --allow-private
ip netns exec awg-test-client python3 "$root/tests/client.py" 12000
python3 "$root/src/awg_relay.py" status
before=$(iptables -S AWG_RELAY_FWD)
python3 "$root/src/awg_relay.py" refresh
[[ $(iptables -S AWG_RELAY_FWD) == "$before" ]]
python3 "$root/src/awg_relay.py" add second --listen-port 12001 --interface front --target-host 198.19.0.2 --target-port 52080 --allow-private
ip netns exec awg-test-client python3 "$root/tests/client.py" 12001
python3 "$root/src/awg_relay.py" export > "$tmp/export.json"
python3 "$root/src/awg_relay.py" remove second
ip netns exec awg-test-client python3 "$root/tests/client.py" 12000
python3 "$root/src/awg_relay.py" import "$tmp/export.json"
ip netns exec awg-test-client python3 "$root/tests/client.py" 12001
# Reusing a live UDP socket must follow a changed destination without a global flush.
ip netns exec awg-test-client python3 "$root/tests/retarget_client.py" "$tmp" &
client_pid=$!
for attempt in $(seq 1 100); do [[ ! -f $tmp/ready ]] || break; sleep .05; done
test -f "$tmp/ready"
old_ids=$(conntrack -L -p udp --dport 12001 --dst-nat 198.19.0.2 -o id 2>/dev/null | sed -n 's/.* id=\([0-9]*\).*/\1/p' | sort)
test -n "$old_ids"
python3 - "$tmp/export.json" "$tmp/changed.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]));c['profiles'][0]['target_port']=52081
json.dump(c,open(sys.argv[2],'w'))
PY
python3 "$root/src/awg_relay.py" import "$tmp/changed.json"
new_ids=$(conntrack -L -p udp --dport 12001 --dst-nat 198.19.0.2 -o id 2>/dev/null | sed -n 's/.* id=\([0-9]*\).*/\1/p' | sort)
[[ $old_ids == "$new_ids" ]]
touch "$tmp/go"
wait "$client_pid"
python3 "$root/src/awg_relay.py" import "$tmp/export.json"
# A bad import must leave the previous configuration and firewall untouched.
cp "$tmp/config.json" "$tmp/before.json"
python3 - "$tmp/export.json" "$tmp/bad.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]));c['profiles'][0]['target_host']='127.0.0.1'
json.dump(c,open(sys.argv[2],'w'))
PY
if python3 "$root/src/awg_relay.py" import "$tmp/bad.json"; then echo 'Bad import accepted'; exit 1; fi
cmp "$tmp/config.json" "$tmp/before.json"
ip netns exec awg-test-client python3 "$root/tests/client.py" 12000
python3 "$root/src/awg_relay.py" stop
[[ $(iptables -S KEEP_ME) == "$sentinel" ]]
iptables -S FORWARD | grep -qx -- '-P FORWARD DROP'
! iptables-save | grep -q AWG_RELAY
echo 'PASS: UDP, SNAT, multiple clients, import/export, rollback, existing firewall preservation'
