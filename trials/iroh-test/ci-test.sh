#!/bin/bash
# Tries the program behind simulated routers, with a relay of our own. Needs
# root. Each case has its own network, so they run at the same time.
#
#   a -- router A --+
#   a -- router C --+-- "internet" -- hub (198.51.100.1)
#   b -- router B --+
set -euo pipefail
bin=$(realpath "$1")
out=$(mktemp -d)

# A wire between two network namespaces: ns, name, address, ns, name, address
wire() {
  ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
  [ "$3" = - ] || ip -n "$1" addr add "$3" dev "$2"
  [ "$6" = - ] || ip -n "$4" addr add "$6" dev "$5"
  ip -n "$1" link set "$2" up
  ip -n "$4" link set "$5" up
}

# As home routers do: out is allowed, in only as an answer.
router() { # ns, number, inside address, extra MASQUERADE options
  local ns=$1
  ip netns add "$ns"
  wire "$ns" wan "198.51.100.$2/24" "$net" "p$2" -
  ip -n "$net" link set "p$2" master br0
  ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$ns" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE $4
  ip netns exec "$ns" iptables -P FORWARD DROP
  ip netns exec "$ns" iptables -A FORWARD -i lan -j ACCEPT
  ip netns exec "$ns" iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip netns exec "$ns" iptables -A INPUT -i wan -m conntrack --ctstate NEW -j DROP
}

until_line() { # file, text
  for _ in $(seq 300); do grep -q "$2" "$1" 2>/dev/null && return; sleep 0.2; done
  echo "no \"$2\" in $1"; return 1
}

try() { # case, QAD port or empty, MASQUERADE options, hub or b
  local n=$1 qad=$2 masq=$3 target=$4
  local net=n$n hub=h$n a=a$n b=b$n dir=$out/$n
  mkdir "$dir"; cd "$dir"
  ip netns add "$net"; ip netns add "$hub"; ip netns add "$a"; ip netns add "$b"
  for ns in "$net" "$hub" "$a" "$b"; do ip -n "$ns" link set lo up; done
  ip -n "$net" link add name br0 type bridge; ip -n "$net" link set br0 up
  wire "$hub" eth0 198.51.100.1/24 "$net" p1 -; ip -n "$net" link set p1 master br0
  router "ra$n" 2 - "$masq"; wire "ra$n" lan 10.1.0.1/24 "$a" eth0 10.1.0.2/24
  router "rb$n" 3 - "$masq"; wire "rb$n" lan 10.2.0.1/24 "$b" eth0 10.2.0.2/24
  ip -n "$a" route add default via 10.1.0.1 metric 10
  ip -n "$b" route add default via 10.2.0.1
  if [ "$n" = blocked ]; then
    ip netns exec "ra$n" iptables -I FORWARD -p udp -j DROP
  fi
  if [[ $n = *switch ]]; then
    router "rc$n" 4 - "$masq"; wire "rc$n" lan 10.3.0.1/24 "$a" eth1 10.3.0.2/24
    ip -n "$a" route add default via 10.3.0.1 metric 20
  fi

  export IROH_TEST_RELAY=https://198.51.100.1:4433 IROH_TEST_CERT=$dir/cert IROH_TEST_STAY=5
  [[ $n = *switch ]] && export IROH_TEST_STAY=25
  [ -n "$qad" ] && export IROH_TEST_QAD=$qad
  # The hub's own waiting device needs the certificate, which the relay makes.
  touch cert
  ip netns exec "$hub" "$bin" hub 198.51.100.1:4433 "$dir/cert" $qad > hub.txt 2>&1 &
  until_line hub.txt Waiting || { cat hub.txt; return 1; }
  local waiting=hub.txt
  # The hub tells the devices their address, instead of the extra port.
  [[ $n = told* ]] && export IROH_TEST_HUB=$(grep -m1 @https hub.txt)
  if [ "$target" = b ]; then
    ip netns exec "$b" "$bin" wait > b.txt 2>&1 &
    until_line b.txt Waiting || { cat b.txt; return 1; }
    waiting=b.txt
  fi
  if [[ $n = *switch ]]; then
    (until_line a.txt "Staying connected, "; sleep 5; ip -n "$a" link set eth0 down) &
  fi
  ip netns exec "$a" timeout 200 "$bin" "$(grep -m1 @https "$waiting")" > a.txt 2>&1
}

cases="home oneport strict blocked tohub switch told toldswitch"
try home 4434 "" b & p_home=$!
try oneport "" "" b & p_oneport=$!
try strict 4434 "--random-fully" b & p_strict=$!
try blocked 4434 "" b & p_blocked=$!
try tohub "" "" hub & p_tohub=$!
try switch 4434 "" b & p_switch=$!
try told "" "" b & p_told=$!
try toldswitch "" "" b & p_toldswitch=$!

bad=0
for n in $cases; do
  p=p_$n
  wait "${!p}" && state=ok || { state=FAILED; bad=1; }
  echo "=== $n: $state"; cat "$out/$n/a.txt" || true
done
expect() { grep -q "$2" "$out/$1/a.txt" || { echo "UNEXPECTED in $1: no \"$2\""; bad=1; }; }
expect home "Direct after"
expect tohub "Direct after"
expect oneport "NOT DIRECT"
expect told "Direct after"
expect toldswitch "Direct after"
expect strict "NOT DIRECT"
expect blocked "NOT DIRECT"
for n in $cases; do expect $n "Still connected"; done
[ $bad = 0 ] && echo ALL AS EXPECTED
kill $(jobs -p) 2>/dev/null || true
exit $bad
