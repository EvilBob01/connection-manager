#!/bin/bash
# Run the test program against an OpenSSH that only offers old methods, the way old switches do.
set -eu
bin=$(realpath "$1")
dir=$(mktemp -d)
cd "$dir"
password=$(openssl rand -hex 12)
sudo useradd -m -s /bin/bash switchtest
echo "switchtest:$password" | sudo chpasswd
ssh-keygen -q -t rsa -b 1024 -N '' -f rsa
ssh-keygen -q -t dsa -N '' -f dsa
sudo chown root rsa dsa
sudo mkdir -p /run/sshd

try() { # name, port, key, sshd options...; the last login password in $given
  local name=$1 port=$2 key=$3
  shift 3
  local opts=()
  for o in "$@"; do opts+=(-o "$o"); done
  sudo /usr/sbin/sshd -f /dev/null -p "$port" -h "$dir/$key" -o ListenAddress=127.0.0.1 -o UsePAM=yes \
    -o RequiredRSASize=1024 -o PidFile=none "${opts[@]}"
  start "$name" "$port"
}
start() { # each in its own folder, all at the same time
  mkdir "$2"
  (cd "$2" && printf '%s\nswitchtest\n%s\n' "$1" "$given" | "$bin" "127.0.0.1:$2" > screen.txt && cp switch-test-report.txt "../$2.txt") &
}
expect() { grep -q -- "$2" "$1.txt" || { echo "MISSING in $1: $2"; exit 1; }; }

given=$password
try "very old" 2201 rsa KexAlgorithms=diffie-hellman-group1-sha1 HostKeyAlgorithms=ssh-rsa Ciphers=3des-cbc MACs=hmac-sha1
try "dsa" 2202 dsa KexAlgorithms=diffie-hellman-group14-sha1 HostKeyAlgorithms=ssh-dss Ciphers=aes128-cbc MACs=hmac-sha1
try "group exchange, no plain passwords" 2203 rsa KexAlgorithms=diffie-hellman-group-exchange-sha1 \
  HostKeyAlgorithms=ssh-rsa Ciphers=aes256-cbc MACs=hmac-sha1 PasswordAuthentication=no KbdInteractiveAuthentication=yes
try "modern" 2204 rsa HostKeyAlgorithms=rsa-sha2-256
# Like a Cisco ASR-920: what arrives before the server's own version line is lost.
cat > deaf.py <<'PY'
import socket, threading, time

def pump(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    b.close()

def serve(client):
    time.sleep(0.2)
    client.setblocking(False)
    try:
        print("lost", len(client.recv(65536)), "bytes", flush=True)
    except BlockingIOError:
        pass
    client.setblocking(True)
    server = socket.create_connection(("127.0.0.1", 2201))
    threading.Thread(target=pump, args=(server, client)).start()
    pump(client, server)

listener = socket.create_server(("127.0.0.1", 2206))
while True:
    threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
PY
python3 deaf.py > deaf.txt &
deaf=$!
sleep 1
start "loses an early greeting" 2206
given=wrong
try "wrong password" 2205 rsa HostKeyAlgorithms=rsa-sha2-256

for job in $(jobs -p); do
  [ "$job" = "$deaf" ] || wait "$job"
done
kill "$deaf"
head -n 100 220?/screen.txt

for p in 2201 2202 2203 2206; do
  expect $p "Today's app: FAILS"
  expect $p "With old methods: WORKS"
done
expect 2204 "Today's app: WORKS"
for p in 2201 2202 2203 2204 2206; do
  expect $p "Server signature check: WORKS"
  expect $p "Login: WORKS"
  expect $p "Terminal: WORKS"
done
expect 2203 "keyboard-interactive"
expect 2205 "Login: FAILS: the password was refused"
if grep -l -e "$password" -e 127.0.0.1 -e switchtest ./*.txt; then echo "private details in a report"; exit 1; fi
echo "ALL AS EXPECTED"
