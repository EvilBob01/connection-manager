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
  echo "=== $name"
  printf '%s\nswitchtest\n%s\n' "$name" "$given" | "$bin" "127.0.0.1:$port"
  cp switch-test-report.txt "$port.txt"
}
expect() { grep -q -- "$2" "$1.txt" || { echo "MISSING in $1: $2"; exit 1; }; }

given=$password
try "very old" 2201 rsa KexAlgorithms=diffie-hellman-group1-sha1 HostKeyAlgorithms=ssh-rsa Ciphers=3des-cbc MACs=hmac-sha1
try "dsa" 2202 dsa KexAlgorithms=diffie-hellman-group14-sha1 HostKeyAlgorithms=ssh-dss Ciphers=aes128-cbc MACs=hmac-sha1
try "group exchange, no plain passwords" 2203 rsa KexAlgorithms=diffie-hellman-group-exchange-sha1 \
  HostKeyAlgorithms=ssh-rsa Ciphers=aes256-cbc MACs=hmac-sha1 PasswordAuthentication=no KbdInteractiveAuthentication=yes
try "modern" 2204 rsa HostKeyAlgorithms=rsa-sha2-256
given=wrong
try "wrong password" 2205 rsa HostKeyAlgorithms=rsa-sha2-256

for p in 2201 2202 2203; do
  expect $p "Today's app: FAILS"
  expect $p "With old methods: WORKS"
done
expect 2204 "Today's app: WORKS"
for p in 2201 2202 2203 2204; do
  expect $p "Server signature check: WORKS"
  expect $p "Login: WORKS"
  expect $p "Terminal: WORKS"
done
expect 2203 "keyboard-interactive"
expect 2205 "Login: FAILS: the password was refused"
if grep -l -e "$password" -e 127.0.0.1 -e switchtest ./*.txt; then echo "private details in a report"; exit 1; fi
echo "ALL AS EXPECTED"
