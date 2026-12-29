#!/bin/bash
# Build OpenSSH 6.2 (2013) as it was, and run the test program against it.
set -eu
old=$HOME/old
if [ "$1" = build ]; then
  [ -x "$old/ssh/sbin/sshd" ] && exit
  mkdir -p "$old" && cd "$old"
  curl -sSfL https://github.com/openssl/openssl/releases/download/OpenSSL_1_0_2u/openssl-1.0.2u.tar.gz | tar xz
  curl -sSfL https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-6.2p2.tar.gz | tar xz
  (cd openssl-1.0.2u && ./config --prefix="$old/ssl" no-shared no-asm && make -s depend && make -s && make -s install_sw) > ssl.log 2>&1 || { tail -30 ssl.log; exit 1; }
  # Today's libc has arc4random, but not this part of it.
  echo 'void arc4random_stir(void) {}' > stir.c && gcc -c stir.c
  # No sandbox: the one of 2013 does not know the system calls of today's libc.
  (cd openssh-6.2p2 && CFLAGS="-O1 -g -fcommon -w -std=gnu89" LIBS="$old/stir.o -ldl -lpthread -lcrypt" ./configure --prefix="$old/ssh" \
    --with-ssl-dir="$old/ssl" --with-privsep-path="$old/empty" --with-sandbox=no --without-zlib-version-check && make -s && make -s install-nosysconf) > ssh.log 2>&1 || { tail -30 ssh.log; exit 1; }
  exit
fi
bin=$(realpath "$2")
cd "$(mktemp -d)"
password=$(openssl rand -hex 12)
sudo useradd -m -s /bin/bash switchtest
echo "switchtest:$password" | sudo chpasswd -c SHA512
id sshd > /dev/null 2>&1 || sudo useradd -r -s /usr/sbin/nologin sshd
sudo chown root "$old/empty"
sudo chmod 755 "$old/empty" "$HOME" "$old"
for t in rsa dsa ecdsa; do "$old/ssh/bin/ssh-keygen" -q -t $t -N '' -f $t; done
sudo chown root rsa dsa ecdsa
sudo "$old/ssh/sbin/sshd" -f /dev/null -p 2207 -h "$PWD/rsa" -h "$PWD/dsa" -h "$PWD/ecdsa" -o ListenAddress=127.0.0.1 \
  -o PidFile=none -o LogLevel=DEBUG2 -E "$PWD/server.log" 2>/dev/null ||
  sudo "$old/ssh/sbin/sshd" -D -e -f /dev/null -p 2207 -h "$PWD/rsa" -h "$PWD/dsa" -h "$PWD/ecdsa" -o ListenAddress=127.0.0.1 \
    -o PidFile=none -o LogLevel=DEBUG2 2> server.log &
sleep 2
printf 'OpenSSH 6.2\nswitchtest\n%s\n' "$password" | "$bin" 127.0.0.1:2207
echo "=== server log"
grep -v -i "password\|setting O_\|fd " server.log | cut -c1-200 | head -150
