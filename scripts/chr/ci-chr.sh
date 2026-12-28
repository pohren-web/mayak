#!/usr/bin/env bash
# Boots a RouterOS CHR raw image in QEMU (KVM when available) on a CI runner
# and prepares it for the tests:
#   - group "mayak-ro" (ssh, read, api, rest-api, web — no write, policy,
#     reboot or sensitive) and user "mayak-ro" with $MAYAK_LAB_PASSWORD;
#   - group and user "mayak-rw" with the same password (read, write, reboot —
#     no policy or sensitive): the run-as account of the write tests;
#   - group and user "mayak-up" as mayak-rw plus policy (RouterOS asks for it to
#     check for and install updates): the run-as account of the upgrade test;
#   - HTTPS (www-ssl) with a self-signed certificate for the REST provider.
# The VM is reachable on 127.0.0.1 only: SSH 2222, HTTP 8080 (admin
# provisioning), HTTPS 8443; API 18728, FTP 2121 and telnet 2323 for the
# login probe of the remote log (internal/routeros/lab_syslog_probe_test.go);
# SNMPv2c on UDP 1161, community mayak-lab (test/chr/snmp-first.test.js).
# ether2 and ether3 are cables to nowhere: a frame sent in a UDP datagram to
# 127.0.0.1:19002 (19003) comes in on ether2 (ether3), for the network map
# (test/chr/network-map.test.js).
# CHR_BIND=0.0.0.0 (inside the container of docker-chr.mjs --serve) lets
# Docker publish the first three on the host's loopback.
# Serial console log: chr-serial.log.
#
#   MAYAK_LAB_PASSWORD=... scripts/chr/ci-chr.sh chr-7.24.4.img
#
# A throw-away lab VM: the only router this script ever talks to is the one it
# has just booted (admin with the empty first-boot password).
set -euo pipefail

img=${1:?usage: ci-chr.sh <chr.img>}
: "${MAYAK_LAB_PASSWORD:?MAYAK_LAB_PASSWORD must be set}"

bind=${CHR_BIND:-127.0.0.1}
accel=tcg
if [ -w /dev/kvm ]; then accel=kvm; fi
# CHR_SECOND_SOURCE=1: SSH on 2223 as well, through ether4, where the router
# sees another address than on 2222 (internal/routeros/lab_flood_test.go)
second=()
if [ "${CHR_SECOND_SOURCE:-}" = 1 ]; then
  second=(-netdev "user,id=n3,net=10.0.9.0/24,hostfwd=tcp:127.0.0.1:2223-:22" -device virtio-net-pci,netdev=n3)
fi
echo "booting $img (accel=$accel)"
qemu-system-x86_64 -M q35 -m 256 -smp 1 -accel "$accel" \
  -drive file="$img",format=raw,if=virtio \
  -netdev user,id=n0,hostfwd=tcp:$bind:2222-:22,hostfwd=tcp:$bind:8080-:80,hostfwd=tcp:$bind:8443-:443,hostfwd=tcp:$bind:18728-:8728,hostfwd=tcp:$bind:2121-:21,hostfwd=tcp:$bind:2323-:23,hostfwd=udp:$bind:1161-:161 \
  -device virtio-net-pci,netdev=n0 \
  -netdev socket,id=n1,udp=127.0.0.1:19102,localaddr=127.0.0.1:19002 -device virtio-net-pci,netdev=n1 \
  -netdev socket,id=n2,udp=127.0.0.1:19103,localaddr=127.0.0.1:19003 -device virtio-net-pci,netdev=n2 \
  "${second[@]}" \
  -display none -serial file:chr-serial.log -daemonize -pidfile chr.pid

base=http://127.0.0.1:8080/rest
rest() { curl -sS --max-time 60 -u admin: -H 'content-type: application/json' "$@"; }

# The web server answers before REST is ready: wait for two good answers.
good=0
for _ in $(seq 1 120); do
  if rest "$base/system/resource" 2>/dev/null | grep -q '"version"'; then
    good=$((good + 1))
    if [ "$good" -ge 2 ]; then break; fi
  fi
  sleep 2
done
if [ "$good" -lt 2 ]; then
  echo "CHR REST did not come up"; tail -n 50 chr-serial.log || true; exit 1
fi
rest "$base/system/resource"; echo

run() { # run a RouterOS script as admin, print its output; stop on a failure
  local out
  out=$(rest -X POST "$base/execute" -d "$(jq -n --arg s "$1" '{script: $s, "as-string": ""}')")
  echo "$out"
  # RouterOS reports script errors inside "ret" ("failure: ...", "input does not match ...")
  if echo "$out" | grep -qiE '"error"|failure|does not match|bad command|syntax error|no such'; then
    echo "failed: $1"; exit 1
  fi
}

run "/user group add name=mayak-ro policy=ssh,read,test,api,rest-api,web"
run "/user add name=mayak-ro group=mayak-ro password=\"$MAYAK_LAB_PASSWORD\""
run "/user group add name=mayak-rw policy=ssh,read,write,test,api,rest-api,reboot,web"
run "/user add name=mayak-rw group=mayak-rw password=\"$MAYAK_LAB_PASSWORD\""
run "/user group add name=mayak-up policy=ssh,read,write,test,api,rest-api,reboot,web,policy"
run "/user add name=mayak-up group=mayak-up password=\"$MAYAK_LAB_PASSWORD\""
run "/certificate add name=www common-name=chr.test days-valid=3650"
run "/certificate sign www"
for _ in $(seq 1 60); do
  if rest "$base/certificate?name=www" | grep -q '"private-key":"true"'; then break; fi
  sleep 1
done
run "/ip service set www-ssl certificate=www disabled=no"
run "/snmp community add name=mayak-lab addresses=0.0.0.0/0"
run "/snmp set enabled=yes"

for _ in $(seq 1 30); do
  if curl -sk --max-time 5 -o /dev/null -w '%{http_code}' -u "mayak-ro:$MAYAK_LAB_PASSWORD" https://127.0.0.1:8443/rest/system/resource | grep -q 200; then
    echo "CHR ready: SSH 127.0.0.1:2222, HTTPS 127.0.0.1:8443, read-only user mayak-ro"
    exit 0
  fi
  sleep 1
done
echo "HTTPS REST for mayak-ro did not come up"; exit 1
