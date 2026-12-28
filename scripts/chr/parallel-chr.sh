#!/usr/bin/env bash
# The steps of native-chr.sh, split over several throw-away CHRs that run at the
# same time, each in a network namespace of its own: the same ports (2222, 8080,
# 8443, ...) do not meet, and no test of one sees the router of another. About a
# third of the time. Linux or a WSL distro, as root, without Docker.
#
#   bash scripts/chr/parallel-chr.sh
#   CHR_GROUPS=3 bash scripts/chr/parallel-chr.sh   # three at least; one more takes about 0.5 GB
#
# Tools as for native-chr.sh, which must have run once: it fetches the image.
set -euo pipefail

main() {
here=$(cd "$(dirname "$0")" && pwd)
src=${CHR_SRC:-$(cd "$here/../.." && pwd)}
cache=${CHR_CACHE:-$HOME/.cache/mayak-chr}
groups=${CHR_GROUPS:-4}
work=$(mktemp -d /tmp/mayak-chrs.XXXXXX)
if [ -d /opt/node/bin ]; then PATH=/opt/node/bin:$PATH; fi
trap 'for p in "$work"/g*/chr.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done; rm -rf "$work"' EXIT

ci=$src/.github/workflows/ci.yml
ver=${CHR_VERSION:-$(grep -m1 'CHR_VERSION:' "$ci" | awk '{print $2}' | tr -d '\r')}
if [ -n "${CHR_VERSION:-}" ]; then want=${CHR_ZIP_SHA256:-}; else want=$(grep -m1 'CHR_ZIP_SHA256:' "$ci" | awk '{print $2}' | tr -d '\r'); fi
zip=$cache/chr-$ver.img.zip
sum=$(sha256sum "$zip" | cut -d' ' -f1)
echo "chr-$ver.img.zip sha256 $sum"
if [ -n "$want" ] && [ "$sum" != "$want" ]; then echo "want $want"; exit 1; fi

git config --global --get-all safe.directory | grep -qxF "$src" || git config --global --add safe.directory "$src"
mkdir "$work/tree"
(cd "$src" && git ls-files -co --exclude-standard -z | tar --null --ignore-failed-read -T - -cf -) | tar -xf - -C "$work/tree"
cd "$work/tree"
npm ci --no-audit --no-fund --loglevel=error
npm run build:dev
# the lab tests are built here: a namespace has no way out to fetch modules
for p in routeros syslog vlan ops; do go test -c -tags lab -o "$work/$p.lab" "./internal/$p"; done

MAYAK_LAB_PASSWORD=${MAYAK_LAB_PASSWORD:-$(openssl rand -hex 16)}
export MAYAK_LAB_PASSWORD
one="$work/one.sh"
cat > "$one" <<'ONE'
set -euo pipefail
g=$1 work=$2 ver=$3; shift 3
ip link set lo up
mkdir "$work/g$g"; cd "$work/g$g"
unzip -o -q "$zip"
bash "$work/tree/scripts/chr/ci-chr.sh" "chr-$ver.img" | tail -1
bad=0
lab=
if [ "$g" = 0 ]; then lab='LabRouter|LabSyslog|LabFind|LabPing'; fi
if [ "$g" = 1 ]; then lab='LabUndo|LabVLAN|LabWG'; fi
if [ -n "$lab" ]; then
  export MAYAK_LAB_ADDR=127.0.0.1:2222 MAYAK_LAB_USER=mayak-ro MAYAK_LAB_PROBE_WRITE=1 MAYAK_LAB_SECOND_USER=mayak-rw \
    MAYAK_LAB_CHR_ADMIN=http://127.0.0.1:8080/rest MAYAK_LAB_CHR_API=127.0.0.1:18728 MAYAK_LAB_CHR_FTP=127.0.0.1:2121 MAYAK_LAB_CHR_TELNET=127.0.0.1:2323
  for p in routeros syslog vlan ops; do
    (cd "$work/tree/internal/$p" && "$work/$p.lab" -test.count=1 -test.timeout 30m -test.run "$lab" -test.v) || bad=1
  done
fi
cd "$work/tree"
if [ $# -gt 0 ]; then node --test --test-concurrency=1 --test-reporter=spec "$@" || bad=1; fi
if [ $bad = 1 ]; then
  echo "== RouterOS log (last 80)"
  curl -s --max-time 20 -u admin: http://127.0.0.1:8080/rest/log | jq -r '.[-80:][] | "\(.time) \(.topics) \(.message)"' || true
fi
exit $bad
ONE
export zip

# the lab tests take two routers; the files go round the others by size
declare -a set
set[1]=" test/chr-restore/restore.test.js" # it wipes its router: after the lab tests there
i=0
for f in $(ls -S test/chr/*.test.js); do
  g=$((2 + i % (groups - 2))); set[$g]="${set[$g]:-} $f"; i=$((i + 1))
done
pids=()
for g in $(seq 0 $((groups - 1))); do
  # shellcheck disable=SC2086
  unshare -n bash "$one" "$g" "$work" "$ver" ${set[$g]:-} > "$work/out.$g" 2>&1 &
  pids+=($!)
done
bad=0
for g in "${!pids[@]}"; do
  wait "${pids[$g]}" || bad=1
  echo "== router $g:${set[$g]:-} $([ "$g" -lt 2 ] && echo "and the lab tests")"
  cat "$work/out.$g"
done
[ $bad = 0 ] && echo "ALL GREEN on $groups routers" || echo "FAILED"
exit $bad
}
main "$@"
