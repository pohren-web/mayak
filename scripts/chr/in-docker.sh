#!/usr/bin/env bash
# Runs inside the container of scripts/chr/docker-chr.mjs: the steps of the
# CI job `chr` against a throw-away CHR booted in this container; with
# "serve" it only boots and prepares the CHR and keeps it running.
#   /src    the working tree, read-only; copied without git-ignored files
#           (test/lab/.env of a real router is never taken in)
#   /cache  the CHR image, checked against the SHA-256 pinned in ci.yml
# scripts/chr/native-chr.sh runs the same steps without Docker and names the
# three directories itself (CHR_SRC, CHR_CACHE, CHR_WORK).
#   CHR_GO_RUN  the lab tests to run (default "LabRouter|LabSyslog|LabFind|LabPing|LabUndo|LabVLAN|LabWG":
#               the driver in internal/routeros, the remote-log probe in
#               internal/syslog, what `find` answers when nothing matches, how
#               a ping counts)
#   CHR_TESTS   the server tests (default test/chr/*.test.js; "none" = skip)
set -euo pipefail
src=${CHR_SRC:-/src} cache=${CHR_CACHE:-/cache} work=${CHR_WORK:-/work}

# the whole script is read before it runs: /src may change meanwhile
main() {
# the CHR of ci.yml, or another version (CHR_VERSION + CHR_ZIP_SHA256, e.g.
# the older one the upgrade test starts from); an empty CHR_ZIP_SHA256 prints
# the checksum of a first download to pin
ci=$src/.github/workflows/ci.yml
ver=${CHR_VERSION:-$(grep -m1 'CHR_VERSION:' "$ci" | awk '{print $2}' | tr -d '\r')}  # a CRLF checkout too
if [ -n "${CHR_VERSION:-}" ]; then want=${CHR_ZIP_SHA256:-}; else want=$(grep -m1 'CHR_ZIP_SHA256:' "$ci" | awk '{print $2}' | tr -d '\r'); fi

mkdir -p "$work"
(cd "$src" && git ls-files -co --exclude-standard -z | tar --null --ignore-failed-read -T - -cf -) | tar -xf - -C "$work"
cd "$work"

zip=$cache/chr-$ver.img.zip
if [ ! -f "$zip" ]; then
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 10 -o "$zip.part" \
    "https://download.mikrotik.com/routeros/$ver/chr-$ver.img.zip"
  mv "$zip.part" "$zip"
fi
sum=$(sha256sum "$zip" | cut -d' ' -f1)
echo "chr-$ver.img.zip sha256 $sum"
if [ -n "$want" ] && [ "$sum" != "$want" ]; then
  echo "chr-$ver.img.zip: sha256 $sum, want $want"; rm -f "$zip"; exit 1
fi
unzip -o -q "$zip" -d chr

MAYAK_LAB_PASSWORD=${MAYAK_LAB_PASSWORD:-$(openssl rand -hex 16)}
export MAYAK_LAB_PASSWORD
trap 'tail -n 40 chr-serial.log 2>/dev/null || true; echo "== RouterOS log (last 120)"; curl -s --max-time 20 -u admin: http://127.0.0.1:8080/rest/log 2>/dev/null | jq -r ".[-120:][] | \"\(.time) \(.topics) \(.message)\"" 2>/dev/null || true' ERR
bash scripts/chr/ci-chr.sh "chr/chr-$ver.img"
if [ "${1:-}" = serve ]; then
  echo "CHR serving"
  exec sleep infinity
fi

# one package after the other (-p 1): they share one router, and a probe of one
# must not end the sessions of the other (seen on RouterOS 7.25.3)
echo "== lab tests (the SSH driver with the read-only account; what the remote log sends for forged user names)"
MAYAK_LAB_ADDR=127.0.0.1:2222 MAYAK_LAB_USER=mayak-ro MAYAK_LAB_PROBE_WRITE=1 MAYAK_LAB_SECOND_USER=mayak-rw \
  MAYAK_LAB_CHR_ADMIN=http://127.0.0.1:8080/rest MAYAK_LAB_CHR_API=127.0.0.1:18728 MAYAK_LAB_CHR_FTP=127.0.0.1:2121 MAYAK_LAB_CHR_TELNET=127.0.0.1:2323 \
  go test -tags lab -count=1 -p 1 -timeout 30m -run "${CHR_GO_RUN:-LabRouter|LabSyslog|LabFind|LabPing|LabUndo|LabVLAN|LabWG}" -v ./internal/routeros ./internal/syslog ./internal/vlan ./internal/ops
if [ "${CHR_TESTS:-}" = none ]; then return 0; fi

echo "== server in live mode against the CHR"
npm ci --no-audit --no-fund --loglevel=error
npm run build:dev
node --test --test-concurrency=1 ${CHR_TEST_PATTERN:+--test-name-pattern="$CHR_TEST_PATTERN"} ${CHR_TESTS:-"test/chr/*.test.js"}
}
main "$@"
