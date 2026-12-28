#!/usr/bin/env bash
# The CI job `chr` on a Linux machine or a WSL distro WITHOUT Docker: the same
# steps as scripts/chr/in-docker.sh, with QEMU started here. For a machine
# where a Docker daemon must not run — on a PC where another WSL distro
# runs a Docker of its own, and a second daemon starting rewrites the firewall
# chains the two share.
#
#   bash scripts/chr/native-chr.sh
#   CHR_TESTS="test/chr/quiet-poll.test.js" bash scripts/chr/native-chr.sh
#   CHR_GO_RUN=LabRouterLoginOrder CHR_TESTS=none bash scripts/chr/native-chr.sh   # only a lab test
#
# Needs qemu-system-x86, jq, unzip, curl, openssl, git, Go and Node >= 22
# (/opt/node/bin is put first on the PATH when it exists). The working tree is
# copied without git-ignored files into a throw-away directory; the CHR image
# is kept in ~/.cache/mayak-chr. The VM listens on 127.0.0.1 only (2222,
# 8080, 8443, 18728, 2121, 2323) and is killed when the script ends.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
export CHR_SRC=${CHR_SRC:-$(cd "$here/../.." && pwd)}
export CHR_CACHE=${CHR_CACHE:-$HOME/.cache/mayak-chr}
export CHR_WORK=$(mktemp -d /tmp/mayak-chr.XXXXXX)
if [ -d /opt/node/bin ]; then PATH=/opt/node/bin:$PATH; fi
mkdir -p "$CHR_CACHE"

for p in 2222 8080 8443 18728 2121 2323; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
    echo "127.0.0.1:$p is taken (a CHR left running?)"; rm -rf "$CHR_WORK"; exit 1
  fi
done

cleanup() {
  if [ -f "$CHR_WORK/chr.pid" ]; then kill "$(cat "$CHR_WORK/chr.pid")" 2>/dev/null || true; fi
  rm -rf "$CHR_WORK"
}
trap cleanup EXIT

# a tree on a Windows drive belongs to another user for git
git config --global --get-all safe.directory | grep -qxF "$CHR_SRC" || git config --global --add safe.directory "$CHR_SRC"

bash "$here/in-docker.sh"
