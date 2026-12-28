// The CI job `chr` on this machine (Windows, macOS or Linux with Docker):
// builds a Linux image with QEMU, Go and Node (scripts/chr/Dockerfile), boots
// a throw-away RouterOS CHR inside the container and runs the same tests as
// CI — the lab test and test/chr/*.test.js. Useful when CI cannot run, and
// before anything that writes to a router reaches real hardware.
//
//   node scripts/chr/docker-chr.mjs            # boot, test, remove
//   node scripts/chr/docker-chr.mjs --serve    # boot and keep it running
//   node scripts/chr/docker-chr.mjs --stop     # remove the kept CHR
//   CHR_VERSION=7.24.3 CHR_ZIP_SHA256=… CHR_TESTS="test/chr-upgrade/upgrade.test.js" node scripts/chr/docker-chr.mjs
//                                              # an older CHR, upgraded by the server
//
// --serve publishes SSH, HTTP and HTTPS as 12222, 18080 and 18443 on 127.0.0.1
// of this machine only (2222 is often taken), and prints the password of the
// throw-away accounts mayak-ro (read-only) and mayak-rw (write, reboot) with
// the variables for the tests; then, from here:
//   MAYAK_LAB_PASSWORD=... CHR_SSH_PORT=12222 CHR_HTTP_PORT=18080 CHR_HTTPS_PORT=18443 node --test --test-concurrency=1 "test/chr/*.test.js"
//
// The working tree is mounted read-only; git-ignored files (test/lab/.env of
// a real router) are not copied into the container. The CHR image is kept in
// the Docker volume mayak-chr-cache and checked against the SHA-256
// pinned in .github/workflows/ci.yml. KVM is used when Docker offers
// /dev/kvm, otherwise QEMU emulates (slower boot, same tests).
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const IMAGE = 'mayak-chr-runner';
const NAME = 'mayak-chr';
const mode = process.argv[2] || '';

function docker(args, opts = {}) {
  const r = spawnSync('docker', args, { stdio: 'inherit', ...opts });
  if (r.error) throw new Error(`docker: ${r.error.message}`);
  return r.status;
}

if (mode === '--stop') {
  docker(['rm', '-f', NAME], { stdio: 'ignore' });
  console.log('CHR removed');
  process.exit(0);
}

if (docker(['build', '-q', '-t', IMAGE, path.join(ROOT, 'scripts', 'chr')]) !== 0) process.exit(1);
const kvm = docker(['run', '--rm', '--device', '/dev/kvm', IMAGE, 'test', '-w', '/dev/kvm'], { stdio: 'ignore' }) === 0;
console.log(kvm ? 'KVM available' : 'no KVM in Docker: QEMU emulates, the CHR boots slower');
const common = [...(kvm ? ['--device', '/dev/kvm'] : []),
  '-v', `${ROOT}:/src:ro`, '-v', 'mayak-chr-cache:/cache', '-v', 'mayak-chr-gomod:/go/pkg/mod'];

if (mode !== '--serve') {
  process.exit(docker(['run', '--rm', ...common, '-e', `CHR_TESTS=${process.env.CHR_TESTS || ''}`, '-e', `CHR_TEST_PATTERN=${process.env.CHR_TEST_PATTERN || ''}`,
    '-e', `CHR_VERSION=${process.env.CHR_VERSION || ''}`, '-e', `CHR_ZIP_SHA256=${process.env.CHR_ZIP_SHA256 || ''}`,
    IMAGE, 'bash', '/src/scripts/chr/in-docker.sh']));
}

docker(['rm', '-f', NAME], { stdio: 'ignore' });
const password = crypto.randomBytes(16).toString('hex');
const ports = ['2222', '8080', '8443'].flatMap((p) => ['-p', `127.0.0.1:1${p}:${p}`]);
if (docker(['run', '-d', '--name', NAME, ...common, ...ports, '-e', 'CHR_BIND=0.0.0.0', '-e', `MAYAK_LAB_PASSWORD=${password}`,
  IMAGE, 'bash', '/src/scripts/chr/in-docker.sh', 'serve'], { stdio: ['ignore', 'ignore', 'inherit'] }) !== 0) process.exit(1);
for (let i = 0; i < 180; i++) {
  const logs = spawnSync('docker', ['logs', NAME], { encoding: 'utf8' });
  const out = `${logs.stdout}${logs.stderr}`;
  if (out.includes('CHR serving')) {
    console.log('CHR ready on 127.0.0.1: SSH 12222, HTTP 18080, HTTPS 18443; accounts mayak-ro and mayak-rw');
    console.log(`MAYAK_LAB_PASSWORD=${password} CHR_SSH_PORT=12222 CHR_HTTP_PORT=18080 CHR_HTTPS_PORT=18443 CHR_REMOTE=1`);
    process.exit(0);
  }
  const state = spawnSync('docker', ['inspect', '-f', '{{.State.Running}}', NAME], { encoding: 'utf8' }).stdout.trim();
  if (state !== 'true') {
    console.error(out);
    console.error('the CHR container stopped');
    process.exit(1);
  }
  await sleep(2000);
}
console.error('the CHR did not come up in 6 minutes (docker logs mayak-chr)');
process.exit(1);
