// `npm start`: runs the freshly built dist-go/mayak with the mock provider and
// the demo fleet, data in ./data (git-ignored). Stop with Ctrl+C.
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const exe = path.join(ROOT, 'dist-go', process.platform === 'win32' ? 'mayak.exe' : 'mayak');
const child = spawn(exe, ['serve', '--provider', 'mock', '--seed-demo', '--data-dir', path.join(ROOT, 'data')], { stdio: 'inherit' });
child.on('exit', (code) => process.exit(code ?? 0));
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => child.kill(sig));
