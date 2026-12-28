// Queue 43: the helpers' deadlines hold while the wall clock jumps (in WSL it
// moves by 18 s and back): a server still gets its real 15 seconds to start,
// waitFor its real time — no less and no more.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { startServer, waitFor } from '../helpers/server.js';

async function withJumpingClock(step, fn) {
  const real = Date.now;
  let offset = 0;
  Date.now = () => { offset += step; return real() + offset; };
  try { return await fn(); } finally { Date.now = real; }
}

test('queue 43: a clock that jumps forward does not end a start or a wait early', async () => {
  await withJumpingClock(20000, async () => {
    const srv = await startServer({});
    await srv.stop();
    let n = 0;
    assert.equal(await waitFor(() => ++n === 4, 5000, 20), true);
  });
});

test('queue 43: a clock that jumps back does not make a wait endless', async () => {
  await withJumpingClock(-20000, async () => {
    const began = performance.now();
    await assert.rejects(waitFor(() => false, 300, 20), /timed out/);
    assert.ok(performance.now() - began < 5000);
  });
});
