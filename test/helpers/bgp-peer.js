// A minimal passive BGP-4 speaker (RFC 4271) for the CHR tests: it answers a
// router's OPEN with its own, keeps the session alive with KEEPALIVEs and
// ignores UPDATEs — enough for a real established session on the router,
// which the test can then drop (stop) and bring back (start). No routes are
// sent. Also usable by hand: node test/helpers/bgp-peer.js [port] [as].
import net from 'node:net';

const MARKER = Buffer.alloc(16, 0xff);

function message(type, body = Buffer.alloc(0)) {
  const len = Buffer.alloc(2);
  len.writeUInt16BE(19 + body.length);
  return Buffer.concat([MARKER, len, Buffer.from([type]), body]);
}

function open(as, holdTime, id) {
  const b = Buffer.alloc(10);
  b[0] = 4; // version
  b.writeUInt16BE(as, 1);
  b.writeUInt16BE(holdTime, 3);
  id.split('.').forEach((o, i) => { b[5 + i] = Number(o); });
  b[9] = 0; // no optional parameters
  return message(1, b);
}

export function bgpPeer({ port = 179, host = '0.0.0.0', as = 65001, id = '10.0.2.2', holdTime = 30 } = {}) {
  const sockets = new Set();
  let server = null;
  const state = { opens: 0, keepalives: 0 };
  const serve = (sock) => {
    sockets.add(sock);
    let buf = Buffer.alloc(0);
    let timer = null;
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 19) {
        const len = buf.readUInt16BE(16);
        if (buf.length < len) break;
        const type = buf[18];
        buf = buf.subarray(len);
        if (type === 1) { // OPEN: answer with ours, then keep alive
          state.opens++;
          sock.write(open(as, holdTime, id));
          sock.write(message(4));
          timer = setInterval(() => sock.write(message(4)), (holdTime / 3) * 1000);
        } else if (type === 4) {
          state.keepalives++;
        } else if (type === 3) { // NOTIFICATION: the router closes
          sock.destroy();
        }
      }
    });
    const done = () => { clearInterval(timer); sockets.delete(sock); };
    sock.on('close', done);
    sock.on('error', done);
  };
  return {
    state,
    start() {
      return new Promise((resolve, reject) => {
        server = net.createServer(serve);
        server.once('error', reject);
        server.listen(port, host, resolve);
      });
    },
    // stop drops every session at once (a TCP reset for the router)
    stop() {
      for (const s of sockets) s.destroy();
      sockets.clear();
      return new Promise((resolve) => (server ? server.close(() => resolve()) : resolve()));
    },
  };
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}` || process.argv[1]?.endsWith('bgp-peer.js')) {
  const peer = bgpPeer({ port: Number(process.argv[2] || 179), as: Number(process.argv[3] || 65001) });
  await peer.start();
  console.log(`BGP peer listening on ${process.argv[2] || 179}, AS ${process.argv[3] || 65001}`);
  setInterval(() => console.log(JSON.stringify(peer.state)), 10000);
}
