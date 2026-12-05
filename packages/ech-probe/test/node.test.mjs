import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { Duplex } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { EchProbeError, parseEchConfigList, probeEch, probeWithConnect } from '@superdoh/ech-probe';
import { parseEchConfigList as parseConfigSubpath } from '@superdoh/ech-probe/config';
import {
  parseTrustAnchors,
  probeEch as probeEchPolymorphic,
  probeEchVerified,
} from '@superdoh/ech-probe/verified';
import { runSuite } from './suite.mjs';
import { decode, makeFlight, readClientHello, splitTlsRecords, verifyClientFinish } from './support.mjs';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(testDir, 'fixtures');

const meta = JSON.parse(await fs.readFile(path.join(fixturesDir, 'meta.json'), 'utf8'));
const certificates = JSON.parse(await fs.readFile(path.join(fixturesDir, 'certificates.json'), 'utf8'));
const rawEch = decode(meta.base64);

async function startTlsServer(handler, host = '127.0.0.1') {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
    void Promise.resolve(handler(socket)).catch(() => {
      socket.destroy();
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, resolve);
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  return {
    host,
    port: addr.port,
    sockets,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

function readOneTlsRecord(socket) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= 5) {
        const len = (buf[3] << 8) | buf[4];
        if (buf.length >= 5 + len) {
          cleanup();
          resolve({ record: new Uint8Array(buf.subarray(0, 5 + len)), rest: new Uint8Array(buf.subarray(5 + len)) });
        }
      }
    };
    const onError = (err) => { cleanup(); reject(err); };
    const onEnd = () => { cleanup(); reject(new Error('EOF before complete TLS record')); };
    const cleanup = () => {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
    };
    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
  });
}

function collectRemainingBytes(socket, initial = new Uint8Array(0)) {
  return new Promise((resolve) => {
    const chunks = initial.length > 0 ? [Buffer.from(initial)] : [];
    socket.on('data', (c) => chunks.push(c));
    socket.once('close', () => resolve(new Uint8Array(Buffer.concat(chunks))));
  });
}

describe('@superdoh/ech-probe offline suite (Node.js)', () => {
  it('passes all 60 offline TLS 1.3, crypto, SPKI, X.509 certificate, audit regression, and transport tests', async () => {
    const result = await runSuite({ meta, certificates });
    assert.equal(result.failed, 0);
    assert.equal(result.passed, 60);
  });

  it('subpath exports work consistently across ., /verified, and /config', () => {
    assert.equal(parseEchConfigList(rawEch).base64, meta.base64);
    assert.equal(parseConfigSubpath(rawEch).base64, meta.base64);
    const roots = parseTrustAnchors();
    assert.ok(roots.length >= 100);
  });
});

describe('@superdoh/ech-probe real loopback node:net TCP tests', () => {
  it('completes unverified probeEch and verified probeEchVerified over real TCP sockets and validates client Finished', async () => {
    let clientFinishedRecords = [];
    let lastHello = null;
    let lastFlight = null;
    let closeDone = Promise.resolve();

    const srv = await startTlsServer(async (socket) => {
      const { record: chWire, rest } = await readOneTlsRecord(socket);
      lastHello = readClientHello(chWire);
      lastFlight = await makeFlight(lastHello, rawEch, { certificates });
      closeDone = collectRemainingBytes(socket, rest).then((tail) => {
        clientFinishedRecords = splitTlsRecords(tail);
      });
      socket.write(lastFlight.wire);
    });

    try {
      // 1. Fast zero-PKI probeEch from main entrypoint
      const fast = await probeEch({
        hostname: '127.0.0.1',
        port: srv.port,
        serverName: 'example.test',
        alpn: ['h2', 'http/1.1'],
        timeoutMs: 3000,
      });
      assert.equal(fast.authenticated, false);
      assert.equal(fast.handshakeComplete, true);
      assert.equal(fast.target, '127.0.0.1');
      assert.equal(fast.port, srv.port);
      assert.equal(fast.serverName, 'example.test');
      assert.equal(fast.configs.length, 10);
      assert.equal(fast.base64, meta.base64);
      assert.deepEqual(lastHello.alpn, ['h2', 'http/1.1']);
      await closeDone;
      await verifyClientFinish(lastHello, lastFlight, clientFinishedRecords);

      // 2. Authenticated probeEchVerified from /verified entrypoint
      const verified = await probeEchVerified({
        hostname: '127.0.0.1',
        port: srv.port,
        serverName: 'example.test',
        caCertificates: [certificates.rootPem],
        timeoutMs: 3000,
      });
      assert.equal(verified.authenticated, true);
      assert.equal(verified.handshakeComplete, true);
      assert.equal(verified.configs.length, 10);
      assert.equal(verified.base64, meta.base64);
      await closeDone;
      await verifyClientFinish(lastHello, lastFlight, clientFinishedRecords);

      // 3. Polymorphic probeEch from /verified entrypoint
      const polyUnverified = await probeEchPolymorphic({
        hostname: '127.0.0.1',
        port: srv.port,
        serverName: 'not-used.example',
        timeoutMs: 3000,
      });
      assert.equal(polyUnverified.authenticated, false);
      await closeDone;

      const polyVerified = await probeEchPolymorphic({
        hostname: '127.0.0.1',
        port: srv.port,
        serverName: 'a.example.test',
        verifyCertificate: true,
        caCertificates: [certificates.rootPem],
        timeoutMs: 3000,
      });
      assert.equal(polyVerified.authenticated, true);
      await closeDone;

      // 4. Verified mode rejects hostname mismatch & unknown CA over real TCP
      await assert.rejects(
        () =>
          probeEchVerified({
            hostname: '127.0.0.1',
            port: srv.port,
            serverName: 'wrong.example',
            caCertificates: [certificates.rootPem],
            timeoutMs: 3000,
          }),
        (err) => err instanceof EchProbeError && err.code === 'HOSTNAME',
      );
      await closeDone;

      await assert.rejects(
        () =>
          probeEchVerified({
            hostname: '127.0.0.1',
            port: srv.port,
            serverName: 'example.test',
            timeoutMs: 3000,
          }),
        (err) => err instanceof EchProbeError && err.code === 'CERTIFICATE',
      );
      await closeDone;
    } finally {
      await srv.close();
    }
  });

  it('handles fragmented/dripped TLS 1.3 flight & backpressure over real TCP', async () => {
    const srv = await startTlsServer(async (socket) => {
      const { record: chWire } = await readOneTlsRecord(socket);
      const hello = readClientHello(chWire);
      const flight = await makeFlight(hello, rawEch, {
        certificates,
        fragmentServerHello: true,
        fragmentHandshake: true,
        fragmentCertificate: true,
        padding: 13,
      });
      // Drip in tiny 29-byte TCP chunks with small delays to exercise incremental reading & backpressure
      for (let i = 0; i < flight.wire.length; i += 29) {
        if (socket.destroyed) break;
        const ok = socket.write(flight.wire.subarray(i, i + 29));
        if (!ok) {
          await new Promise((r) => socket.once('drain', r));
        }
        if (i % (29 * 8) === 0) {
          await new Promise((r) => setTimeout(r, 1));
        }
      }
    });

    try {
      const result = await probeEchVerified({
        hostname: '127.0.0.1',
        port: srv.port,
        serverName: 'example.test',
        caCertificates: [certificates.rootPem],
        timeoutMs: 5000,
      });
      assert.equal(result.authenticated, true);
      assert.equal(result.configs.length, 10);
      assert.ok(result.bytesReceived > 1500);
    } finally {
      await srv.close();
    }
  });

  it('handles timeout, AbortSignal, early server close (TRUNCATED), and connection refused (IO) over real TCP', async () => {
    // 1. Stalled server -> TIMEOUT & server sees socket close
    let closedByClientOnTimeout = false;
    const stallSrv = await startTlsServer((socket) => {
      socket.resume();
      socket.once('close', () => { closedByClientOnTimeout = true; });
    });
    try {
      await assert.rejects(
        () => probeEch({ hostname: '127.0.0.1', port: stallSrv.port, serverName: 'example.test', timeoutMs: 250 }),
        (err) => err instanceof EchProbeError && err.code === 'TIMEOUT',
      );
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(closedByClientOnTimeout, true);

      // 2. AbortSignal mid-flight -> ABORTED & server sees socket close
      let closedByClientOnAbort = false;
      stallSrv.sockets.clear();
      const ac = new AbortController();
      const abortSrv = await startTlsServer((socket) => {
        socket.resume();
        socket.once('close', () => { closedByClientOnAbort = true; });
        setTimeout(() => ac.abort(), 50);
      });
      try {
        await assert.rejects(
          () => probeEch({ hostname: '127.0.0.1', port: abortSrv.port, serverName: 'example.test', timeoutMs: 3000, signal: ac.signal }),
          (err) => err instanceof EchProbeError && err.code === 'ABORTED',
        );
        await new Promise((r) => setTimeout(r, 50));
        assert.equal(closedByClientOnAbort, true);
      } finally {
        await abortSrv.close();
      }
    } finally {
      await stallSrv.close();
    }

    // 3. Server closes immediately after ClientHello -> TRUNCATED
    const eofSrv = await startTlsServer(async (socket) => {
      await readOneTlsRecord(socket);
      socket.end();
    });
    try {
      await assert.rejects(
        () => probeEch({ hostname: '127.0.0.1', port: eofSrv.port, serverName: 'example.test', timeoutMs: 3000 }),
        (err) => err instanceof EchProbeError && err.code === 'TRUNCATED',
      );
    } finally {
      await eofSrv.close();
    }

    // 4. Connection refused (closed port) -> IO
    const tempSrv = await startTlsServer(() => {});
    const closedPort = tempSrv.port;
    await tempSrv.close();
    await assert.rejects(
      () => probeEch({ hostname: '127.0.0.1', port: closedPort, serverName: 'example.test', timeoutMs: 3000 }),
      (err) => err instanceof EchProbeError && err.code === 'IO',
    );
  });

  it('connects to bracketed IPv6 loopback [::1] when IPv6 loopback is available', async () => {
    const canUseIpv6Loopback = await new Promise((resolve) => {
      const probeServer = net.createServer((sock) => sock.end());
      probeServer.once('error', () => resolve(false));
      probeServer.listen(0, '::1', () => {
        const addr = probeServer.address();
        const port = addr && typeof addr === 'object' ? addr.port : 0;
        const client = net.connect({ host: '::1', port }, () => {
          client.destroy();
          probeServer.close(() => resolve(true));
        });
        client.once('error', () => {
          client.destroy();
          probeServer.close(() => resolve(false));
        });
      });
    });

    if (!canUseIpv6Loopback) {
      // OS blocks ::1 bind or outbound connect (e.g. IPv4-only container or Windows WFP IPv6 filter);
      // still verify bracketed IPv6 target normalization via probeWithConnect over 127.0.0.1.
      const srv = await startTlsServer(async (socket) => {
        const { record: chWire } = await readOneTlsRecord(socket);
        const hello = readClientHello(chWire);
        const flight = await makeFlight(hello, rawEch, { certificates });
        socket.write(flight.wire);
      }, '127.0.0.1');
      try {
        let capturedHost = '';
        const res = await probeWithConnect(
          ({ hostname }) => {
            capturedHost = hostname;
            const raw = net.connect({ host: '127.0.0.1', port: srv.port });
            const web = Duplex.toWeb(raw);
            return {
              readable: web.readable,
              writable: web.writable,
              opened: new Promise((r, j) => {
                raw.once('connect', () => r({}));
                raw.once('error', j);
              }),
              closed: new Promise((r) => raw.once('close', () => r())),
              close: () => raw.destroy(),
            };
          },
          { hostname: '[::1]', port: srv.port, serverName: 'example.test', timeoutMs: 3000 },
        );
        assert.equal(capturedHost, '::1');
        assert.equal(res.target, '::1');
        assert.equal(res.configs.length, 10);
      } finally {
        await srv.close();
      }
      return;
    }

    const srv = await startTlsServer(async (socket) => {
      const { record: chWire } = await readOneTlsRecord(socket);
      const hello = readClientHello(chWire);
      const flight = await makeFlight(hello, rawEch, { certificates });
      socket.write(flight.wire);
    }, '::1');

    try {
      const res = await probeEch({
        hostname: '[::1]',
        port: srv.port,
        serverName: 'example.test',
        timeoutMs: 3000,
      });
      assert.equal(res.target, '::1');
      assert.equal(res.authenticated, false);
      assert.equal(res.configs.length, 10);
    } finally {
      await srv.close();
    }
  });
});
