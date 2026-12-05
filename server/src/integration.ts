// Integration test: client (reference codec, is_server=false) <-> server TcpSession
// over in-memory pipes. Validates the full §4 handshake + ALIVE + router dispatch.
// Run: node --experimental-strip-types server/src/integration.ts
import { randomInt } from 'node:crypto';
import { Endpoint, plainWire, keysFromHandshake, SKEY_XOR, CKEY_XOR } from './codec/coder.ts';
import { TcpFramer } from './codec/frame.ts';
import { TcpSession, HANDSHAKE_S2C } from './transport/tcpSession.ts';
import { Router } from './handlers/router.ts';
import { ALIVE_OPCODE, ALIVE_TIMEOUT_MS, AliveManager, parseErrReport } from './net/alive.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}

async function main(): Promise<void> {
  const serverLog: string[] = [];

  // --- server side (TcpSession) ---
  const router = new Router();
  router.on(ALIVE_OPCODE, (_op, _payload, s) => s.send(ALIVE_OPCODE)); // echo
  router.on(32118, (_op, payload) => {
    const r = parseErrReport(payload);
    if (r) serverLog.push(`errReport op=${r.op} sent=${r.sent} wsa=${r.wsaErr}`);
  });
  router.on(29999, (_op, payload) => { serverLog.push(`big-recv ${payload.length}B tail=${payload[payload.length - 1]}`); });
  let destroyed = false;

  // --- client side (reference codec, driven through TcpFramer) ---
  const R1 = randomInt(0, 0x100000000); const R2 = randomInt(0, 0x100000000);
  const skey = (R1 ^ SKEY_XOR) >>> 0; const ckey = (R2 ^ CKEY_XOR) >>> 0;
  let cli = new Endpoint(skey, ckey, false); // rebuilt from server 1497 below
  const clientGot: { opcode: number; payload: Uint8Array; ok: boolean }[] = [];
  const clientFramer = new TcpFramer(
    (head8) => cli.peekLen(head8),
    (wire) => { const d = cli.decode(wire); clientGot.push(d); },
  );

  // server rand queue: server must pick the SAME R1/R2 the test's client derives
  const randQueue = [R1, R2];
  const session = new TcpSession(
    (data) => clientFramer.feed(data),        // all server output -> client framer
    () => { destroyed = true; },
    router.dispatch,
    (m) => serverLog.push(m),
    () => (randQueue.length ? (randQueue.shift() as number) : 0xdeadbeef),
  );

  // 1. client -> server: plain hello 10 -> server sends plain 1497 (16B)
  session.onData(plainWire(10));
  assert(clientGot.length === 1 && clientGot[0].opcode === HANDSHAKE_S2C, 'server sent plain 1497');
  assert(clientGot[0].payload.length === 16, '1497 payload is 16B');
  {
    const [k1, k2] = keysFromHandshake(clientGot[0].payload);
    assert(k1 === skey && k2 === ckey, 'client derives matching skey/ckey from 1497');
    cli = new Endpoint(k1, k2, false);        // rebuild client codec from server payload
    cli.enabled = true;                        // client enables decode after 1497 (§4 step 3)
  }

  // 2. client -> server: plain ack 12
  session.onData(plainWire(12));
  assert(session.state === 'ENCRYPTED', 'server state ENCRYPTED after ack 12');

  // 3. encrypted ALIVE round-trip (client sends, server echoes)
  session.onData(cli.encode(ALIVE_OPCODE));
  assert(clientGot.length === 2 && clientGot[1].opcode === ALIVE_OPCODE && clientGot[1].ok,
    'server echoed ALIVE (encrypted)');

  // 4. errReport 32118 parse: [u16 op][u32 sent][u32 WSAerr]
  const rep = new Uint8Array(10);
  rep[0] = 6069 & 0xff; rep[1] = 6069 >>> 8;
  rep[2] = 0x11; rep[6] = 0x27; // WSAErr 39
  session.onData(cli.encode(32118, rep));
  assert(serverLog.some((m) => m.includes('op=6069')), `32118 parsed (op=6069)`);

  // 6. login flow (§13.4 item 3): 1031 → 1004 + 1497(0) (spec §9.1)
  const cert = new Uint8Array(172);
  cert.set(new TextEncoder().encode('TestUser'), 70);
  cert.set(Uint8Array.from({ length: 37 }, (_, i) => (i + 1) & 0xff), 118);
  session.onData(cli.encode(1031, cert));
  assert(clientGot.length === 4 && clientGot[2].opcode === 1004, `got 1004 (frames=${clientGot.length})`);
  assert(clientGot[2].payload.length === 39 + 16 + 37 + 1, `1004 length ${clientGot[2].payload.length}`);
  {
    const dv = new DataView(clientGot[2].payload.buffer,
      clientGot[2].payload.byteOffset, clientGot[2].payload.byteLength);
    assert(dv.getInt32(0, true) === 0, '1004 resultCode==0');
    const name = new TextDecoder().decode(clientGot[2].payload.slice(4, 25)).replace(/\0+$/, '');
    assert(name === 'TestUser', `1004 echoes userName "${name}"`);
  }
  assert(clientGot[3].opcode === 1497, 'got app-layer 1497');

  // 7. friend flow: 3407 ack -> 3408 with attached MD5 (spec §9.1)
  session.onData(cli.encode(3407));
  assert(clientGot.length === 5 && clientGot[4].opcode === 3408, `got 3408 (frames=${clientGot.length})`);
  {
    const p = clientGot[4].payload;
    const n = p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24);
    assert(n >= 1, `3408 count=${n}`);
    const rec = p.slice(4, 55);
    const hexField = new TextDecoder().decode(p.slice(55, 87));
    const { createHash } = await import('node:crypto');
    assert(hexField === createHash('md5').update(rec).digest('hex'), '3408 md5 matches record');
  }

  // 7.5 r49 boundary: oversized payloads (>8KB app payload, within inner cap 0x4000-5
  //     and ring 0x8000) are received intact; session survives (§15.3 #2)
  for (const size of [9000, 16000]) {
    const before = serverLog.length;
    const big = new Uint8Array(size).fill(0x5a);
    session.onData(cli.encode(29999, big));
    assert(serverLog.slice(before).some((m) => m.includes(`big-recv ${size}B tail=90`)),
      `${size}B payload received intact`);
    assert(!destroyed, `session alive after ${size}B frame`);
  }

  // 8. seq mismatch -> destroy (§13.5)
  const w = cli.encode(5057, new Uint8Array(0));
  const corrupted = Uint8Array.from(w);
  corrupted[3] ^= 0x80; // layout A tag bytes = P0/P3/P2/P5
  session.onData(corrupted);
  assert(destroyed, 'tag mismatch -> destroy');

  // 9. client framer handled the multi-frame stream in order
  // (corrupted frame destroyed the server -> no further frames)
  assert(clientGot.length === 5, `client received exactly 5 frames (got ${clientGot.length})`);
  assert(clientGot[0].opcode === HANDSHAKE_S2C, 'client first frame = 1497');

  // 10/11. r53 §15.3 #2: >ring rejection + three concurrent sessions.
  // Fresh sessions (the one above was destroyed by the seq-mismatch test).
  const makeSession = () => {
    const R1 = randomInt(0, 0x100000000); const R2 = randomInt(0, 0x100000000);
    const sk = (R1 ^ SKEY_XOR) >>> 0; const ck = (R2 ^ CKEY_XOR) >>> 0;
    let c = new Endpoint(sk, ck, false);
    const got: { opcode: number; payload: Uint8Array; ok: boolean }[] = [];
    const fr = new TcpFramer((h8) => c.peekLen(h8), (w) => got.push(c.decode(w)));
    const rq = [R1, R2];
    let dead = false;
    const s = new TcpSession(
      (d) => fr.feed(d),
      () => { dead = true; },
      router.dispatch,
      (m) => serverLog.push(m),
      () => (rq.length ? (rq.shift() as number) : 0xfeedface),
    );
    s.onData(plainWire(10));
    const [k1, k2] = keysFromHandshake(got[0].payload);
    c = new Endpoint(k1, k2, false);
    c.enabled = true;
    s.onData(plainWire(12));
    return { session: s, cli: c, got, destroyed: () => dead };
  };

  // 7.7 three concurrent sessions coexist (handshake ×3, ALIVE echo each, big frame on one)
  {
    const A2 = makeSession();
    const B2 = makeSession();
    const C2 = makeSession();
    A2.session.onData(A2.cli.encode(ALIVE_OPCODE));
    B2.session.onData(B2.cli.encode(ALIVE_OPCODE));
    C2.session.onData(C2.cli.encode(ALIVE_OPCODE));
    assert(A2.got.some(f => f.opcode === ALIVE_OPCODE) && B2.got.some(f => f.opcode === ALIVE_OPCODE)
      && C2.got.some(f => f.opcode === ALIVE_OPCODE), 'three concurrent sessions: ALIVE echo each');
    const before = serverLog.length;
    B2.session.onData(B2.cli.encode(29999, new Uint8Array(20000).fill(0x5a)));
    assert(serverLog.slice(before).some(m => m.includes('big-recv 20000B tail=90')),
      'one of three sessions receives 20000B intact');
    assert(!B2.destroyed(), 'session alive after 20000B (within ring 0x7fff)');

    // 7.6 giant frame: body 40000 -> 8+40000 > ring 0x7fff -> ring full -> destroy (this session only)
    B2.session.onData(B2.cli.encode(29999, new Uint8Array(40000).fill(0x5a)));
    assert(B2.destroyed(), '7.6: 40008B frame (> ring 0x7fff) -> destroy');
    assert(serverLog.some(m => m.includes('ring full -> destroy')), '7.6: "ring full -> destroy" logged');
    const n = A2.got.length;
    A2.session.onData(A2.cli.encode(ALIVE_OPCODE));
    assert(!A2.destroyed() && A2.got.length > n && A2.got[A2.got.length - 1].opcode === ALIVE_OPCODE,
      'sibling session unaffected by ring-overflow destroy');
  }

  // 7.8 r57 ALIVE kick path with injected clock (§5.2 r54 contract):
  // stale (>120s since last received 20000) -> kicked; fresh -> 20000 push.
  {
    let clock = 1_000_000;
    const kicked: string[] = [];
    const mkFake = (name: string, lastAliveAt: number) =>
      ({ name, lastAliveAt, sent: 0, send(this: any) { this.sent++; } });
    const stale = mkFake('stale', clock - ALIVE_TIMEOUT_MS - 1);
    const fresh = mkFake('fresh', clock - 1_000);
    const set = new Set<any>([stale, fresh]);
    const mgr2 = new AliveManager(set,
      (s: any) => { kicked.push(s.name); set.delete(s); }, () => {}, () => clock);
    mgr2.tick();
    assert(kicked.length === 1 && kicked[0] === 'stale', '7.8: stale session kicked (>120s)');
    assert(stale.sent === 0 && fresh.sent === 1, '7.8: fresh session got 20000 push, stale did not');
    // received 20000 refreshes lastAliveAt (client behaviour mirrored server-side) -> survives later sweeps
    fresh.lastAliveAt = clock;
    clock += ALIVE_TIMEOUT_MS + 5_000;
    mgr2.tick();
    assert(kicked.length === 2 && kicked[1] === 'fresh' && fresh.sent === 1,
      '7.8: >120s without receiving 20000 -> kicked; no push after kick');
  }

  // 7.9 r61 reconnect family (§9.1): duplicate login -> OLD session receives
  // S→C 1004 [i32 -18] (4B payload; client-side: flag +0x19C1=1 + sub_C6E5C0 teardown,
  // popup T_MSG_ENTH_001; room dispatcher sub_A37FD0 and lobby sub_5F0CD0 identical,
  // payload is 4B — r61 verdict, earlier [i32][u32] note corrected) then server closes it;
  // new session keeps operating. Wire = same 1004 opcode, error-code layout (§9.1).
  {
    const mkPair = () => {
      const R1 = randomInt(0, 0x100000000), R2 = randomInt(0, 0x100000000);
      const sk = (R1 ^ SKEY_XOR) >>> 0, ck = (R2 ^ CKEY_XOR) >>> 0;
      const queue = [R1, R2];
      let ep = new Endpoint(sk, ck, false);
      const got: { opcode: number; payload: Uint8Array; ok: boolean }[] = [];
      const fr = new TcpFramer(
        (head8) => ep.peekLen(head8),
        (wire) => { const d = ep.decode(wire); got.push(d); },
      );
      let gone = false;
      const sess = new TcpSession(
        (data) => fr.feed(data),
        () => { gone = true; },
        router.dispatch,
        (m) => serverLog.push(m),
        () => (queue.length ? (queue.shift() as number) : 0xdeadbeef),
      );
      return {
        sess, got,
        get gone() { return gone; },
        send: (op: number, p?: Uint8Array) => sess.onData(ep.encode(op, p)),
        handshakeAndLogin(name: string) {
          sess.onData(plainWire(10));
          const hs = got[got.length - 1];
          const [k1, k2] = keysFromHandshake(hs.payload);
          assert(k1 === sk && k2 === ck, '7.9 handshake keys derive symmetric');
          ep = new Endpoint(k1, k2, false); ep.enabled = true;
          sess.onData(plainWire(12));
          const cert = new Uint8Array(172);
          cert.set(new TextEncoder().encode(name), 70);
          cert.set(Uint8Array.from({ length: 37 }, (_, i) => (i + 1) & 0xff), 118);
          sess.onData(ep.encode(1031, cert));
        },
      };
    };
    const A9 = mkPair(); A9.handshakeAndLogin('DupUser');
    const aBase = A9.got.length;
    assert(aBase >= 3 && A9.got[aBase - 2].opcode === 1004 && A9.got[aBase - 1].opcode === 1497,
      '7.9: first login 1004 + 1497');
    const B9 = mkPair(); B9.handshakeAndLogin('DupUser');
    const bBase = B9.got.length;
    assert(bBase >= 3 && B9.got[bBase - 2].opcode === 1004 && B9.got[bBase - 1].opcode === 1497,
      '7.9: duplicate login succeeds (new session normal)');
    const kick = A9.got[aBase];
    assert(!!kick && kick.opcode === 1004 && kick.payload.length === 4,
      '7.9: old session receives 1004 with 4B payload');
    assert(!!kick && new DataView(kick.payload.buffer, kick.payload.byteOffset,
      kick.payload.byteLength).getInt32(0, true) === -18, '7.9: kick code = -18 (T_MSG_ENTH_001)');
    await new Promise((r) => setTimeout(r, 120));   // server closes old session 50ms after push
    assert(A9.gone, '7.9: old session closed after kick push');
    assert(!B9.gone, '7.9: new session stays open');
    B9.send(3407);
    assert(B9.got[B9.got.length - 1].opcode === 3408, '7.9: new session still dispatches (3407->3408)');
  }

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL INTEGRATION TESTS PASSED');
}
await main();
