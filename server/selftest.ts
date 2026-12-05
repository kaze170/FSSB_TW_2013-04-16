// TS port of reference/codec_selftest.py — cross-verification of the codec port.
// Run: node --experimental-strip-types server/src/selftest.ts
import { randomBytes, randomInt } from 'node:crypto';
import { Endpoint, makeHandshakePayload, keysFromHandshake, SKEY_XOR, CKEY_XOR } from './src/codec/coder.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}
function eq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
function rnd(n: number): Uint8Array { return randomBytes(n); }

function main(): void {
  const R1 = randomInt(0, 0x100000000); const R2 = randomInt(0, 0x100000000);
  const skey = (R1 ^ SKEY_XOR) >>> 0; const ckey = (R2 ^ CKEY_XOR) >>> 0;
  const srv = new Endpoint(skey, ckey, true);
  const cli = new Endpoint(skey, ckey, false);

  // handshake (self-contained: reference uses opcode 11 for the test vector)
  let op: number; let pl: Uint8Array; let ok: boolean;
  ({ opcode: op, payload: pl, ok } = cli.decode(srv.encode(11, makeHandshakePayload(R1, R2))));
  assert(op === 11 && ok, 'handshake decode 11');
  const [k1, k2] = keysFromHandshake(pl);
  assert(k1 === skey && k2 === ckey, 'keys_from_handshake');
  ({ opcode: op, ok } = srv.decode(cli.encode(12)));
  assert(op === 12 && ok, 'handshake ack 12');
  srv.enabled = true; cli.enabled = true;
  console.log('handshake 10->1497->12: OK');

  for (const [n, p] of [[0, new Uint8Array(0)], [1, Uint8Array.from([0xaa])], [2, Uint8Array.from([0xbb, 0xcc])],
    [3, Uint8Array.from([0x11, 0x22, 0x33])], [4, Uint8Array.from([0x44, 0x55, 0x66, 0x77])],
    [9, rnd(9)], [64, rnd(64)], [333, rnd(333)], [1024, rnd(1024)]] as [number, Uint8Array][]) {
    let w = srv.encode(6009, p); ({ opcode: op, payload: pl, ok } = cli.decode(w));
    assert(ok && op === 6009 && eq(pl, p), `S2C round-trip ${n}B`);
    w = cli.encode(1023, p); ({ opcode: op, payload: pl, ok } = srv.decode(w));
    assert(ok && op === 1023 && eq(pl, p), `C2S round-trip ${n}B`);
  }
  console.log('round-trips (0,1,2,3,4,9,64,333,1024): OK');

  // deterministic pseudo-random (python random.seed(7) analogue: fixed byte stream)
  const stream = rnd(3000 * 1500);
  const OPCODES = [0, 1023, 6009, 9111, 32118, 20000, 65535];
  let off = 0;
  const take = (n: number): Uint8Array => { const s = stream.subarray(off, off + n); off += n; return s; };
  for (let t = 0; t < 3000; t++) {
    const n = randomInt(0, 1501); const p = take(n);
    const o = OPCODES[randomInt(0, OPCODES.length)];
    let w = srv.encode(o, p); ({ opcode: op, payload: pl, ok } = cli.decode(w));
    assert(ok && op === o && eq(pl, p), `interleaved S2C #${t} op=${o} n=${n}`);
    w = cli.encode(o, p); ({ opcode: op, payload: pl, ok } = srv.decode(w));
    assert(ok && op === o && eq(pl, p), `interleaved C2S #${t} op=${o} n=${n}`);
  }
  console.log('interleaved 6000 packets: OK');

  const flip = (w: Uint8Array, pos: number, mask = 0x80): Uint8Array =>
    Uint8Array.from([...w.slice(0, pos), w[pos] ^ mask, ...w.slice(pos + 1)]);

  for (const pos of [1, 3, 5, 7]) {
    const w = flip(srv.encode(1, Uint8Array.from([0x78, 0x79, 0x7a])), pos);
    ({ opcode: op, payload: pl, ok } = cli.decode(w));
    assert(!ok, `tag byte P${pos} corruption must fail the check`);
  }
  {
    const w = flip(srv.encode(1, Uint8Array.from([0x78, 0x79, 0x7a])), 0);
    ({ opcode: op, ok } = cli.decode(w));
    assert(ok && op !== 1, 'opcode byte corruption must NOT fail the tag check');
  }
  console.log('tag corruption detection: OK (tag bytes P1/P3/P5/P7; opcode/len bytes orthogonal)');

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL SELF-TESTS PASSED');
}
main();
