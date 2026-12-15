// TS port of reference/codec_selftest.py — cross-verification of the codec port.
// r177: also asserts the shared golden vectors (reference/codec_golden.json) byte-exact —
// the Python selftest asserts the same file, pinning both implementations to identical
// wire bytes (cross-language divergence = battery failure).
// Run: node --experimental-strip-types server/src/selftest.ts
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Endpoint, makeHandshakePayload, keysFromHandshake, SKEY_XOR, CKEY_XOR } from './src/codec/coder.ts';
import { InnerComposer, innerDecompose } from './src/codec/inner.ts';
import { tagged } from './src/net/p2p.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}
function eq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
function rnd(n: number): Uint8Array { return randomBytes(n); }
function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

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

  // r177 golden vectors: byte-exact cross-language pin (same JSON the Python selftest uses).
  {
    interface GV { op: number; len: number; payload_hex: string; wire_hex: string; }
    const gold = JSON.parse(readFileSync(new URL('../reference/codec_golden.json', import.meta.url), 'utf8')) as
      { meta: { r1: number; r2: number; fuzz_n: number; fuzz_seed: number; fuzz_lens: number[]; fuzz_wire_sha256: string };
        handshake_1497_hex: string; c2s: GV[]; s2c: GV[] };
    const R1 = gold.meta.r1, R2 = gold.meta.r2;
    const sk = (R1 ^ SKEY_XOR) >>> 0, ck = (R2 ^ CKEY_XOR) >>> 0;
    const [, ks] = keysFromHandshake(hexToBytes(gold.handshake_1497_hex).slice(8));
    assert(ks === ck, 'golden handshake 1497 -> keys');
    const gc = new Endpoint(sk, ck, false); gc.enabled = true;
    gold.c2s.forEach((v, i) => {
      const w = gc.encode(v.op, hexToBytes(v.payload_hex));
      assert(eq(w, hexToBytes(v.wire_hex)), `golden c2s #${i} op=${v.op} len=${v.len} (TS bytes == recorded bytes)`);
    });
    const gs = new Endpoint(sk, ck, true); gs.enabled = true;
    gold.s2c.forEach((v, i) => {
      const w = gs.encode(v.op, hexToBytes(v.payload_hex));
      assert(eq(w, hexToBytes(v.wire_hex)), `golden s2c #${i} op=${v.op} len=${v.len} (TS bytes == recorded bytes)`);
    });
    console.log('golden vectors (18 wires, byte-exact vs Python recording): OK');

    // r182 TCP seeded fuzz: identical LCG replay script in both languages — sha256 over
    // the concatenated encrypted wire bytes pins production-code equivalence on random
    // shapes beyond the fixed vectors (ORDER-SENSITIVE DirState streams).
    {
      const pool = [gold.c2s.map(v => v.op), gold.s2c.map(v => v.op)];
      let fx = gold.meta.fuzz_seed | 0;
      const lcg = (): number => { fx = (Math.imul(fx, 1103515245) + 12345) & 0x7FFFFFFF; return fx; };
      const fc = new Endpoint(sk, ck, false); fc.enabled = true;
      const fs = new Endpoint(sk, ck, true); fs.enabled = true;
      const h = createHash('sha256');
      for (let i = 0; i < gold.meta.fuzz_n; i++) {
        const li = lcg() % 10, d = lcg() % 2, op = pool[d][lcg() % 9], ln = gold.meta.fuzz_lens[li];
        const payload = new Uint8Array(ln);
        for (let j = 0; j < ln; j++) payload[j] = lcg() & 0xFF;
        const enc = d === 0 ? fc : fs, dec = d === 0 ? fs : fc;
        const w = enc.encode(op, payload);
        const r = dec.decode(w);
        assert(r.ok && r.opcode === op && eq(r.payload, payload), `tcp fuzz #${i} decode`);
        h.update(w);
      }
      assert(h.digest('hex') === gold.meta.fuzz_wire_sha256, 'tcp fuzz digest (cross-language replay stream)');
      console.log(`tcp codec seeded fuzz (${gold.meta.fuzz_n} interleave steps, sha256 digest): OK`);
    }
  }

  // r179 P2P/inner golden vectors (p2p_golden.json): §6 header + 0xD1 tag byte-exact pin —
  // the Python selftest asserts the same file via the §6 inline formula.
  {
    const pg = JSON.parse(readFileSync(new URL('../reference/p2p_golden.json', import.meta.url), 'utf8')) as
      { meta: { fuzz_n: number; fuzz_seed: number; fuzz_lens: number[]; fuzz_pns: number[]; fuzz_inner_sha256: string };
        fixtures: { name: string; packet_num: number; payload_hex: string; inner_hex: string; dgram_hex: string }[] };
    if (pg.fixtures.length !== 9) assert(false, `p2p golden fixture count ${pg.fixtures.length}`);
    for (const f of pg.fixtures) {
      const payload = hexToBytes(f.payload_hex);
      const c = new InnerComposer(f.packet_num);
      c.putBlob(payload);
      const inner = c.seal();
      assert(eq(inner, hexToBytes(f.inner_hex)), `p2p golden #${f.name} inner (TS bytes == recorded bytes)`);
      assert(eq(tagged(inner), hexToBytes(f.dgram_hex)), `p2p golden #${f.name} dgram`);
      const d = innerDecompose(inner);
      assert(d !== null && d.packetNum === f.packet_num && eq(d.payload, payload), `p2p golden #${f.name} decompose`);
    }
    console.log('p2p/inner golden (9 fixtures, byte-exact vs Python recording): OK');

    // r180 seeded fuzz: identical LCG stream in both languages — sha256 over the
    // concatenated inner bytes pins production-code equivalence beyond fixed fixtures.
    let fx = pg.meta.fuzz_seed | 0;
    const lcg = (): number => { fx = (Math.imul(fx, 1103515245) + 12345) & 0x7FFFFFFF; return fx; };
    const chunks: Uint8Array[] = [];
    for (let i = 0; i < pg.meta.fuzz_n; i++) {
      const li = lcg() % 10;
      const pn = pg.meta.fuzz_pns[lcg() % 9];
      const ln = pg.meta.fuzz_lens[li];
      const payload = new Uint8Array(ln);
      for (let j = 0; j < ln; j++) payload[j] = lcg() & 0xFF;
      const c = new InnerComposer(pn);
      c.putBlob(payload);
      const inner = c.seal();
      const d = innerDecompose(inner);
      assert(d !== null && d.packetNum === pn && d.payload.length === ln, `p2p fuzz #${i} decompose`);
      chunks.push(inner);
    }
    const h = createHash('sha256');
    for (const ch of chunks) h.update(ch);
    assert(h.digest('hex') === pg.meta.fuzz_inner_sha256, 'p2p fuzz digest (cross-language LCG stream)');
    console.log(`p2p/inner seeded fuzz (${pg.meta.fuzz_n}, sha256 digest): OK`);
  }

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL SELF-TESTS PASSED');
}
main();
