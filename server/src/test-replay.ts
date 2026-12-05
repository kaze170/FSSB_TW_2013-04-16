// Replay player test (r85 P2-15, spec §11): FSRE decode (store.matchResult) →
// ReplayPlayer 9005 sequence over a real ObserverHost (order / stop / loop).
// Run: node --experimental-strip-types src/test-replay.ts
import { Socket, createServer } from 'node:net';
import { Endpoint, plainWire, keysFromHandshake } from './codec/coder.ts';
import { HANDSHAKE_S2C } from './transport/tcpSession.ts';
import { TcpFramer } from './codec/frame.ts';
import { innerDecompose } from './codec/inner.ts';
import { ObserverHost } from './net/observer.ts';
import { ReplayPlayer } from './net/replay.ts';
import { Store } from './state/store.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
  else console.log(`ok: ${msg}`);
}
function tick(ms: number): Promise<void> { return new Promise((res) => setTimeout(res, ms)); }

interface Frame { opcode: number; payload: Uint8Array; ok: boolean; }

/** minimal observer client — same handshake as test-observer ObsClient */
class ObsClient {
  private endpoint: Endpoint | null = null;
  private framer: TcpFramer;
  private socket = new Socket();
  got: Frame[] = [];
  connected: Promise<void>;
  constructor(port: number) {
    this.connected = new Promise((res) => { this.socket.once('connect', res as any); });
    this.socket.connect(port, '127.0.0.1');
    this.framer = new TcpFramer(
      (head8) => (this.endpoint ? this.endpoint.peekLen(head8) : 16),
      (wire) => this.onWire(wire),
    );
    this.socket.on('data', (b: Buffer) => this.framer.feed(new Uint8Array(b)));
    this.socket.on('error', () => {});
  }
  private onWire(wire: Uint8Array): void {
    if (!this.endpoint) {
      const opcode = wire[4] | (wire[5] << 8);
      this.got.push({ opcode, payload: wire.slice(8), ok: true });
      return;
    }
    this.got.push(this.endpoint.decode(wire));
  }
  async login(): Promise<void> {
    await this.connected;
    this.socket.write(Buffer.from(plainWire(10)));
    await tick(30);
    const hello = this.got.find((f) => f.opcode === HANDSHAKE_S2C);
    assert(!!hello, 'replay client: handshake reply');
    const [k1, k2] = keysFromHandshake(hello!.payload);
    this.endpoint = new Endpoint(k1, k2, false);
    this.endpoint.enabled = true;
    this.socket.write(Buffer.from(plainWire(12)));
    await tick(30);
  }
  send(opcode: number, payload: Uint8Array = new Uint8Array(0)): void {
    this.socket.write(Buffer.from(this.endpoint!.encode(opcode, payload)));
  }
  close(): void { this.socket.destroy(); }
}

async function main(): Promise<void> {
  // ── §1 store FSRE decode: record → matchResult(id) roundtrip ──────────────
  const st = Store.openInMemory();
  const frames = [
    { op: 8304, payload: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]) },
    { op: 8064, payload: new Uint8Array([0xAA, 0xBB]) },
    { op: 7019, payload: new Uint8Array(8) },
  ];
  const id = st.recordMatchResult(9, 4, 21, 14, frames);
  const row = st.matchResult(id);
  assert(!!row && row.frames.length === 3, `matchResult(${id}) decodes 3 frames`);
  assert(!!row && row.frames[0].op === 8304 &&
    Buffer.from(row.frames[0].payload).equals(Buffer.from(frames[0].payload)),
    'matchResult frame[0] op+payload roundtrip');
  assert(!!row && row.frames.map((f) => f.op).join() === '8304,8064,7019', 'frame order preserved');
  assert(!!row && row.roomId === 9 && row.scoreA === 21 && row.scoreB === 14, 'row meta fields');
  assert(st.matchResult(9999) === undefined, 'matchResult(missing) -> undefined');
  assert(st.matchResults().length === 1 &&
    st.matchResults()[0].frames.length === row!.frames.length, 'matchResults() consistent');

  // ── §2 ReplayPlayer over real ObserverHost: 9005 sequence in order ────────
  const port: number = await new Promise((res) => {
    const s = createServer(); s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as any).port; s.close(() => res(p));
    });
  });
  const host = new ObserverHost(port, () => {});
  host.start();
  await tick(50);
  const C = new ObsClient(port);
  await C.login();
  C.send(9000);
  await tick(30);

  const player = new ReplayPlayer(host, () => {});
  assert(!player.playing && player.progress === null, 'player idle at construction');
  player.play(frames, { intervalMs: 25 });
  assert(player.playing && player.progress!.total === 3, 'playing + progress.total=3');
  await tick(200);
  {
    const got9005 = C.got.filter((f) => f.opcode === 9005);
    assert(got9005.length === 3, `3 x 9005 received (got ${got9005.length})`);
    const iops = got9005.map((f) => innerDecompose(f.payload.subarray(5))!.packetNum);
    assert(iops.join() === '8304,8064,7019', `9005 inner op order ${iops}`);
    const d0 = innerDecompose(got9005[0].payload.subarray(5))!;
    assert(Buffer.from(d0.payload).equals(Buffer.from(frames[0].payload)),
      '9005 inner payload roundtrip');
    assert(!player.playing && player.progress === null, 'player idle after done');
  }

  // ── §3 stop() mid-play halts the sequence ─────────────────────────────────
  const many = Array.from({ length: 40 }, (_, i) =>
    ({ op: 8064, payload: new Uint8Array([i & 0xFF]) }));
  C.got.length = 0;
  player.play(many, { intervalMs: 30 });
  await tick(120);                       // ~4 frames in
  assert(player.playing, '§3 still playing at t=120ms');
  player.stop();
  const atStop = C.got.filter((f) => f.opcode === 9005).length;
  assert(atStop >= 2 && atStop < 40, `stopped mid-play (${atStop} frames sent)`);
  await tick(120);
  assert(C.got.filter((f) => f.opcode === 9005).length === atStop, 'no frames after stop()');
  assert(!player.playing, 'player idle after stop()');

  // ── §4 loop: wraps until stop() (soak/stress mode) ────────────────────────
  C.got.length = 0;
  player.play(frames, { intervalMs: 20, loop: true });
  await tick(300);                       // 3 frames/60ms → ~15 frames if looping
  const looped = C.got.filter((f) => f.opcode === 9005).length;
  assert(looped >= 6, `loop keeps sending (${looped} frames over 300ms)`);
  const iops = C.got.filter((f) => f.opcode === 9005)
    .map((f) => innerDecompose(f.payload.subarray(5))!.packetNum);
  assert(iops[0] === 8304 && iops[3] === 8304, 'loop wraps back to frame[0]');
  player.stop();
  assert(!player.playing, 'loop stopped');

  // ── §4.5 r88 FSRE v2: timed schedule honors original deltas (clamped) ─────
  {
    const tframes = [
      { op: 8064, payload: new Uint8Array([1]), time: 1000 },
      { op: 8064, payload: new Uint8Array([2]), time: 1150 },   // 150ms delta
      { op: 8064, payload: new Uint8Array([3]), time: 1350 },   // 200ms delta
    ];
    C.got.length = 0;
    player.play(tframes);                    // all frames carry time -> timed mode
    await tick(250);
    assert(C.got.filter((f) => f.opcode === 9005).length === 2,
      'timed: 2 frames by t=250ms (150ms delta honored)');
    await tick(200);
    assert(C.got.filter((f) => f.opcode === 9005).length === 3,
      'timed: 3rd frame at t=350ms (200ms delta honored)');
    assert(!player.playing, 'timed: done');
    // clamp: 9s delta -> capped at replayMaxGapMs (2000ms)
    const cframes = [
      { op: 8064, payload: new Uint8Array([1]), time: 0 },
      { op: 8064, payload: new Uint8Array([2]), time: 9000 },
    ];
    C.got.length = 0;
    player.play(cframes);
    await tick(300);
    assert(C.got.filter((f) => f.opcode === 9005).length === 1 && player.playing,
      'clamp: 2nd frame NOT sent within 300ms (9s delta clamped to 2s)');
    await tick(1850);
    assert(C.got.filter((f) => f.opcode === 9005).length === 2 && !player.playing,
      'clamp: 2nd frame arrives ~2s (replayMaxGapMs)');
  }

  // ── §5 empty frames + observer isolation ──────────────────────────────────
  player.play([], { intervalMs: 10 });
  assert(!player.playing, 'empty frames -> no play');
  C.close();
  await tick(30);
  player.play(many, { intervalMs: 10 }); // no observers — must not throw
  await tick(60);
  player.stop();
  assert(true, 'play with zero observers does not throw');
  host.stop();
  await tick(30);

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL REPLAY TESTS PASSED');
  process.exit(0);
}

await main();
