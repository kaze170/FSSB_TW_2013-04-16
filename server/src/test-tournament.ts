// Tournament-family tests (r52, §附錄 A.5): builder byte-exactness + live demo
// chain over a real TCP loopback (full router wiring minus P2P/observer).
// Run: node --experimental-strip-types src/test-tournament.ts
import { createServer } from 'node:net';
import { Socket } from 'node:net';
import { Endpoint, plainWire, keysFromHandshake } from './codec/coder.ts';
import { TcpFramer } from './codec/frame.ts';
import { TcpSession, HANDSHAKE_S2C } from './transport/tcpSession.ts';
import { Router } from './handlers/router.ts';
import { RoomManager } from './state/rooms.ts';
import { roomHandlers } from './handlers/lobby.ts';
import { handleLeave } from './handlers/roomView.ts';
import { miscHandlers } from './handlers/misc.ts';
import { tournamentHandlers, build8367, build8370, build8390, build8392, build8394, build8398, build8399, build8400, build8407 } from './handlers/tournament.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
  else console.log(`ok: ${msg}`);
}

// ---------- unit: builder lengths ---------- (A.5 逐行定案)
assert(build8370(0, 1, 2, 3, 4, 5, 6, 'a', 'b').length === 78, '8370 = 78B (4+24+33+17)');
{
  // r148 Task C：result 非 0 路徑演練（−31 回大廳／−4 開房 UI／−1 彈窗——MD A.5 定案四值）。
  // MVP handler 恆送 0（線上釘死：r144 soak K1＋本檔 8412 鏈）；builder 三非 0 路徑形狀離線釘死。
  const neg = (v: number) => {
    const p = build8370(v, 1, 0, 0, 0, 0, 0, 'a', 'b');
    return p.length === 78 && new DataView(p.buffer).getUint32(0, true) === (v >>> 0);
  };
  assert(neg(-31) && neg(-4) && neg(-1), '8370 result -31/-4/-1 shapes 78B (u32 roundtrip)');
}
assert(build8390('x').length === 33, '8390 = 33B');
assert(build8392('y').length === 17, '8392 = 17B');
assert(build8394(1, 'Alice').length === 19, '8394 = 19B');
assert(build8398(0, 0, 'TeamAlpha').length === 41, '8398 = 41B');
assert(build8399('T').length === 15, '8399 = 15B');
assert(build8400(1, 0).length === 8, '8400 = 8B');
assert(build8407(0).length === 4, '8407 = 4B');
{
  const two = build8367([
    { idx: 0, key: 7, f2: 0, name: 'TeamAlpha', f48: 0, f52: 0, f56: 0, members: [{ key: 1, name: 'Alice' }, { key: 2, name: 'Bob' }] },
    { idx: 1, key: 8, f2: 0, name: 'TeamBravo', f48: 0, f52: 0, f56: 0, members: [{ key: 3, name: 'Carol' }] },
  ], 2, 0, 0, 0);
  // header 20 + team1 (57 + 2*19 + 4) + team2 (57 + 19 + 4)
  assert(two.length === 20 + 99 + 80, '8367 = 20 + N×(57 + M×19 + 4)');
  const zero = build8367([], 0, 0, 0, 0);
  assert(zero.length === 20, '8367 N=0 = 20B');
}

// ---------- live flow ---------- (demo chain over loopback)
async function tick(ms: number): Promise<void> { await new Promise(r => setTimeout(r, ms)); }

class Client {
  sock = new Socket();
  buf = new Uint8Array(0);
  endpoint: Endpoint | null = null;
  got: { opcode: number; payload: Uint8Array; ok: boolean }[] = [];
  framer = new TcpFramer(
    (h8) => this.endpoint ? this.endpoint.peekLen(h8) : (h8[6] | (h8[7] << 8)),
    (wire) => {
      if (!this.endpoint) {
        const opcode = wire[4] | (wire[5] << 8);
        this.got.push({ opcode, payload: wire.slice(8), ok: true });
        return;
      }
      this.got.push(this.endpoint.decode(wire));
    },
  );
  constructor(port: number) {
    this.sock.on('data', (b: Buffer) => { const u = new Uint8Array(b); const n = new Uint8Array(this.buf.length + u.length); n.set(this.buf); n.set(u, this.buf.length); this.buf = n; this.framer.feed(this.buf); this.buf = new Uint8Array(0); });
    this.sock.on('error', () => {});
  }
  async connect(port: number): Promise<void> { await new Promise<void>((resolve) => this.sock.connect(port, '127.0.0.1', () => resolve())); }
  async handshake(): Promise<void> {
    this.sock.write(Buffer.from(plainWire(10)));
    await tick(40);
    const hello = this.got.find(f => f.opcode === HANDSHAKE_S2C);
    if (!hello) throw new Error('no plain 1497');
    const [k1, k2] = keysFromHandshake(hello.payload);
    this.endpoint = new Endpoint(k1, k2, false);
    this.endpoint.enabled = true;
    this.sock.write(Buffer.from(plainWire(12)));
    await tick(40);
    this.got = [];
  }
  send(opcode: number, payload: Uint8Array = new Uint8Array(0)): void {
    this.sock.write(Buffer.from(this.endpoint!.encode(opcode, payload)));
  }
  async read(want: number, timeout = 1000): Promise<{ opcode: number; payload: Uint8Array; ok: boolean }[]> {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline && this.got.length < want) await tick(20);
    const out = this.got.slice(0, want);
    this.got = this.got.slice(this.got.length);
    return out;
  }
  close(): void { this.sock.destroy(); }
}

/** walk an 8367 payload; returns team count or -1 on inconsistency */
function walk8367(p: Uint8Array): number {
  const dv = new DataView(p.buffer, p.byteOffset);
  if (p.length < 20) return -1;
  const n = dv.getUint32(12, true);
  let o = 20;
  for (let i = 0; i < n; i++) {
    if (o + 57 > p.length) return -1;
    o += 57;                                   // idx/key/f2/name33/f48/f52/M
    const m = dv.getUint32(o - 4, true);
    o += m * 19 + 4;
  }
  return o === p.length ? n : -1;
}

async function main(): Promise<void> {
  const sessions = new Set<any>();
  const roomMgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
  const router = new Router().register(roomHandlers(roomMgr, sessions)).register(miscHandlers())
    .register(tournamentHandlers((s) => roomMgr.metaOf(s).userName ?? 'Guest'));
  const srv = createServer((sock) => {
    const session = new TcpSession(
      (data) => sock.write(Buffer.from(data)),
      () => sock.destroy(),
      router.dispatch,
      () => {},
    );
    (session as any).destroy = () => sock.destroy();
    sessions.add(session);
    sock.on('data', (b: Buffer) => session.onData(new Uint8Array(b)));
    sock.on('error', () => {});
    sock.on('close', () => { sessions.delete(session); handleLeave(roomMgr, sessions, session); });
  });
  const port: number = await new Promise(res => srv.listen(0, '127.0.0.1', () => res((srv.address() as any).port)));
  await tick(30);

  const c = new Client(port);
  await c.connect(port);
  await c.handshake();
  assert(true, 'handshake done');

  // 8412 enter -> 8370(78B) + 8367(walkable 2 teams)
  c.send(8412);
  let f = await c.read(2);
  assert(f.map(x => x.opcode).join(',') === '8370,8367', `8412 -> [8370, 8367] (got ${f.map(x => x.opcode)})`);
  assert(f[0].payload.length === 78 && new DataView(f[0].payload.buffer).getInt32(0, true) === 0, '8370 78B result=0');
  const n8367 = walk8367(f[1].payload);
  assert(n8367 === 2, `8367 walk = 2 teams (got ${n8367}, len ${f[1].payload.length})`);

  // r148：8371 變體（r142 H3 offline 對照；payload 不敏感）→ 同對
  c.send(8371, new Uint8Array([1, 0, 0, 0]));
  f = await c.read(2);
  assert(f.map(x => x.opcode).join(',') === '8370,8367', `8371 -> [8370, 8367] (got ${f.map(x => x.opcode)})`);
  // r148：8409 log-only offline（r142 H1 群最後一員的 offline 層——覆蓋升二層）
  c.send(8409, new Uint8Array([3, 0, 0, 0]));
  f = await c.read(0, 300);
  assert(f.length === 0, '8409 log-only -> no reply (offline)');

  // 8366 select -> 8390(33B) + 8392(17B)
  c.send(8366, new Uint8Array([2, 0, 0, 0, 0, 0, 0, 0]));
  f = await c.read(2);
  assert(f.map(x => x.opcode).join(',') === '8390,8392', `8366 -> [8390, 8392] (got ${f.map(x => x.opcode)})`);
  assert(f[0].payload.length === 33 && new TextDecoder().decode(f[0].payload).startsWith('TeamAlpha'), '8390 title "TeamAlpha"');
  assert(f[1].payload.length === 17, '8392 17B pwd');

  // 8389 rename -> 8390 echo; 8391 pass -> 8392 echo (client sends fixed-width fields)
  const b33 = new Uint8Array(33);
  b33.set(new TextEncoder().encode('Renamed'), 0);
  c.send(8389, b33);
  f = await c.read(1);
  assert(f[0].opcode === 8390 && new TextDecoder().decode(f[0].payload.slice(0, 7)) === 'Renamed', '8389 -> 8390 echo "Renamed"');
  const b17 = new Uint8Array(17);
  b17.set(new TextEncoder().encode('pw1'), 0);
  c.send(8391, b17);
  f = await c.read(1);
  assert(f[0].opcode === 8392 && new TextDecoder().decode(f[0].payload.slice(0, 3)) === 'pw1', '8391 -> 8392 echo "pw1"');

  // 8368 create team (58B) -> 8388(empty) + 8398(41B)
  const b58 = new Uint8Array(58);
  b58.set(new TextEncoder().encode('MyTeam'), 8);
  c.send(8368, b58);
  f = await c.read(2);
  assert(f.map(x => x.opcode).join(',') === '8388,8398', `8368 -> [8388, 8398] (got ${f.map(x => x.opcode)})`);
  assert(f[0].payload.length === 0 && f[1].payload.length === 41, '8388 empty + 8398 41B');

  // 8369 join w/ pwd (29B) -> 8394(19B flag=1)
  const b29 = new Uint8Array(29);
  b29.set(new TextEncoder().encode('pw1'), 12);
  c.send(8369, b29);
  f = await c.read(1);
  assert(f[0].opcode === 8394 && f[0].payload.length === 19 && new DataView(f[0].payload.buffer).getUint32(0, true) === 1, '8369 -> 8394 flag=1 19B');

  // 8374 join (empty) -> 8394
  c.send(8374);
  f = await c.read(1);
  assert(f[0].opcode === 8394 && f[0].payload.length === 19, '8374 -> 8394 19B');

  // 8406 start (empty) -> 8400(8B) + 8407(4B result=0)
  c.send(8406);
  f = await c.read(2);
  assert(f.map(x => x.opcode).join(',') === '8400,8407', `8406 -> [8400, 8407] (got ${f.map(x => x.opcode)})`);
  assert(f[0].payload.length === 8 && f[1].payload.length === 4 && new DataView(f[1].payload.buffer).getUint32(0, true) === 0, '8400 8B + 8407 result=0');

  // 8411 exitteam (empty) -> 8399(15B)
  c.send(8411);
  f = await c.read(1);
  assert(f[0].opcode === 8399 && f[0].payload.length === 15, '8411 -> 8399 15B');

  // 8423 team-detail (12B) -> 8367 again (team count grew: 8368 created 'MyTeam')
  const b12 = new Uint8Array(12); b12.set(new Uint8Array([7, 0, 0, 0]), 0);
  c.send(8423, b12);
  f = await c.read(1);
  assert(f[0].opcode === 8367 && walk8367(f[0].payload) >= 2, `8423 -> 8367 walkable (N=${walk8367(f[0].payload)})`);

  // misc log-only ops: no reply
  c.send(8360, new Uint8Array(12));
  c.send(8361, new Uint8Array(16));
  c.send(8376, new Uint8Array(19));
  c.send(8379, new Uint8Array(23));
  c.send(8380);
  c.send(8384, new Uint8Array(4));
  c.send(8386, new Uint8Array(41));
  c.send(8393);
  c.send(8396, new Uint8Array(8));
  c.send(8402, new Uint8Array(15));
  c.send(8415);
  c.send(8425);
  f = await c.read(0, 400);
  assert(f.length === 0, 'log-only ops (8360/8361/8376/8379/8380/8384/8386/8393/8396/8402/8415/8425) -> no reply');

  c.close();
  srv.close();
  await tick(50);

  if (failures === 0) console.log('ALL TOURNAMENT TESTS PASSED');
  else console.error(`${failures} FAILURES`);
  process.exit(failures === 0 ? 0 : 1);
}

main();
