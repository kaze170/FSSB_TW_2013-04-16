// Pairing-flow tests (§13.4 item 13): 8713/5203 entry + 8005→8006 flows.
// Run: node --experimental-strip-types server/src/test-pairing.ts
import { randomInt } from 'node:crypto';
import {
  Endpoint, plainWire, keysFromHandshake, SKEY_XOR, CKEY_XOR,
} from './codec/coder.ts';
import { TcpFramer } from './codec/frame.ts';
import { TcpSession } from './transport/tcpSession.ts';
import { Router } from './handlers/router.ts';
import { RoomManager } from './state/rooms.ts';
import { roomHandlers } from './handlers/lobby.ts';
import { build8006 } from './handlers/roomView.ts';
import { build8713, build5203 } from './handlers/event.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}

type Frame = { opcode: number; payload: Uint8Array };
type TestClient = {
  cli: any;   // codec endpoint（handshake 後設定；getter 提供）
  session: TcpSession; got: Frame[];
  setCli(e: Endpoint): void;
  sendRaw(opcode: number, payload?: Uint8Array): void;
};

function unitTests(): void {
  {
    const f = build8713([
      { idx: 0, val: 0 }, { idx: 1, val: 0 }, { idx: 2, val: 0 }, { idx: 3, val: 0 },
      { idx: 4, val: -1 }, { idx: 5, val: -1 }, { idx: 6, val: 3 },
    ]);
    assert(f.length === 2 + 4 * 7, `8713 7 entries = 30B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint16(0, true) === 7, '8713 n=7');
    assert(dv.getUint16(2, true) === 0 && dv.getUint16(4, true) === 0, '8713 rec0 idx/val');
    assert(dv.getUint16(26, true) === 6 && dv.getUint16(28, true) === 3, '8713 rec6 idx=6 val=3');
  }
  {
    const f = build5203([1, 0, 1, 0, 0, 7, 0]);
    assert(f.length === 28, `5203 = 28B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint32(0, true) === 1 && dv.getUint32(20, true) === 7, '5203 f0=1 f5=7');
  }
  {
    const f = build8006(3, -21, 42, 2);
    assert(f.length === 13, `8006 = 13B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint32(0, true) === 3, '8006 a=3');
    assert(dv.getInt32(4, true) === -21, '8006 result=-21');
    assert(dv.getUint32(8, true) === 42, '8006 c=42');
    assert(f[12] === 2, '8006 d=2');
  }
}

function makeClient(router: Router, allSessions: Set<any>): TestClient {
  const R1 = randomInt(0, 0x100000000); const R2 = randomInt(0, 0x100000000);
  const skey = (R1 ^ SKEY_XOR) >>> 0; const ckey = (R2 ^ CKEY_XOR) >>> 0;
  let cli = new Endpoint(skey, ckey, false);
  const got: Frame[] = [];
  const framer = new TcpFramer(
    (head8) => cli.peekLen(head8),
    (wire) => { const d = cli.decode(wire); if (d.ok) got.push(d); },
  );
  const randQueue = [R1, R2];
  const session = new TcpSession(
    (data) => framer.feed(data),
    () => {},
    router.dispatch,
    () => {},
    () => (randQueue.length ? (randQueue.shift() as number) : 0xdeadbeef),
  );
  allSessions.add(session);
  return {
    session,
    got,
    get cli() { return cli; },
    setCli: (e: Endpoint) => { cli = e; cli.enabled = true; },
    sendRaw: (opcode, payload = new Uint8Array(0)) => session.onData(cli.encode(opcode, payload)),
  };
}
function login(c: TestClient, userName: string): void {
  c.session.onData(plainWire(10));
  const [k1, k2] = keysFromHandshake(c.got[0].payload);
  c.setCli(new Endpoint(k1, k2, false));
  c.session.onData(plainWire(12));
  const cert = new Uint8Array(172);
  cert.set(new TextEncoder().encode(userName), 70);
  c.session.onData(c.cli.encode(1031, cert));
}
const opsOf = (got: Frame[], from: number) => got.slice(from).map((f) => f.opcode);

async function main(): Promise<void> {
  unitTests();

  const mgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
  const allSessions = new Set<any>();
  const router = new Router().register(roomHandlers(mgr, allSessions));
  const A = makeClient(router, allSessions);
  login(A, 'Alice');

  // entry bundle：8713 30B + 5203 28B（item 13）
  {
    const before = A.got.length;
    A.sendRaw(3001);
    const ops = opsOf(A.got, before);
    assert(JSON.stringify(ops) === JSON.stringify([5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315]),
      `A entry ops=${JSON.stringify(ops)}`);
    assert(A.got[before + 5].payload.length === 30, `8713 30B (got ${A.got[before + 5].payload.length})`);
    assert(A.got[before + 6].payload.length === 28, `5203 28B (got ${A.got[before + 6].payload.length})`);
  }

  // 8005 quick（空大廳）→ 代建房：8006(13B) + 房況 bundle
  {
    const before = A.got.length;
    A.sendRaw(8005, new Uint8Array([1, 0, 0, 0]));
    const ops = opsOf(A.got, before);
    assert(JSON.stringify(ops) === JSON.stringify([8006, 4010, 6017, 6030, 6199, 6110, 3002]),
      `A 8005 quick ops=${JSON.stringify(ops)}`);
    const dv = new DataView(A.got[before].payload.buffer, A.got[before].payload.byteOffset, 13);
    assert(dv.getInt32(4, true) === 0, '8006 result=0');
    const key = dv.getUint32(8, true);
    assert(key >= 1, `8006 roomKey=${key}`);
    assert(mgr.rooms.has(key) && mgr.rooms.get(key)!.capacity === 8, 'quick pair created cap-8 room');
  }
  const roomKey = [...mgr.rooms.keys()][0];

  // B 8005 quick → 加入 A 的房：8006 + 全況 + 廣播 kind1(新人) 給舊人
  const B = makeClient(router, allSessions);
  login(B, 'Bob');
  {
    const before = B.got.length;
    const aBefore = A.got.length;
    B.sendRaw(8005, new Uint8Array([1, 0, 0, 0]));
    const ops = opsOf(B.got, before);
    assert(JSON.stringify(ops) === JSON.stringify(
      [5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315, 8006, 4010, 6017, 6017, 6030, 6199, 6110, 3002]),
      `B 8005 quick ops=${JSON.stringify(ops)}`);
    const dv = new DataView(B.got[before + 14].payload.buffer, B.got[before + 14].payload.byteOffset, 13);
    assert(dv.getUint32(8, true) === roomKey, 'B 8006 roomKey matches');
    const pushed = opsOf(A.got, aBefore);
    assert(JSON.stringify(pushed) === JSON.stringify([6340, 6017, 3002]), `A got push=${JSON.stringify(pushed)}`);
    assert(new TextDecoder().decode(A.got[aBefore + 1].payload.slice(8, 11)) === 'Bob', 'A kind1 name=Bob');
  }

  // C 8005 subcmd0 指定房 → 加入同一房
  const C = makeClient(router, allSessions);
  login(C, 'Carol');
  {
    const before = C.got.length;
    C.sendRaw(3001);                       // 進大廳
    const p = new Uint8Array(8);
    new DataView(p.buffer).setUint32(0, 0, true);
    new DataView(p.buffer).setUint32(4, roomKey, true);
    C.sendRaw(8005, p);
    const ops = opsOf(C.got, before);
    assert(JSON.stringify(ops) === JSON.stringify(
      [5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315, 3002, 8006, 4010, 6017, 6017, 6017, 6030, 6199, 6110, 3002]),
      `C 8005 target ops=${JSON.stringify(ops)}`);
    assert(mgr.rooms.get(roomKey)!.members.size === 3, 'room now 3 members');
  }

  // D 8005 subcmd0 指定不存在房 → 8006 result=-21（T_MSG_MATCH_072）
  const D = makeClient(router, allSessions);
  login(D, 'Dan');
  {
    D.sendRaw(3001);
    const before = D.got.length;
    const p = new Uint8Array(8);
    new DataView(p.buffer).setUint32(0, 0, true);
    new DataView(p.buffer).setUint32(4, 999999, true);
    D.sendRaw(8005, p);
    const ops = opsOf(D.got, before);
    assert(JSON.stringify(ops) === JSON.stringify([8006]), `D 8005 bad-key ops=${JSON.stringify(ops)}`);
    const dv = new DataView(D.got[before].payload.buffer, D.got[before].payload.byteOffset, 13);
    assert(dv.getInt32(4, true) === -21 && dv.getUint32(8, true) === 999999, '8006 result=-21 c=999999');
  }

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL PAIRING TESTS PASSED');
}
await main();
