// P2P UDP host tests (§13.4 item 17): 20005 ALIVE + relay template + football authority.
// Run: node --experimental-strip-types src/test-p2p.ts
import { createSocket, type RemoteInfo } from 'node:dgram';
import { InnerComposer, innerDecompose } from './codec/inner.ts';
import { P2pHost, build20005Reply, P2P_RELAY_OPS, P2P_TRANSLATE_OPS } from './net/p2p.ts';
import { config } from './config.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}

function compose(op: number, payload: Uint8Array): Uint8Array {
  const c = new InnerComposer(op);
  c.putBlob(payload);
  return c.seal();
}

/** test client: UDP socket prefixed with 0xD1; collects decoded frames */
class P2pClient {
  got: { op: number; payload: Uint8Array }[] = [];
  private socket = createSocket('udp4');
  private buf: Buffer[] = [];
  port = 0;
  constructor() {
    this.socket.on('message', (m, _r: RemoteInfo) => {
      this.buf.push(m);
      if (m.length < 6 || m[0] !== 0xd1) return;
      const dec = innerDecompose(new Uint8Array(m.subarray(1)));
      if (dec) this.got.push({ op: dec.packetNum, payload: dec.payload });
    });
  }
  bind(): Promise<void> {
    return new Promise((res) => this.socket.bind(0, '127.0.0.1', () => {
      this.port = (this.socket.address() as { port: number }).port;
      res();
    }));
  }
  sendTo(port: number, op: number, payload: Uint8Array): void {
    const wire = Buffer.concat([Buffer.from([0xd1]), Buffer.from(compose(op, payload))]);
    this.socket.send(wire, port, '127.0.0.1');
  }
  /** raw datagram (for tag-contract tests) */
  sendRaw(wire: Buffer, port: number): void {
    this.socket.send(wire, port, '127.0.0.1');
  }
  close(): void { this.socket.close(); }
}

async function main(): Promise<void> {
  // unit: 20005 reply payload layout
  {
    const f = build20005Reply(12345, 0xdeadbeef);
    assert(f.length === 8, `20005 reply 8B (got ${f.length})`);
    const dv = new DataView(f.buffer);
    assert(dv.getUint32(0, true) === 12345 && dv.getUint32(4, true) === 0xdeadbeef,
      '20005 reply [counter][peerVal]');
    assert(P2P_RELAY_OPS.has(1022) && P2P_RELAY_OPS.has(1242) && P2P_RELAY_OPS.has(6622)
      && P2P_RELAY_OPS.has(6633) && P2P_RELAY_OPS.has(1300)
      && !P2P_RELAY_OPS.has(5014) && !P2P_RELAY_OPS.has(6612)
      && !P2P_RELAY_OPS.has(6660) && !P2P_RELAY_OPS.has(6702) && !P2P_RELAY_OPS.has(20005),
      'faithful relay op set (r49: forward templates only; 1300 r170 補列)');
    assert(P2P_TRANSLATE_OPS[1230] === 1231 && P2P_TRANSLATE_OPS[1240] === 1241
      && P2P_TRANSLATE_OPS[1304] === 1305, 'translate map');
  }

  const host = new P2pHost(0);
  // bind port 0 → ask for the actual port via a wrapper socket trick: use fixed ephemeral by binding first
  host.stop();
  // pick a free port
  const probe = createSocket('udp4');
  const port: number = await new Promise((res) => {
    probe.bind(0, '127.0.0.1', () => {
      const p = (probe.address() as { port: number }).port;
      probe.close(() => res(p));
    });
  });
  const h = new P2pHost(port);
  h.start();
  await tick(50);                                          // dgram bind 是非同步

  const A = new P2pClient();
  const B = new P2pClient();
  await A.bind(); await B.bind();

  // 0. B 先註冊（轉發排除發送者，僅單 peer 時無收件人）
  B.sendTo(port, 20005, new Uint8Array([0x11, 0x22, 0x33, 0x44]));
  await tick(50);
  {
    const f = B.got.find((x) => x.op === 20005);
    assert(!!f && f.payload.length === 8, 'B 20005 reply 8B (registered)');
  }

  // 1. 20005 ALIVE: [u32 peerVal] -> [u32 counter%50000][u32 peerVal] (unicast, not relayed)
  A.sendTo(port, 20005, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  await tick(50);
  {
    const f = A.got.find((x) => x.op === 20005);
    assert(!!f, '20005 reply received');
    if (f) {
      const dv = new DataView(f.payload.buffer, f.payload.byteOffset, f.payload.byteLength);
      assert(f.payload.length === 8 && dv.getUint32(0, true) === 2   // counter=2（B 註冊消耗 1）
        && dv.getUint32(4, true) === 0xdeadbeef, '20005 [counter=2][peerVal]');
    }
    assert(A.got.length === 1, '20005 not relayed');
  }

  // 2. relay template: 1022 [u32×4][f32×3] → broadcast to other peer (not echo to sender)
  const pos = new Uint8Array(28);
  A.sendTo(port, 1022, pos);
  await tick(50);
  {
    const f = B.got.find((x) => x.op === 1022);
    assert(!!f && f.payload.length === 28, 'B relayed 1022 (28B)');
    assert(!A.got.some((x) => x.op === 1022), 'no echo to sender');
  }

  // 3. football: 6705 pre-game guard → relayed; 6702 possession resets; 6703 blocked (timer=0); 
  //    6702→set timer, 6703 accepted; 6704 votes reach threshold
  A.sendTo(port, 6705, new Uint8Array([0]));
  await tick(30);
  assert(!h.football.goalConfirmed && h.football.goalVotes === 0, '6705 guard no-op');
  A.sendTo(port, 6702, new Uint8Array(16));               // [u32×4]
  await tick(30);
  assert(h.football.possessionSeq === 1, '6702 possession seq=1');
  A.sendTo(port, 6703, new Uint8Array(8));                // [u32×2]
  await tick(30);
  assert(h.football.goalReqest === false, '6703 blocked (timer=0/not started)');
  h.football.started = true; h.football.shotTimer = 30;     // host state (timer>0 && started)
  A.sendTo(port, 6703, new Uint8Array(8));
  await tick(30);
  assert(h.football.goalReqest === true, '6703 Goal Reqest accepted');
  A.sendTo(port, 6704, new Uint8Array(12));               // [u32×3] vote 1/2
  await tick(30);
  assert(!h.football.goalConfirmed && h.football.goalVotes === 1, '6704 vote 1/2');
  B.sendTo(port, 6704, new Uint8Array(12));               // vote 2/2 → confirmed
  await tick(30);
  assert(h.football.goalConfirmed && h.football.goalVotes === 2, '6704 goal confirmed (threshold=2)');

  // 4. unhandled op → no relay, no crash
  A.sendTo(port, 9999, new Uint8Array([1]));
  await tick(30);
  assert(B.got.every((x) => x.op !== 9999), 'unhandled op not relayed');

  // 5. r49 faithful host: translate-rebroadcast 1230→1231 / 1240→1241 / 1304→1305
  A.sendTo(port, 1230, Uint8Array.of(5, 0, 0, 0));
  A.sendTo(port, 1240, new Uint8Array(12));
  A.sendTo(port, 1304, new Uint8Array(8));
  await tick(50);
  {
    const t1 = B.got.find((x) => x.op === 1231);
    const t2 = B.got.find((x) => x.op === 1241);
    const t3 = B.got.find((x) => x.op === 1305);
    assert(!!t1 && t1.payload.length === 4 && t1.payload[0] === 5, '1230 relayed as 1231 (same payload)');
    assert(!!t2 && t2.payload.length === 12, '1240 relayed as 1241 (12B)');
    assert(!!t3 && t3.payload.length === 8, '1304 relayed as 1305 (8B)');
  }

  // 6. r49: 1244 rebroadcasts EMPTY; 6612 rebroadcasts EMPTY; ->NOP ops (5014/6660/1301) not relayed
  A.sendTo(port, 1244, new Uint8Array(8));
  A.sendTo(port, 6612, new Uint8Array(0));
  A.sendTo(port, 5014, new Uint8Array(0));
  A.sendTo(port, 6660, new Uint8Array(0));
  A.sendTo(port, 1301, new Uint8Array(4));
  await tick(50);
  {
    const f1244 = B.got.find((x) => x.op === 1244);
    const f6612 = B.got.find((x) => x.op === 6612);
    assert(!!f1244 && f1244.payload.length === 0, '1244 rebroadcast EMPTY');
    assert(!!f6612 && f6612.payload.length === 0, '6612 rebroadcast EMPTY');
    assert(B.got.every((x) => x.op !== 5014 && x.op !== 6660 && x.op !== 1301),
      '->NOP ops consumed locally (no relay)');
  }

  // 7. r53 tag contract (§10.1 RE 定案): app tag = 0xD1 (−47) is the ONLY send prefix; 0xD2 is a
  //    recv-side-only variant (zero send sites); 0xD3/0xD4 do not exist (§1.4 misread −47 as 0xD3).
  //    Host must ignore datagrams tagged otherwise and stay alive.
  {
    const beforeB = B.got.length;
    const inner = compose(1022, new Uint8Array(28));
    A.sendRaw(Buffer.concat([Buffer.from([0xd2]), Buffer.from(inner)]), port);
    A.sendRaw(Buffer.concat([Buffer.from([0xd3]), Buffer.from(inner)]), port);
    await tick(50);
    assert(B.got.length === beforeB, '0xD2/0xD3 tagged datagrams ignored (not relayed)');
    A.sendTo(port, 20005, new Uint8Array([0x33, 0x33, 0x33, 0x33]));
    await tick(50);
    assert(A.got.some((x) => x.op === 20005), 'host alive after non-0xD1 datagrams');
  }

  // 8. r83 P2-13 強化：rate limit／peer 逾時 sweep／房間繫結校驗（server 內部，零 wire 變更）
  {
    // 8.1 rate limit：300 發快速連發（>240/s）→ 超額丟棄（B 收到 < 300、且 host 仍活）
    const beforeB = B.got.filter((x) => x.op === 1022).length;
    for (let i = 0; i < 300; i++) A.sendTo(port, 1022, new Uint8Array(28));
    await tick(200);
    const relayed = B.got.filter((x) => x.op === 1022).length - beforeB;
    assert(relayed < 300 && relayed > 0, `8.1 rate limit caps relay (${relayed}/300)`);
    A.sendTo(port, 20005, new Uint8Array([0x55, 0x55, 0x55, 0x55]));
    await tick(50);
    assert(A.got.some((x) => x.op === 20005), '8.1 host alive after rate limit (peer not evicted)');
    // 8.2 逾時 sweep：注入時鐘（+timeout）→ peers 全數移除 → relay 無收件人；再 20005 重新註冊
    h.sweep(Date.now() + config.p2pPeerTimeoutMs + 1000);
    assert(h.peerCount() === 0, `8.2 sweep evicts stale peers (${h.peerCount()})`);
    const beforeB2 = B.got.length;
    A.sendTo(port, 1022, new Uint8Array(28));
    await tick(50);
    assert(B.got.length === beforeB2, '8.2 no relay after sweep (no peers)');
    A.sendTo(port, 20005, new Uint8Array([0x66, 0x66, 0x66, 0x66]));
    B.sendTo(port, 20005, new Uint8Array([0x77, 0x77, 0x77, 0x77]));
    await tick(50);
    assert(h.peerCount() === 2, '8.2 peers re-register on datagram');
    // 8.3 房間繫結校驗：A/B 繫結 room 1、C 未繫結 → A relay 只達 B；C 繫結 room 2 亦收不到
    const C = new P2pClient();
    await C.bind();
    C.sendTo(port, 20005, new Uint8Array([0x88, 0x88, 0x88, 0x88]));
    await tick(50);
    h.bindRoom('127.0.0.1', A.port, 1);
    h.bindRoom('127.0.0.1', B.port, 1);
    const b1022 = () => B.got.filter((x) => x.op === 1022).length;
    const beforeB3 = b1022(); const beforeC = C.got.length;
    A.sendTo(port, 1022, new Uint8Array(28));
    await tick(50);
    assert(b1022() > beforeB3, '8.3 same-room peer receives');
    assert(C.got.length === beforeC, '8.3 unbound peer excluded (room check)');
    h.bindRoom('127.0.0.1', C.port, 2);
    A.sendTo(port, 1022, new Uint8Array(28));
    await tick(50);
    assert(C.got.length === beforeC, '8.3 other-room peer excluded');
    h.unbindRoom('127.0.0.1', A.port);
    A.sendTo(port, 1022, new Uint8Array(28));
    await tick(50);
    assert(C.got.length > beforeC, '8.3 unbound sender = legacy global relay');
    C.close();
  }

  A.close(); B.close(); h.stop();

  // ── 9. r165 P2-16: peers cap（join 在 rate 閘之前＝spoofed unique-source flood 面；
  //    cap 超限丟棄新 peer、既有 peer 不受影響；sweep 自然回收） ──────────────────
  {
    const probe = createSocket('udp4');
    const capPort: number = await new Promise((res) => {
      probe.bind(0, '127.0.0.1', () => {
        const p = (probe.address() as { port: number }).port;
        probe.close(() => res(p));
      });
    });
    const hc = new P2pHost(capPort, { peerCap: 3 });
    hc.start();
    await tick(50);
    const c1 = new P2pClient(); const c2 = new P2pClient();
    const c3 = new P2pClient(); const c4 = new P2pClient();
    await c1.bind(); await c2.bind(); await c3.bind(); await c4.bind();
    for (const c of [c1, c2, c3, c4]) c.sendTo(capPort, 20005, new Uint8Array([1, 2, 3, 4]));
    await tick(80);
    assert(hc.peerCount() === 3, `9.1 peers capped at 3 (got ${hc.peerCount()})`);
    assert(c1.got.some((x) => x.op === 20005) && c2.got.some((x) => x.op === 20005)
      && c3.got.some((x) => x.op === 20005), '9.1 first 3 peers registered + replied');
    assert(!c4.got.some((x) => x.op === 20005), '9.1 4th peer dropped (no reply)');
    // 既有 peer 仍可通訊（cap 不影響已註冊者）
    c1.got.length = 0;
    c1.sendTo(capPort, 20005, new Uint8Array([5, 6, 7, 8]));
    await tick(80);
    assert(c1.got.some((x) => x.op === 20005), '9.2 existing peer unaffected by cap');
    for (const c of [c1, c2, c3, c4]) c.close();
    hc.stop();
  }

  // ── 10. r170 UDP 對帳：1300 relay 補列／1245 shotTimer 接線／oversized 守衛／sweep 綁定清理 ──
  {
    const probe = createSocket('udp4');
    const rPort: number = await new Promise((res) => {
      probe.bind(0, '127.0.0.1', () => {
        const p = (probe.address() as { port: number }).port;
        probe.close(() => res(p));
      });
    });
    const hr = new P2pHost(rPort);
    hr.start();
    await tick(50);
    const a = new P2pClient(); const b = new P2pClient();
    await a.bind(); await b.bind();
    a.sendTo(rPort, 20005, new Uint8Array([1, 1, 1, 1]));
    b.sendTo(rPort, 20005, new Uint8Array([2, 2, 2, 2]));
    await tick(50);
    assert(hr.peerCount() === 2, `10.0 peers registered (${hr.peerCount()})`);
    // 10.1 1300 球體陣列 relay（r170 補列——r49 表備註無 →NOP 標記＝轉發模板；72 op 對帳唯一漏網）
    a.sendTo(rPort, 1300, new Uint8Array([9, 9, 9, 9, 1, 2, 3, 4]));
    await tick(50);
    const f1300 = b.got.find((x) => x.op === 1300);
    assert(!!f1300 && f1300.payload.length === 8, '10.1 1300 ball array relayed to other peer');
    // 10.2 1245 回合收尾：shotTimer=0（RE 直證 this+192=0）＋→NOP 不轉發
    hr.football.shotTimer = 30;
    const bBefore1245 = b.got.length;
    a.sendTo(rPort, 1245, new Uint8Array(0));
    await tick(50);
    assert(hr.football.shotTimer === 0, `10.2 1245 resets shotTimer (got ${hr.football.shotTimer})`);
    assert(b.got.length === bBefore1245, '10.2 1245 not relayed (→NOP)');
    // 10.3 oversized datagram：innerDecompose 容量閘（len > 0x4000-5 → null＝decompose 前置守衛）——
    //      不 relay、不 crash；raw datagram 繞過測試端 composer 容量（server relay 路徑 payload
    //      恒 ≤16379 → seal 永不 throw、datagram 恒 ≤16385B < 65507＝EMSGIZE 面由構造封閉）
    const big = Buffer.alloc(5 + 17000);
    big[1] = 1022 & 0xff; big[2] = (1022 >>> 8) & 0xff;
    big[3] = 17000 & 0xff; big[4] = (17000 >>> 8) & 0xff;
    let csum = 0;
    for (let i = 1; i < big.length; i++) csum = (csum + big[i]) & 0xff;
    big[0] = csum;
    const beforeBig = b.got.length;
    a.sendRaw(Buffer.concat([Buffer.from([0xd1]), big]), rPort);
    await tick(80);
    assert(b.got.length === beforeBig, '10.3 oversized inner dropped (decompose capacity gate)');
    assert(hr.lastLog.includes('bad checksum'), '10.3 bad-checksum log path pinned');
    assert(hr.peerCount() === 2, '10.3 peers intact');
    const b1022 = () => b.got.filter((x) => x.op === 1022).length;
    const nb = b1022();
    a.sendTo(rPort, 1022, new Uint8Array(28));
    await tick(50);
    assert(b1022() === nb + 1, '10.3 host alive after oversized (next relay delivered)');
    // 10.4 sweep 清理房間綁定（r170：逾時 peer 殘留綁定＝relay 過濾污染面——一併清理）
    hr.bindRoom('127.0.0.1', a.port, 7);
    hr.bindRoom('127.0.0.1', b.port, 7);
    assert((hr as any).peerRooms.size === 2, '10.4 bindings present before sweep');
    hr.sweep(Date.now() + config.p2pPeerTimeoutMs + 1000);
    assert(hr.peerCount() === 0, '10.4 peers swept');
    assert((hr as any).peerRooms.size === 0,
      `10.4 sweep clears room bindings (got ${(hr as any).peerRooms.size})`);
    a.close(); b.close(); hr.stop();
  }

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL P2P TESTS PASSED');
}

function tick(ms: number): Promise<void> { return new Promise((res) => setTimeout(res, ms)); }
await main();
