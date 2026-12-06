// Observer channel test (r51, spec §11): real TCP listener + same handshake +
// 9000-family protocol; 9005 match-frame mirror; 9004 replay upload.
// Run: node --experimental-strip-types src/test-observer.ts
import { Socket, createServer } from 'node:net';
import { randomInt } from 'node:crypto';
import { Endpoint, plainWire, keysFromHandshake, SKEY_XOR, CKEY_XOR } from './codec/coder.ts';
import { TcpFramer } from './codec/frame.ts';
import { InnerComposer, innerDecompose } from './codec/inner.ts';
import { ObserverHost } from './net/observer.ts';
import { HANDSHAKE_S2C } from './transport/tcpSession.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
  else console.log(`ok: ${msg}`);
}
function tick(ms: number): Promise<void> { return new Promise((res) => setTimeout(res, ms)); }

interface Frame { opcode: number; payload: Uint8Array; ok: boolean; }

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
      (head8) => (this.endpoint ? this.endpoint.peekLen(head8) : 16),   // plain hello = 16B wire
      (wire) => this.onWire(wire),
    );
    this.socket.on('data', (b: Buffer) => this.framer.feed(new Uint8Array(b)));
    this.socket.on('error', () => {});
  }
  private onWire(wire: Uint8Array): void {
    if (!this.endpoint) {
      const opcode = wire[4] | (wire[5] << 8);       // plain 1497: body 16B, R1@+3/R2@+7
      this.got.push({ opcode, payload: wire.slice(8), ok: true });
      return;
    }
    this.got.push(this.endpoint.decode(wire));
  }
  /** full §4 handshake then send op */
  async login(): Promise<void> {
    await this.connected;
    this.socket.write(Buffer.from(plainWire(10)));
    await tick(30);
    const hello = this.got.find((f) => f.opcode === HANDSHAKE_S2C);
    assert(!!hello, 'observer: got plain 1497 handshake reply');
    const [k1, k2] = keysFromHandshake(hello!.payload);
    this.endpoint = new Endpoint(k1, k2, false);
    this.endpoint.enabled = true;                    // client enables send after ack 12 (§4)
    this.socket.write(Buffer.from(plainWire(12)));   // ack 12 is PLAIN (server SENT_HELLO state)
    await tick(30);
  }
  send(opcode: number, payload: Uint8Array = new Uint8Array(0)): void {
    this.socket.write(Buffer.from(this.endpoint!.encode(opcode, payload)));
  }
  clear(): void { this.got.length = 0; }
  close(): void { this.socket.destroy(); }
}

async function main(): Promise<void> {
  // ephemeral port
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
  assert(C.got.some((f) => f.opcode === 12 || f.opcode === HANDSHAKE_S2C), 'observer handshake done');

  // 1. 9000 greeting → register + 9008 UI hint reply (§11)
  C.clear();
  C.send(9000);
  await tick(40);
  assert(C.got.some((f) => f.opcode === 9008 && f.ok), '9000 -> 9008 UI hint (encrypted)');
  assert(host.observerCount === 1, 'observer registered');

  // 2. match-frame mirror: broadcast9005 wraps inner packet (§11 [u8][u32 time][inner 5B])
  const frame = new Uint8Array([1, 2, 3, 4, 5, 6]);
  host.broadcast9005(6140, frame);
  await tick(40);
  {
    const f = C.got.find((x) => x.opcode === 9005 && x.ok);
    assert(!!f && f.payload.length === 5 + 5 + 6, `9005 = 5+5+6B (got ${f?.payload.length})`);
    if (f) {
      assert(f.payload[0] === 0, '9005 type byte = 0');
      const d = innerDecompose(f.payload.subarray(5));
      assert(!!d && d.packetNum === 6140, '9005 inner packetNum = 6140');
      assert(!!d && Buffer.from(d.payload).equals(Buffer.from(frame)), '9005 inner payload intact');
    }
  }

  // 3. 9006/9007 stream start/stop (empty)
  C.clear();
  host.broadcast9006(); host.broadcast9007();
  await tick(40);
  assert(C.got.some((f) => f.opcode === 9006) && C.got.some((f) => f.opcode === 9007),
    '9006 start + 9007 stop received (empty)');

  // 4. 9004 replay upload: [u8 type][u32 time][inner 5B packet] -> stored (no reply)
  C.clear();
  const up = new Uint8Array(5 + 5 + 3);
  up[0] = 1;
  new DataView(up.buffer).setUint32(1, 123456, true);
  up.set(new InnerComposer(6702).putBlob(new Uint8Array(3)).seal(), 5);
  C.send(9004, up);
  await tick(40);
  assert(C.got.length === 0, '9004 upload: no reply frame (stored server-side)');

  // 5. unknown op -> no reply, connection alive
  C.send(9999, new Uint8Array([7]));
  await tick(30);
  assert(C.got.length === 0, 'unknown observer op ignored');

  // 6. r84 P2-14 觀戰上傳落庫：onReplay hook——close 時 buffer 非空 → flush（8304 內層 [u32 a]
  //    抽 roomKey＝r66 matchKeys[0] 語義）；buffer 空 → 不觸發
  {
    const calls: { roomKey: number | null; n: number }[] = [];
    host.onReplay = ({ roomKey, chunks }) => calls.push({ roomKey, n: chunks.length });
    // 6.1 空 buffer close → 不觸發（新 client D，未上傳任何 9004）
    const D = new ObsClient(port);
    await D.login();
    D.close();
    await tick(40);
    assert(calls.length === 0, '6.1 empty replay buffer -> no hook');
    // 6.2 上傳 8304(roomKey=7)+6140 → close → hook roomKey=7、2 chunks（上傳順序保留）
    const p8304 = new Uint8Array(12);
    new DataView(p8304.buffer).setUint32(0, 7, true);    // a = roomKey（r66 matchKeys[0]）
    new DataView(p8304.buffer).setUint32(4, 7, true);    // b = roomNo
    new DataView(p8304.buffer).setUint32(8, 2, true);    // c = member count
    const up1 = new Uint8Array(5 + 5 + 12);
    up1[0] = 0;
    new DataView(up1.buffer).setUint32(1, 1000, true);
    up1.set(new InnerComposer(8304).putBlob(p8304).seal(), 5);
    const up2 = new Uint8Array(5 + 5 + 6);
    up2[0] = 0;
    new DataView(up2.buffer).setUint32(1, 1100, true);
    up2.set(new InnerComposer(6140).putBlob(new Uint8Array(6)).seal(), 5);
    const E = new ObsClient(port);
    await E.login();
    E.send(9004, up1);
    E.send(9004, up2);
    await tick(40);
    E.close();
    await tick(40);
    assert(calls.length === 1 && calls[0].roomKey === 7 && calls[0].n === 2,
      `6.2 hook fired roomKey=7 n=2 (got ${JSON.stringify(calls)})`);
    host.onReplay = null;
  }

  C.close();
  // r136: 30ms 單發在負載尖峰下假陰（close 事件處理 >30ms 實錄＝verify smoke 暫態 FAIL）
  // → 輪詢至多 2s 等 observerCount 歸零（斷言語義不變——清理仍必須發生）
  {
    const deadline = Date.now() + 2000;
    while (host.observerCount !== 0 && Date.now() < deadline) await tick(10);
  }
  assert(host.observerCount === 0, 'observer cleaned up on close');
  host.stop();
  await tick(30);

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL OBSERVER TESTS PASSED');
  process.exit(0);
}

await main();
