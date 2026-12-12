// Observer/replay channel (spec §11): second TCP listener.
// Wire = SAME 8-byte frame + SAME 10/11/12 handshake as the main channel —
// client-side evidence: observer connect sub_C6E870 → sub_C72710 sends hello 10,
// CTCPClient::ProcessCoderPacket (0xC72F40) installs keys on packetNum 11 and
// acks 12, THEN sub_B0AEE0 sends 9000 greeting (§11).
//
// MVP (zero-invention, §11 table):
//   C→S 9000 greeting (empty)        → register observer + reply 9008 UI hint
//   C→S 9002 (payload)               → log
//   C→S 9004 [u8 type][u32 time][inner 5B packet] → replay upload (stored per session)
//   C→S 9009 (empty)                 → log
//   S→C 9006 stream start (empty) / 9007 stop (empty) / 9008 UI hint (empty)
//   S→C 9005 [u8 type][u32 GetTickCount()][inner 5-byte packet（含 header）]
//        → broadcast9005(op, payload) wraps a match frame as the inner packet;
//          RoomManager taps playing-state broadcasts into this (r51).

import { config } from '../config.ts';
import { createServer, type Socket } from 'node:net';
import { TcpSession, type PacketHandler } from '../transport/tcpSession.ts';
import { InnerComposer, innerDecompose } from '../codec/inner.ts';

export interface ReplayChunk { type: number; time: number; op: number; payload: Uint8Array; }

export class ObserverHost {
  readonly port: number;
  private server = createServer();
  private sessions = new Set<TcpSession>();
  private replay = new Map<TcpSession, ReplayChunk[]>();
  private log: (m: string) => void;
  private randQueue: number[] = [];
  /** r171: 連接上限（config.observerConnCap；測試可注入小值）——observer 無 ALIVE
   *  驅逐＝本 cap 為唯一生命週期閘（主通道有 ALIVE kick 收斂、P2P 有 peerCap+sweep）。 */
  private connCap: number;
  /** r84 P2-14: 觀戰上傳落庫 hook——session close 且 replay buffer 非空時呼叫
   *  （index.ts 接 store.recordMatchResult；roomKey 由 buffer 內首個 8304 內層 [u32 a] 抽出
   *  ——r66 語義＝matchKeys[0]；無 8304 → null）。上傳資料不可信：flush 例外不外溢。 */
  onReplay: ((info: { roomKey: number | null; chunks: ReplayChunk[] }) => void) | null = null;

  constructor(port: number, log: (m: string) => void = () => {},
              opts: { connCap?: number } = {}) {
    this.port = port;
    this.connCap = opts.connCap ?? config.observerConnCap;
    this.log = (m: string) => log(`[observer] ${m}`);
    this.server.on('connection', (sock: Socket) => this.onConnection(sock));
  }

  start(): void {
    // r172: bind 碰撞 fail fast（r112 P2P 同語義）——OBSERVER_PORT 被佔/與主埠同＝
    // 組態錯誤 → exit(1)，不得 uncaughtException 崩潰（X4 契約）。
    const bail = (e: Error): void => {
      console.error(`[observer] listen failed on ${this.port}: ${e.message} -> exit(1)`);
      process.exit(1);
    };
    this.server.once('error', bail);
    this.server.listen(this.port, '0.0.0.0', () => {
      this.server.removeListener('error', bail);
      this.log(`listening on 0.0.0.0:${this.port}`);
    });
  }

  stop(): void {
    for (const s of this.sessions) s.terminate();   // r72: public teardown
    this.server.close();
  }

  get observerCount(): number { return this.sessions.size; }

  /** match-frame tap (RoomManager onMatchFrame while matchState==='playing').
   *  Observer failure must never break the match handler — swallow + log. */
  tapMatchFrame(opcode: number, payload: Uint8Array): void {
    if (this.sessions.size === 0) return;
    try {
      this.broadcast9005(opcode, payload ?? new Uint8Array(0));
    } catch (e) {
      this.log(`tapMatchFrame op=${opcode} failed: ${e}`);
    }
  }

  /** S→C 9005: [u8 type][u32 time][inner 5-byte packet] — self-adaptive throttle uses time delta */
  broadcast9005(innerOp: number, innerPayload: Uint8Array, type = 0): void {
    const time = (Date.now() >>> 0) & 0x7fffffff;
    const inner = new InnerComposer(innerOp).putBlob(innerPayload).seal();
    const p = new Uint8Array(5 + inner.length);
    p[0] = type;
    const dv = new DataView(p.buffer);
    dv.setUint32(1, time, true);
    p.set(inner, 5);
    this.broadcast(9005, p);
  }

  /** S→C 9006/9007/9008: stream start / stop / UI hint — all empty payloads (§11) */
  broadcast9006(): void { this.broadcast(9006); }
  broadcast9007(): void { this.broadcast(9007); }
  broadcast9008(): void { this.broadcast(9008); }

  private broadcast(opcode: number, payload: Uint8Array = new Uint8Array(0)): void {
    for (const s of this.sessions) {
      if (s.state === 'ENCRYPTED') s.send(opcode, payload);
    }
  }

  private onConnection(sock: Socket): void {
    // r171: 連接 cap——observer 無 ALIVE 驅逐（唯一生命週期閘）；超限即拆線（握手前，
    // 不佔 session 槽）。既有 observer 不受影響。
    if (this.sessions.size >= this.connCap) {
      this.log(`conn cap ${this.connCap} reached — drop new connection `
        + `${sock.remoteAddress}:${sock.remotePort}`);
      sock.destroy();
      return;
    }
    const router = this.makeRouter();
    const session = new TcpSession(
      (data) => {
        sock.write(Buffer.from(data));
        // r165 P2-16: 慢速消費者防禦（index.ts 同族——觀戰端出站幀小但同防）。
        if (sock.writableLength > config.tcpWriteBufferCap) {
          this.log(`slow consumer ${sock.remoteAddress}:${sock.remotePort} `
            + `buffered=${sock.writableLength}B -> destroy`);
          sock.destroy();
        }
      },
      () => sock.destroy(),
      (op, p, s) => router(op, p, s),
      (m) => this.log(`session ${sock.remoteAddress}:${sock.remotePort}: ${m}`),
      () => (this.randQueue.length ? (this.randQueue.shift() as number) : (Math.random() * 0x100000000) >>> 0),
    );
    this.sessions.add(session);   // r115: 冗餘 destroy 覆寫刪除（constructor 已注入同一 sock.destroy）
    sock.on('data', (buf: Buffer) => session.onData(new Uint8Array(buf)));
    sock.on('error', () => {});
    sock.on('close', () => {
      this.sessions.delete(session);
      this.flushReplay(session);
      this.replay.delete(session);
    });
    this.log(`connection from ${sock.remoteAddress}:${sock.remotePort}`);
  }

  /** r84 P2-14: session close → replay buffer 非空時交 hook 落庫（8304 抽 roomKey；例外吞掉）。 */
  private flushReplay(session: TcpSession): void {
    const buf = this.replay.get(session);
    if (!buf || buf.length === 0 || !this.onReplay) return;
    try {
      const start = buf.find((c) => c.op === 8304 && c.payload.length >= 4);
      const roomKey = start
        ? new DataView(start.payload.buffer, start.payload.byteOffset, 4).getUint32(0, true)
        : null;
      this.onReplay({ roomKey, chunks: buf });
      this.log(`replay flushed: ${buf.length} chunks (roomKey=${roomKey ?? '?'})`);
    } catch (e) {
      this.log(`replay flush failed: ${e}`);
    }
  }

  private makeRouter(): PacketHandler {
    const dispatch: PacketHandler = (op, payload, s) => {
      switch (op) {
        case 9000:   // greeting (empty, sent right after handshake) → register + UI hint
          this.log(`9000 greeting — observer registered (${this.sessions.size} total)`);
          if (s.state === 'ENCRYPTED') s.send(9008);
          return;
        case 9002:   // data-block upload (payload opaque in MVP)
          this.log(`9002 data block (${payload.length}B)`);
          return;
        case 9004: { // stream/replay upload: [u8 type][u32 time][inner 5B packet]
                     // r171: 最小合法長度＝1+4+5=10B（9B 本就 decompose 失敗——>=9→>=10 精確化，行為不變）
          if (payload.length >= 10) {
            const type = payload[0];
            const time = new DataView(payload.buffer, payload.byteOffset).getUint32(1, true);
            const d = innerDecompose(payload.subarray(5));
            if (d) {
              const chunk: ReplayChunk = { type, time, op: d.packetNum, payload: d.payload };
              const buf = this.replay.get(s) ?? [];
              buf.push(chunk);
              if (buf.length > config.recordCap) buf.shift();   // cap: replay buffer（config.recordCap）
              this.replay.set(s, buf);
              this.log(`9004 upload type=${type} time=${time} inner op=${d.packetNum} (${d.payload.length}B) [buf=${buf.length}]`);
              return;
            }
          }
          this.log(`9004 malformed (${payload.length}B)`);
          return;
        }
        case 9009:   // empty (sub_B0BE50)
          this.log('9009 keepalive/empty');
          return;
        default:
          this.log(`opcode ${op} (${payload.length}B) — no handler`);
      }
    };
    return dispatch;
  }
}
