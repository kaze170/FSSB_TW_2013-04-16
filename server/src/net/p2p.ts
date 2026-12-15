// Wire: [0xD1][inner 5-byte packet] datagrams. RE 定案 (r53):
// client/server send paths both prepend 0xD1 (=−47 signed; §1.4's "0xD3" was a sign-conversion error)
// on ENet channel 0 (enet_host_connect channelCount=2); ping/disconnect are ENet-internal events —
// no app tags 0xD3/0xD4 exist. MVP host reads raw UDP — ENet 握手/可靠重傳未模擬，真 client 連入需 shim，
// 留待實機錄製）。應用層：20005 ALIVE 互換、1000–1304/5014/5015/6612–6660 轉發模板、
// 足球 host 權威 6702（開球權）→6703（射門請求 gate）→6704（進球投票門檻）→6705（未開賽守門）。
// r170 對帳：72 op 全覆蓋——1300（球體陣列）補列 relay（r49 表無 →NOP 標記＝轉發模板，唯一漏網）、
// 1245 接線 shotTimer=0（RE 直證 this+192=0；sub_A59150 body 未錄＝零發明不接）、
// sweep 一併清理 peerRooms（逾時 peer 殘留綁定＝relay 過濾污染面）。
// Host lifetime 註記：真 client host＝每場一個 host 物件；MVP 常駐單體——goalVotes/goalConfirmed
// 無 RE 證據的重置 op → 不發明（6704 後恆為 confirmed＝文檔化 deviation）；started/shotTimer
// 為 host client 內部時鐘/事件（無封包載體）→ 生產恆 0/false（6703 恆 blocked＝保守）。
import { createSocket, type RemoteInfo } from 'node:dgram';
import { InnerComposer, innerDecompose } from '../codec/inner.ts';
import { dbg } from './log.ts';
import { config } from '../config.ts';

/** 轉發模板 opcode（讀→原樣重組→廣播；gate 11B6A68/11B696C） */
// r49 faithful relay set (r48 leading reader-run analysis, §10.2): ONLY the
// forward-template handlers (leading reads then per-field write-back) relay.
// ->NOP handlers (consume locally, no rebroadcast): 1101/1102/1103/1200/1243/
//   1245/1301/5014/5015/6613/6619/6625/6627/6628/6660 — logged, not relayed.
//   (1245 r170: 仍為本地消費，但接線 this+192=0——見 dispatch 專屬 case)
// Translate-rebroadcast (re-encode same payload under new opcode):
//   1230→1231, 1240→1241, 1304→1305. 1244 → rebroadcast EMPTY; 6612 → rebroadcast EMPTY.
export const P2P_RELAY_OPS = new Set([
  1000, 1001, 1003, 1004, 1007, 1008, 1009, 1011, 1012, 1013,
  1015, 1016, 1017, 1018, 1019, 1020, 1021, 1022, 1023, 1024,
  1025, 1026, 1027, 1028, 1031, 1032, 1033, 1034, 1035, 1038,
  1039, 1040, 1041, 1042, 1043, 1044, 1045, 1046, 1047, 1060,
  1242,
  6620, 6621, 6622, 6632, 6633,
  1300,   // r170 補列：球體陣列（r49 表備註欄無 →NOP 標記＝轉發模板；72 op 對帳唯一漏網）
]);
export const P2P_TRANSLATE_OPS: Record<number, number> = { 1230: 1231, 1240: 1241, 1304: 1305 };
/** host 本地消費（不轉發）——r48 →NOP 群＋狀態機輸入（1245 移至專屬 case：r170 接線 shotTimer=0） */
export const P2P_LOCAL_OPS = new Set([
  1101, 1102, 1103, 1200, 1243, 1301, 5014, 5015, 6613, 6619, 6625, 6627, 6628, 6660,
]);

export interface P2PPeer { addr: string; port: number; lastSeen: number; }

/** 足球 host 權威狀態（CLogicLayer_Host 對應：+100/+132/+136/+192/+224/+228/+233/+252/+264） */
export interface FootballState {
  started: boolean;        // this+264（開賽）
  goalReqest: boolean;     // byte_11B6081 / this+100
  possessionSeq: number;   // 6702 重置 this+132/+136
  shotTimer: number;       // this+192
  goalVotes: number;       // this+228
  goalThreshold: number;   // dword_11B608C（MVP 預設 2）
  goalConfirmed: boolean;  // this+224/+233
}

export class P2pHost {
  readonly port: number;
  private socket: ReturnType<typeof createSocket>;
  private peers = new Map<string, P2PPeer>();
  private aliveCounter = 0;
  /** r83 P2-13: 房間繫結（addr:port → roomKey）——繫結後 relay 只達同房 peer（未繫結 sender＝全域，舊行為） */
  private peerRooms = new Map<string, number>();
  /** r83: 每-peer 1s 滑動 rate 視窗 */
  private rateWin = new Map<string, { start: number; count: number }>();
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  readonly football: FootballState = {
    started: false, goalReqest: false, possessionSeq: 0,
    shotTimer: 0, goalVotes: 0, goalThreshold: 2, goalConfirmed: false,
  };
  lastLog = '';

  /** r165 P2-16: peers 上限（config.p2pPeerCap；測試可注入小值） */
  private peerCap: number;

  constructor(port: number, opts: { peerCap?: number } = {}) {
    this.port = port;
    this.peerCap = opts.peerCap ?? config.p2pPeerCap;
    this.socket = createSocket('udp4');
    this.socket.on('message', (buf, rinfo) => this.onDatagram(buf, rinfo));
    // r104/r105: socket error（如 EMSGSIZE）不得成為 uncaughtException（TCP 側
    // index.ts 既有 sock.on('error') 對應）
    this.socket.on('error', (e) => this.log(`socket error: ${e.message}`));
  }

  start(): void {
    // r112: bind 碰撞（P2P_PORT 被佔/與主埠同）＝組態錯誤 → fail fast（exit 1），
    // 不得被 r105 runtime error handler 吞成「TCP-only 半殘」靜默運行。
    const bail = (e: Error): void => {
      console.error(`[p2p] bind failed on ${this.port}: ${e.message} -> exit(1)`);
      process.exit(1);
    };
    this.socket.once('error', bail);
    this.socket.bind(this.port, () => { this.socket.removeListener('error', bail); });
    // r83: peer 逾時清理週期（sweep 內 lastSeen 判定；unref 不阻 process 收尾）
    this.sweepTimer = setInterval(() => this.sweep(), config.p2pPeerTimeoutMs / 3);
    if (typeof this.sweepTimer.unref === 'function') this.sweepTimer.unref();
  }

  stop(): void {
    if (this.sweepTimer) clearInterval(this.sweepTimer);
    this.sweepTimer = null;
    this.socket.close();
  }

  peerCount(): number { return this.peers.size; }

  /** r83 P2-13: 逾時清理——lastSeen 超過 p2pPeerTimeoutMs 的 peer 移除（relay 名單縮）。
   *  週期呼叫（start timer）＋公開供測試注入時鐘（AliveManager.tick 慣例）。 */
  sweep(now: number = Date.now()): void {
    for (const [k, p] of this.peers) {
      if (now - p.lastSeen > config.p2pPeerTimeoutMs) {
        this.peers.delete(k);
        this.rateWin.delete(k);
        this.peerRooms.delete(k);   // r170: 殘留房間綁定＝逾時後 relay 過濾污染面——一併清理
        this.log(`peer timeout ${k} (total ${this.peers.size})`);
      }
    }
  }

  /** r83 P2-13: 房間繫結——繫結後該 peer 的 relay 只達同 roomKey peer（ALIVE unicast 不受影響）。 */
  bindRoom(addr: string, port: number, roomKey: number): void {
    this.peerRooms.set(this.key(addr, port), roomKey);
  }

  unbindRoom(addr: string, port: number): void {
    this.peerRooms.delete(this.key(addr, port));
  }

  private key(addr: string, port: number): string { return `${addr}:${port}`; }

  /** r83: 每-peer 滑動視窗 rate 閘（1s 內超過 p2pRateLimitPerSec → 丟棄，peer 不除名）。 */
  private allowRate(k: string): boolean {
    const now = Date.now();
    const w = this.rateWin.get(k);
    if (!w || now - w.start >= config.rateWindowMs) {
      this.rateWin.set(k, { start: now, count: 1 });
      return true;
    }
    if (w.count >= config.p2pRateLimitPerSec) return false;
    w.count++;
    return true;
  }

  private onDatagram(buf: Uint8Array, rinfo: RemoteInfo): void {
    // r105: datagram 處理鏈任何例外（payload 畸形/未預期狀態）不得殺 process——
    // 與 TCP router.dispatch 守衛（r104）同語義；UDP 無連線概念，log 後續收。
    try {
      this.onDatagramInner(buf, rinfo);
    } catch (e) {
      this.log(`datagram handler error from ${this.key(rinfo.address, rinfo.port)}: ${e}`);
    }
  }

  private onDatagramInner(buf: Uint8Array, rinfo: RemoteInfo): void {
    // wire: [0xD1][inner]（r53 定案：0xD2 為接收端保留變體、client 無發送點；0xD3/0xD4 不存在——
    // ping/斷線走 ENet 事件層。MVP 僅處理 0xD1）
    if (buf.length < 6 || buf[0] !== 0xd1) return;
    const dec = innerDecompose(buf.subarray(1));
    if (!dec) { this.log(`bad checksum from ${this.key(rinfo.address, rinfo.port)}`); return; }
    const k = this.key(rinfo.address, rinfo.port);
    if (!this.peers.has(k)) {
      // r165 P2-16: peer join 在 rate 閘之前（r83 語義——首包即註冊）＝spoofed
      // unique-source flood 可在 30s sweep 窗內無界成長 → cap 防禦：超限丟棄新
      // peer（既有 peer 不受影響；sweep 週期自然回收Slot）。
      if (this.peers.size >= this.peerCap) {
        this.log(`peer cap ${this.peerCap} reached — drop new peer ${k}`);
        return;
      }
      this.peers.set(k, { addr: rinfo.address, port: rinfo.port, lastSeen: Date.now() });
      this.log(`peer join ${k} (total ${this.peers.size})`);
    }
    this.peers.get(k)!.lastSeen = Date.now();
    if (!this.allowRate(k)) { this.log(`rate limited ${k} (>${config.p2pRateLimitPerSec}/s)`); return; }
    this.dispatch(dec.packetNum, dec.payload, rinfo);
  }

  private log(msg: string): void { this.lastLog = msg; dbg(`[p2p] ${msg}`); }

  private dispatch(op: number, payload: Uint8Array, from: RemoteInfo): void {
    if (op === 20005) {                          // P2P ALIVE：[u32 peerVal] → [u32 counter%50000][u32 peerVal]
      const peerVal = payload.length >= 4
        ? new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, true) : 0;
      const counter = ++this.aliveCounter % 50000;
      this.send(from, 20005, build20005Reply(counter, peerVal));
      return;
    }
    if (op === 6702) {                           // 開球/持球權：重置 +132/+136、11B65C0=2
      this.football.possessionSeq++;
      this.football.goalReqest = false;
      this.log(`6702 possession -> seq=${this.football.possessionSeq}`);
      this.relay(op, payload, from);
      return;
    }
    if (op === 6703) {                           // 射門請求：gate +192>0 && +264!=0 && +100==0
      const ok = this.football.shotTimer > 0 && this.football.started && !this.football.goalReqest;
      this.football.goalReqest = ok;
      this.log(ok ? '6703 Goal Reqest..!!' : '6703 Goal Blocked..!!');
      this.relay(op, payload, from);
      return;
    }
    if (op === 6704) {                           // 進球投票：++votes == 門檻 → 確認
      this.football.goalVotes++;
      if (this.football.goalVotes >= this.football.goalThreshold) {
        this.football.goalConfirmed = true;
        this.log(`6704 goal confirmed (votes=${this.football.goalVotes} >= ${this.football.goalThreshold})`);
      } else {
        this.log(`6704 vote ${this.football.goalVotes}/${this.football.goalThreshold}`);
      }
      this.relay(op, payload, from);
      return;
    }
    if (op === 6705) {                           // 未開賽守門：+233==0 → "Game didn't started yet."
      if (!this.football.goalConfirmed) this.log('6705 Game didn\'t started yet.');
      this.relay(op, payload, from);
      return;
    }
    if (op === 1230 || op === 1240 || op === 1304) {   // 轉譯重送：同 payload 換 opcode（r48）
      const out = P2P_TRANSLATE_OPS[op];
      this.relay(out, payload, from);
      return;
    }
    if (op === 1244) {                           // 存第 2 個 u32 → 重送**空 payload** 1244（r48）
      this.relay(1244, new Uint8Array(0), from);
      return;
    }
    if (op === 6612) {                           // 失球重置（11B6083=0/+94=0.0）→ 重送空 6612（r48）
      this.football.possessionSeq = 0;
      this.relay(6612, new Uint8Array(0), from);
      return;
    }
    if (op === 1245) {                           // 回合收尾（r170 接線）：this+192=0（RE 直證）；
                                                 // this+264==1 → sub_A59150（body 未錄＝零發明不接）
      this.football.shotTimer = 0;
      this.log(`1245 round-end -> shotTimer=0`);
      return;
    }
    if (P2P_LOCAL_OPS.has(op)) {                 // →NOP：host 本地消費，不轉發（r48 逐行）
      this.log(`local op=${op} (${payload.length}B) consumed`);
      return;
    }
    if (P2P_RELAY_OPS.has(op)) { this.relay(op, payload, from); return; }
    this.log(`unhandled op=${op} (${payload.length}B)`);
  }

  /** 轉發模板：原樣重組（inner 重封包＋0xD1 tag）→ 廣播給其他 peer。
   *  r83 房間繫結：sender 已繫結 → 只達同 roomKey peer；未繫結 → 全域（舊行為）。 */
  private relay(op: number, payload: Uint8Array, from: RemoteInfo): void {
    const wire = tagged(composeInner(op, payload));
    const fromKey = this.key(from.address, from.port);
    const room = this.peerRooms.get(fromKey);
    for (const [k, peer] of this.peers) {
      if (k === fromKey) continue;
      if (room !== undefined && this.peerRooms.get(k) !== room) continue;   // r83: 同房校驗
      this.socket.send(wire, peer.port, peer.addr);
    }
  }

  private send(to: RemoteInfo, op: number, payload: Uint8Array): void {
    this.socket.send(tagged(composeInner(op, payload)), to.port, to.address);
  }
}

function composeInner(op: number, payload: Uint8Array): Uint8Array {
  const c = new InnerComposer(op);
  c.putBlob(payload);
  return c.seal();
}

/** ENet app-data tag：送出方向皆前置 0xD1（§10.1 sub_C6FB40）；r179 export＝P2P golden 斷言用 */
export function tagged(inner: Uint8Array): Uint8Array {
  const out = new Uint8Array(inner.length + 1);
  out[0] = 0xd1;
  out.set(inner, 1);
  return out;
}

/** 20005 reply payload：[u32 counter][u32 peerVal] = 8B */
export function build20005Reply(counter: number, peerVal: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setUint32(0, counter >>> 0, true);
  new DataView(out.buffer).setUint32(4, peerVal >>> 0, true);
  return out;
}
