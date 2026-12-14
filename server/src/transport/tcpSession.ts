// TCP session state machine (spec §4 handshake + §13.1 transport/tcpSession.ts)
// PLAIN → SENT_HELLO(1497) → GOT_KEY(12 ACK) → ENCRYPTED
// recv_seq mismatch (ok=false) -> destroy (§13.5, client behavior).

import { Endpoint, makeHandshakePayload, plainWire, SKEY_XOR, CKEY_XOR } from '../codec/coder.ts';
import { TcpFramer } from '../codec/frame.ts';

export const HANDSHAKE_HELLO = 10;    // C->S plain, empty
export const HANDSHAKE_S2C = 1497;    // S->C plain, 16B (R1@+3, R2@+7)
export const HANDSHAKE_ACK = 12;      // C->S plain, empty

export type PacketHandler = (opcode: number, payload: Uint8Array, session: TcpSession) => void;

export class TcpSession {
  endpoint: Endpoint | null = null;   // server-side codec (mirrored state)
  state: 'PLAIN' | 'SENT_HELLO' | 'ENCRYPTED' = 'PLAIN';
  lastAliveAt = Date.now();
  // r115: app 動態欄位收斂（原 8 檔 ~35 處 (s as any) 散佈）。MVP 語義下 app 狀態
  // 與 transport session 同生同滅（r111 shutdown 逐 session 收尾），併入此類而非
  // 另立 wrapper（SessionCtx extends 等價但多一層轉換；真 db 拆分時再議）。
  _sessionId?: string;      // auth login 落庫 sessions.id（`${user}#ts#rand`；close/shutdown/alive touch）
  _userName?: string;       // r25 lobby/room 顯示名＋按名查找（auth 設定）
  _ip = '';                 // 連線來源（auth upsertAccount last_ip）
  _lobbyEntered = false;    // r98 終身旗標（5002/6340 廣播過濾；斷線不清）
  _playerSeq?: number;      // lobby 進場序（未登入旁路連線暫名 player${seq}；ensureName）
  private framer: TcpFramer;
  private rand: () => number;
  private write: (data: Uint8Array) => void;
  private destroy: () => void;
  onPacket: PacketHandler;
  private log: (msg: string) => void;
  /** r165 P2-16: 慢速消費者檢查（每次出站 write 後呼叫；true → 拆線）。
   *  index.ts/observer 傳 `sock.writableLength > config.tcpWriteBufferCap`；
   *  離線測試不傳＝無行為差。 */
  private slowCheck: (() => boolean) | null;

  constructor(
    write: (data: Uint8Array) => void,   // raw socket write
    destroy: () => void,                 // raw socket destroy
    onPacket: PacketHandler = () => {},
    log: (msg: string) => void = () => {},
    rand: () => number = () => (Math.random() * 0x100000000) >>> 0,
    slowCheck: (() => boolean) | null = null,
  ) {
    this.write = write;
    this.destroy = destroy;
    this.onPacket = onPacket;
    this.log = log;
    this.rand = rand;
    this.slowCheck = slowCheck;
    this.framer = new TcpFramer(
      (head8) => this.endpoint ? this.endpoint.peekLen(head8) : (head8[6] | (head8[7] << 8)),
      (wire) => this.onWire(wire),
    );
  }

  /** r72: 公開拆除（host 停止時用；destroy 欄本身 private） */
  terminate(): void { this.destroy(); }

  /** raw bytes from the socket */
  onData(chunk: Uint8Array): void {
    if (!this.framer.feed(chunk)) {
      this.log('ring full -> destroy');
      this.destroy();
    }
  }

  send(opcode: number, payload: Uint8Array = new Uint8Array(0)): void {
    if (this.state === 'PLAIN') { this.out(plainWire(opcode, payload)); return; }
    this.out(this.endpoint!.encode(opcode, payload));
  }

  /** r165 P2-16: 慢速消費者拆線後旗標（send 早退——不寫死 socket、不重複 destroy）。 */
  private dead = false;
  /** r165 P2-16: 出站統一出口——write 後檢查慢速消費者（緩衝超限 → 拆線；
   *  不實作 drain 升淹控制＝MVP 防禦語義，deferred write 維持）。 */
  private out(data: Uint8Array): void {
    if (this.dead) return;
    this.write(data);
    if (this.slowCheck?.()) {
      this.log(`slow consumer write buffer over cap -> destroy`);
      this.dead = true;
      this.destroy();
    }
  }

  private onWire(wire: Uint8Array): void {
    if (this.state === 'PLAIN') {
      const opcode = wire[4] | (wire[5] << 8);
      if (opcode !== HANDSHAKE_HELLO) {
        this.log(`plain: expected hello 10, got ${opcode} -> destroy`);
        this.destroy(); return;
      }
      // §4: server sends 1497 with R1/R2, then derives keys; waits for plain 12
      const R1 = this.rand(); const R2 = this.rand();
      this.write(plainWire(HANDSHAKE_S2C, makeHandshakePayload(R1, R2)));
      const skey = (R1 ^ SKEY_XOR) >>> 0;   // r177: named constants 單一來源（coder.ts）
      const ckey = (R2 ^ CKEY_XOR) >>> 0;
      this.endpoint = new Endpoint(skey, ckey, true); // server = mirrored state
      this.state = 'SENT_HELLO';
      this.log(`handshake: sent 1497 (R1=${R1.toString(16)} R2=${R2.toString(16)})`);
      return;
    }
    if (this.state === 'SENT_HELLO') {
      const opcode = wire[4] | (wire[5] << 8);
      if (opcode !== HANDSHAKE_ACK) {
        this.log(`plain: expected ack 12, got ${opcode} -> destroy`);
        this.destroy(); return;
      }
      this.state = 'ENCRYPTED';
      this.endpoint!.enabled = true;   // enable AFTER receiving 12 (client enables its send after 12 too)
      this.lastAliveAt = Date.now();
      this.log('handshake: ack 12 -> ENCRYPTED');
      return;
    }
    // ENCRYPTED
    const { opcode, payload, ok } = this.endpoint!.decode(wire);
    if (!ok) {
      this.log(`recv_seq mismatch (op=${opcode}) -> destroy`);
      this.destroy(); return;
    }
    this.lastAliveAt = Date.now();
    this.onPacket(opcode, payload, this);
  }
}
