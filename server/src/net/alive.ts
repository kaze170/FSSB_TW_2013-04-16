// net helpers (spec §5.2 / §13.1 net/). ALIVE 契約 r54 RE 定案（MD §5.2）：
// client 每 20s 自送 20000；收到 20000 即刷新時間戳（server echo 即滿足，無需特定
// server 主動週期）；120s 未收 20000 且距上次自送 >10s → client 主動斷線
// （"SYS_CHECK_ALIVE TCPClientDisconnected!"）。MVP 維持 12s 主動推送（額外保險，
// client 對任何收到的 20000 都刷新）＋120s 未收到 client 20000 踢除（server 側防呆）。
import { config } from '../config.ts';

export const ALIVE_OPCODE = 20000;
export const ALIVE_SEND_PERIOD_MS = 12_000;
export const ALIVE_TIMEOUT_MS = 120_000;

export class AliveManager {
  private timer: ReturnType<typeof setInterval> | null = null;
  private sessions: Set<{ send: (op: number, payload?: Uint8Array) => void; lastAliveAt: number }>;
  private kick: (s: any) => void;
  private log: (msg: string) => void;
  private now: () => number;
  constructor(
    sessions: Set<{ send: (op: number, payload?: Uint8Array) => void; lastAliveAt: number }>,
    kick: (s: any) => void,
    log: (msg: string) => void = () => {},
    now: () => number = Date.now,   // 注入時鐘供測試（integration 7.8）
  ) {
    this.sessions = sessions;
    this.kick = kick;
    this.log = log;
    this.now = now;
  }
  start(): void {
    this.timer = setInterval(() => this.tick(), ALIVE_SEND_PERIOD_MS);
    if (typeof this.timer.unref === 'function') this.timer.unref();
  }
  stop(): void { if (this.timer) clearInterval(this.timer); this.timer = null; }
  /** 一次掃描：逾時踢除、其餘推送 20000（公開供測試——integration 7.8 注入時鐘） */
  tick(): void {
    const now = this.now();
    for (const s of this.sessions) {
      if (now - s.lastAliveAt > ALIVE_TIMEOUT_MS) {
        this.log('alive timeout -> kick');
        this.kick(s);
        continue;
      }
      s.send(ALIVE_OPCODE);
    }
  }
}

/** 32118 send-fail report: [u16 op][u32 sent][u32 WSAerr] (client logs only; server mirrors) */
/** 32118 收集（r35 item 9）：最近 100 筆 send-fail 回報（僅記錄，無回應） */
export interface ErrReportEntry { op: number; sent: number; wsaErr: number; at: number }
export const errReportLog: ErrReportEntry[] = [];
export function recordErrReport(op: number, sent: number, wsaErr: number): void {
  errReportLog.push({ op, sent, wsaErr, at: Date.now() });
  if (errReportLog.length > config.ringCap) errReportLog.shift();
}

export function parseErrReport(payload: Uint8Array): { op: number; sent: number; wsaErr: number } | null {
  if (payload.length < 10) return null;
  const op = payload[0] | (payload[1] << 8);
  const sent = (payload[2] | (payload[3] << 8) | (payload[4] << 16) | (payload[5] << 24)) >>> 0;
  const wsaErr = (payload[6] | (payload[7] << 8) | (payload[8] << 16) | (payload[9] << 24)) >>> 0;
  return { op, sent, wsaErr };
}
