// opcode router + default logging (spec §13.1 handlers/)

import type { PacketHandler, TcpSession } from '../transport/tcpSession.ts';
import { authHandlers } from './auth.ts';
import { friendHandlers } from './friend.ts';
import { mailboxHandlers } from './mailbox.ts';
import { guildHandlers } from './guild.ts';
import { ALIVE_OPCODE } from '../net/alive.ts';
import { dbg } from '../net/log.ts';
import { config } from '../config.ts';

export function hex(p: Uint8Array, max = 48): string {
  let s = '';
  for (let i = 0; i < Math.min(p.length, max); i++) s += p[i].toString(16).padStart(2, '0');
  return s + (p.length > max ? `…(${p.length}B)` : '');
}

export class Router {
  private handlers = new Map<number, PacketHandler>();
  /** r117: per-conn 速率窗（WeakMap——session 物件鍵，GC 免清理） */
  private rateWin = new WeakMap<TcpSession, { start: number; count: number }>();
  on(opcode: number, h: PacketHandler): this { this.handlers.set(opcode, h); return this; }
  /** 註冊一群 handlers（lobby/room/game…），opcode 重複時後者覆蓋。 */
  register(handlers: Record<number, PacketHandler>): this {
    for (const [op, h] of Object.entries(handlers)) this.on(Number(op), h);
    return this;
  }
  /** r71 P0-2: ALIVE echo 旁路 hook（index.ts 接 store.touchSession——sessions.last_alive_at） */
  onAliveTouch: ((s: TcpSession) => void) | null = null;
  constructor() {
    // ALIVE echo (§5.2): client sends 20000 every 20s; server mirrors immediately.
    this.on(ALIVE_OPCODE, (_op, _payload, s) => { this.onAliveTouch?.(s); s.send(ALIVE_OPCODE); });
    this.register(authHandlers);
    this.register(friendHandlers());
    this.register(mailboxHandlers());
    this.register(guildHandlers());
  }
  dispatch: PacketHandler = (opcode, payload, session) => {
    // r117: TCP per-conn 速率閘（UDP p2p 240/s 對稱——僅丟溢不除名不踢）。
    // 單 conn 失控灌入（fuzz 實證可達數萬 op/s）在進 handler/DB 前擋下；窗寬 rateWindowMs。
    const limit = config.tcpRateLimitPerSec;
    if (limit > 0) {
      const now = Date.now();
      const w = this.rateWin.get(session);
      if (!w || now - w.start >= config.rateWindowMs) {
        this.rateWin.set(session, { start: now, count: 1 });
      } else if (w.count >= limit) {
        dbg(`[router] rate limited op=${opcode} (> ${limit}/s)`);
        return;
      } else {
        w.count++;
      }
    }
    const h = this.handlers.get(opcode);
    if (h) {
      // r104: handler throw must never kill the process (mails 滿盒 UNIQUE 例外
      // 實證沿此路徑直上 uncaughtException) — log and keep the session alive.
      try {
        h(opcode, payload, session);
      } catch (e) {
        console.error(`[router] handler ${opcode} threw:`, e);
      }
      return;
    }
    dbg(`[router] opcode ${opcode} (0x${opcode.toString(16)}) ${payload.length}B ${hex(payload)} — no handler (MVP TODO)`);
  };
}
