// r81 P2-12 重連完整流（r82 整理輪自 lobby.ts 拆出）：比賽中斷線＝ghost（保留席位、比賽繼續）
// ＋ 3001/3003 入口同名 rejoin（restore bundle）。⚠ MVP 假設（零 wire 變更）：真 client 的斷線重連
// UI 與 1004 −19 觸發點需實機錄製（§9.1 r61）——server 端 rejoin 觸發點選 3001（客端 4010/6199/6030
// 分派即進房 UI，與 3007 同 bundle）。

import { dbg } from '../net/log.ts';
import { config } from '../config.ts';
import type { TcpSession } from '../transport/tcpSession.ts';
import { RoomManager } from '../state/rooms.ts';
import { armChallenge } from '../anticheat.ts';
import { build8304 } from './room.ts';
import { build9171, build9177 } from './minigame.ts';
import { leaveBroadcasts, handleLeave, sendJoinBundle, sendGameSyncTo } from './roomView.ts';

// ---------- r81 P2-12 重連完整流：比賽中斷線＝ghost（保留席位、比賽繼續）＋ 3001 同名 rejoin ----------
// ⚠ MVP 假設（零 wire 變更）：真 client 的斷線重連 UI 與 1004 −19 觸發點需實機錄製（§9.1 r61）；
//   server 端 rejoin 觸發點選 3001（大廳入口）——客端 4010/6199/6030 分派即進房 UI（與 3007 同 bundle）。

const ghostTimers = new Map<string, ReturnType<typeof setTimeout>>();

/** TCP close 分流（index.ts 呼叫，取代直接 handleLeave）：比賽中成員＝ghost——僅拆 session 連結，
 *  席位/loaded/ready 保留、**比賽繼續不廣播 76**；idle/loading＝原離場語義；觀戰者＝靜默。 */
export function handleDisconnect(mgr: RoomManager, allSessions: Iterable<TcpSession>, s: TcpSession): void {
  const room = mgr.roomOf(s);
  const name = mgr.metaOf(s).userName;
  if (!room || !name) return;                     // 未登入/未入房：無房面行為
  if (!room.members.has(name)) { mgr.leave(s); return; }   // r79 觀戰者靜默
  if (room.matchState === 'playing') {
    mgr.detach(s);
    mgr.markGhost(name, room);
    dbg(`[rejoin] ghost key=${room.roomKey} user=${name} grace=${config.reconnectGraceMs}ms (match continues)`);
    const t = setTimeout(() => {
      ghostTimers.delete(name);
      sweepGhost(mgr, allSessions, name);
    }, config.reconnectGraceMs);
    t.unref?.();                                  // r81：不阻 test process 收尾（server loop 由 listener 維持）
    ghostTimers.set(name, t);
    return;
  }
  handleLeave(mgr, allSessions, s);               // idle：原語義；loading：76 強制結束＋離場
}

/** r81: ghost grace 逾時——仍無 session 綁定才除名（rejoin 已清 ghost 註冊 → no-op）。 */
function sweepGhost(mgr: RoomManager, allSessions: Iterable<any>, name: string): void {
  if (!mgr.ghosts.has(name)) return;              // 已 rejoin／已清
  const k = mgr.ghosts.get(name)!;
  const res = mgr.dropMember(k, name);
  dbg(`[rejoin] ghost sweep user=${name} key=${k}${res.dissolved ? ' (dissolved)' : ''}`);
  leaveBroadcasts(mgr, allSessions, res, name, res.leftTeam);
}

/** r81: 3001/3003 入口先查 ghost——同名且席位仍在 → 送 restore bundle（4010+kind1×N+6030+6199+6110
 *  ＋playing 時 8304+7071(arm)+gamesync unicast）並取消 grace timer；回傳是否已接回。 */
export function tryRejoinEntry(mgr: RoomManager, allSessions: Iterable<any>, s: any): boolean {
  const name = mgr.metaOf(s).userName;
  if (!name) return false;
  const room = mgr.tryRejoin(s, name);
  if (!room) return false;
  const t = ghostTimers.get(name);
  if (t) { clearTimeout(t); ghostTimers.delete(name); }
  dbg(`[rejoin] user=${name} back in room key=${room.roomKey} (${room.matchState})`);
  sendJoinBundle(mgr, s, room);
  if (room.matchState === 'playing') {
    const [k1, k2, k3] = room.matchKeys;
    mgr.sendTo(s, 8304, build8304(k1, k2, k3));
    mgr.sendTo(s, 7071, new Uint8Array(0));
    // r160: 重連新 session 亦補比賽內字典（同 6022 開賽——fresh client 需重下載）
    mgr.sendTo(s, 9171, build9171([]));
    mgr.sendTo(s, 9177, build9177([], []));
    armChallenge(s);
    sendGameSyncTo(mgr, s, room);                 // unicast——其餘成員狀態不變
  }
  return true;
}

