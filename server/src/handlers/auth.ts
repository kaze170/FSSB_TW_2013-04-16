// auth/lobby MVP handlers (spec §13.4 item 3 + §9.1).
// 1031/1003/1023 → 1004 success（完整結構）→ 1497 app-layer flag=0。

import type { PacketHandler, TcpSession } from '../transport/tcpSession.ts';
import { parseErrReport, recordErrReport, errReportLog } from '../net/alive.ts';
import {
  buildLogin1004, buildLoginError, LOGIN_ERR,
  buildFriends3408, parseLoginCert, md5hexLower,
  LOGIN_RECONNECT_KICK,
} from './login.ts';
import { store } from '../state/store.ts';
import { MVP_ACCOUNT } from '../state/seed.ts';
import { config } from '../config.ts';
import { dbg, info } from '../net/log.ts';
import { u32le } from '../codec/wire.ts';

export const ERR_REPORT = 32118;
export const APP_LOGIN_OK = 1497; // [u32 already]：!=0 → client T_MSG_NET_048 彈窗+斷線；0 → 進入頻道/選角

// 重連族（r61，§9.1）：userName → 現行 session。同帳二登時舊 session 先收
// S→C 1004 [i32 −18]（4B；T_MSG_ENTH_001）——客端（lobby/room 兩 dispatcher 行為一致）
// 設重連旗標 +0x19C1=1＋sub_C6E5C0 斷線＋清空重建——server 端 50ms 後關閉舊連線
// （延遲確保 −18 幀先沖出 socket）；room 中的舊 session 關閉時由 handleLeave 走正常清房。
const onlineByName = new Map<string, TcpSession>();

/** session 關閉時解除同名註冊（index.ts close hook 呼叫）。 */
export function dropAuthSession(s: TcpSession): void {
  for (const [name, sess] of onlineByName) if (sess === s) onlineByName.delete(name);
}

/** r73 P1-6：按名查線上 session（好友寫操作對端推送用）；離線/未登入 → undefined。 */
export function onlineSession(name: string): TcpSession | undefined {
  return onlineByName.get(name);
}

function handleLoginCert(op: number, payload: Uint8Array, s: TcpSession): void {
  const { cert37, userName } = parseLoginCert(payload);
  // r71 P0-2: 持久化——accounts(cert 原樣/last_ip)→characters(同名單角)→sessions(online)
  const accountId = store.upsertAccount(userName, payload, s._ip);
  const charId = store.upsertCharacter(userName, accountId);
  const sessionId = `${userName}#${Date.now()}#${(Math.random() * 1e9) | 0}`;
  s._sessionId = sessionId;
  store.insertSession(sessionId, accountId, charId, s._ip);
  const old = onlineByName.get(userName);
  if (old && old !== s) {
    info(`[auth] duplicate login "${userName}" -> old session 1004(${LOGIN_RECONNECT_KICK}) + close`);
    try { old.send(1004, buildLoginError(LOGIN_RECONNECT_KICK)); } catch { /* 舊 session 已死則略 */ }
    setTimeout(() => { try { old.terminate(); } catch { /* ignore */ } }, config.kickCloseDelayMs);
  }
  onlineByName.set(userName, s);
  s._userName = userName; // r25: lobby/room 顯示名
  info(`[auth] ${op} cert=${payload.length}B user="${userName}" -> 1004 + 1497(0)`);
  s.send(1004, buildLogin1004({
    userName, userGrade: MVP_ACCOUNT.grade, cashPoints: MVP_ACCOUNT.cashPoints,
    pcBangGrade: MVP_ACCOUNT.pcBangGrade, ageFlag2: 0,
    servers: store.servers(), cert37, adultFlag: 0,
  }));
  s.send(APP_LOGIN_OK, u32le(0));
}


export const authHandlers: Record<number, PacketHandler> = {
  // 登入：1031 認證登入（172B）/ 1003（246B）/ 1023（230B）→ 1004 成功結構（§9.1）
  // r61：共用 handleLoginCert＋重連族（同帳二登 → 舊 session 1004 [−18] 後關閉）
  1031: (_op, payload, s) => handleLoginCert(1031, payload, s),
  1003: (_op, payload, s) => handleLoginCert(1003, payload, s),
  1023: (_op, payload, s) => handleLoginCert(1023, payload, s),
  // 3407 好友清單 ACK（payload=[u32 this[113]] 計數）→ 送 3408 名單（§9.1）
  3407: (_op, _payload, s) => {
    const friends = [0, 1].map((i) => store.friendRecord(i));
    dbg(`[auth] 3407 ack -> 3408 with ${friends.length} friends (md5 attached)`);
    s.send(3408, buildFriends3408(friends));
  },
  12: () => {},                     // 已由狀態機消化（不應到達此處）
  [ERR_REPORT]: (_op, payload) => { // 32118 [u16 op][u32 sent][u32 WSAerr] → 收集（r35 item 9）
    const r = parseErrReport(payload);
    if (r) { recordErrReport(r.op, r.sent, r.wsaErr); store.recordErrReport(r.op, r.sent, r.wsaErr); dbg(`[errReport] op=${r.op} sent=${r.sent} wsaErr=${r.wsaErr} (collected ${errReportLog.length})`); }
  },
};

// exported for tests
export const _internals = { buildLogin1004, buildLoginError, LOGIN_ERR, buildFriends3408, parseLoginCert, md5hexLower };
