// Room view/bundle layer (r82 整理輪自 lobby.ts 拆出)：join/refresh/leave 廣播與
// 大廳 entry bundle——lobby.ts（C→S 分派）與 rejoin.ts（r81 重連流）共用，單向依賴無循環。

import { u32le } from '../codec/wire.ts';
import { dbg } from '../net/log.ts';
import type { TcpSession } from '../transport/tcpSession.ts';
import { RoomManager, type Room, type RoomMember } from '../state/rooms.ts';
import { store } from '../state/store.ts';
import { MVP_WALLET } from '../state/seed.ts';
import {
  build6017Kind1, build6017Kind2, build6017Kind3, build6017Kind4,
  build6030, build4010, build3002, build76, build4006,
  build6110Lobby, build6110Room, build6199,
} from './room.ts';
import { build6300, build6340 } from './friend.ts';
import { build6773, build6301Mails, build6302Gifts, build6315 } from './mailbox.ts';
import { build8713, build5203 } from './event.ts';
import { build15014 } from './minigame.ts';
import {
  build6140, build9135, build9141, build9142, build8072,
} from './gamesync.ts';

/** 進場同步 bundle（r33 item 15）：每人 6140→9135→9141→9142 廣播，再 8072（own team）unicast */
export function sendGameSync(mgr: RoomManager, room: Room): void {
  const entries = [...room.members.entries()];
  for (const [i, [mName]] of entries.entries()) {
    mgr.broadcast(room, 6140, build6140(i, i + 1, mName));
    mgr.broadcast(room, 9135, build9135(i, 0));
    mgr.broadcast(room, 9141, build9141(i));
    mgr.broadcast(room, 9142, build9142(i));
  }
  for (const sess of room.sessions) {
    const mem = room.members.get(mgr.metaOf(sess).userName ?? '');
    if (mem) mgr.sendTo(sess, 8072, build8072(`Team${mem.team}`, mem.team));
  }
}

/** r81 P2-12: 進場同步的 rejoin unicast 變體——同內容只送給剛接回的 session（其餘成員狀態不變）。 */
export function sendGameSyncTo(mgr: RoomManager, s: TcpSession, room: Room): void {
  const entries = [...room.members.entries()];
  for (const [i, [mName]] of entries.entries()) {
    mgr.sendTo(s, 6140, build6140(i, i + 1, mName));
    mgr.sendTo(s, 9135, build9135(i, 0));
    mgr.sendTo(s, 9141, build9141(i));
    mgr.sendTo(s, 9142, build9142(i));
  }
  const mem = room.members.get(mgr.metaOf(s).userName ?? '');
  if (mem) mgr.sendTo(s, 8072, build8072(`Team${mem.team}`, mem.team));
}


// ---------- lobby entry bundle（一次） ----------

export function selfStateOf(mgr: RoomManager, s: TcpSession) {
  return { name: mgr.metaOf(s).userName ?? '', ...store.profile() };
}

export function ensureLobbyEntry(s: TcpSession, mgr: RoomManager, allSessions?: Set<TcpSession>): void {
  if (s._lobbyEntered) return;
  s._lobbyEntered = true;
  s.send(5057);                        // T_EVENT_LOGIN_01 進入頻道完成
  s.send(6077, build6077(0, MVP_WALLET.sp, MVP_WALLET.bp)); // 點數 SP/BP（r159 seed 集中化）
  s.send(5555, build5555([]));         // 無公告
  s.send(6135, build6135(0, 0, 0, 0)); // 角色選擇完成（欄位語義低信心，MVP 全 0）
  s.send(6110, build6110Lobby(selfStateOf(mgr, s))); // 自我狀態（大廳形態 159B）
  // 頻道表 + 旗標批次（§13.4 item 13；r31 併入 entry bundle）
  s.send(8713, build8713(store.channels()));
  s.send(5203, build5203(store.flags()));
  s.send(15014, build15014([]));   // 公告清單（r34 item 16；MVP 空 n=0）
  s.send(6300, build6300(store.friendListOf(s._userName ?? '')));   // 好友批次名單（§13.4 item 10；r73 owner 維度）
  // 信箱資料（r39/r40 定案）：6301 訊息庫重建 + 6302 禮物庫批次（信箱 UI 讀 state+1376/+1380；
  // r75 起走 mailsFor(owner)——6310 寫信的收件信僅收件人可見）
  const myMails = store.mailsFor(s._userName ?? '');
  s.send(6301, build6301Mails(myMails.filter((m) => !m.gift && !m.clubId)));   // r93: kind=2 不入訊息庫
  s.send(6302, build6302Gifts(myMails.filter((m) => !!m.gift)));
  // 特殊服裝店（layer90）清單批次（r40 翻案：原 6741 誤記 → 6773；ingest 後 client 回 6065 ACK）
  s.send(6773, build6773(1, myMails.filter((m) => !m.gift && !m.clubId)));   // r93: kind=2 不入訊息計數
  s.send(6773, build6773(2, myMails.filter((m) => !!m.gift)));
  const gift = myMails.find((m) => !!m.gift);
  if (gift) s.send(6315, build6315(gift));     // 新禮物通知（41B）
  // presence 示範：friend1 上線推播給其他已進大廳者（真 db 後改為真實在線狀態）
  if (allSessions) {
    const pkt = build6340(store.friends()[0]);
    for (const o of allSessions) {
      if (o !== s && o._lobbyEntered) mgr.sendTo(o, 6340, pkt);
    }
  }
}


// ---------- member → builder field adapters ----------

export function memberFields(m: RoomMember) { return { ...m, items: m.items, missions: m.missions }; }
export function playerStateFields(m: RoomMember) { return { ...m, unknown: 0 }; }   // unknown=常數占位（wire 欄；見 build6030）

export function roomListRecord(r: Room): Parameters<typeof build3002>[0] {
  return {
    roomKey: r.roomKey, title: r.title, mapName: r.mapName, roomNo: r.roomNo,
    playerCount: r.members.size, filledSeats: r.members.size,
    unknown17: 0, specialState: r.specialState, hasPwd: r.pwd.length > 0,
    listIcon: r.listIcon, unknown41: 0, unknown19: 0,
    state1: r.state1, state2: r.state2,
    seats: [...r.members.keys()].map((_, i) => i),
  };
}

export function sendRoomListEntry(mgr: RoomManager, s: TcpSession, r: Room): void {
  mgr.sendTo(s, 3002, build3002(roomListRecord(r)));
}

/** 房況刷新：對房內每個 session 送 4010 + 全員 kind1 + 6030 */
export function refreshRoom(mgr: RoomManager, r: Room): void {
  const members = [...r.members.values()];
  for (const s of r.sessions) {
    mgr.sendTo(s, 4010, build4010({
      roomKey: r.roomKey, title: r.title, pwd: r.pwd, roomNo: r.roomNo,
      capacity: r.capacity, winW: 800, winH: 600,
      f66: r.f66, f70: r.f70, f74: r.f74, f83: r.f83, f87: r.f87, f89: r.f89,
      subMode: r.subMode, pcbangExtra: null,
    }, members.length));
    for (const m of members) mgr.sendTo(s, 6017, build6017Kind1(memberFields(m)));
    mgr.sendTo(s, 6030, build6030(members.map(playerStateFields)));
    mgr.sendTo(s, 6199, build6199(members.map((m) => ({ name: m.name, team: m.team }))));
    mgr.sendTo(s, 6110, build6110Room(selfStateOf(mgr, s)));  // 房間形態 155B
  }
}

/** 房列表廣播給大廳中所有人（MVP：本 server 全部連線） */
export function broadcastRoomList(mgr: RoomManager, sessions: Iterable<any>): void {
  for (const s of sessions) {
    if (!s._lobbyEntered) continue;
    for (const r of mgr.rooms.values()) sendRoomListEntry(mgr, s, r);
  }
}

// ---------- 離場語義（leave／rejoin sweep 共用廣播） ----------

/** 離場後的房內廣播（handleLeave／sweepGhost 共用，r81 去重）：比賽中→76 強制結束；
 *  kind3 除名＋房主移交 4006/kind2；解散→kind4；房列表刷新。 */
export function leaveBroadcasts(mgr: RoomManager, allSessions: Iterable<any>,
  res: { room: Room | null; dissolved: boolean; newChiefName: string | null },
  name: string, team: number): void {
  if (res.room && !res.dissolved) {
    if (res.room.matchState !== 'idle') {
      // r38：比賽中離場 → 76（線路 opcode 0x4C → client 重編碼 8280 T_MSG_NET_045 異常/強制結束）
      dbg(`[match] forced end key=${res.room.roomKey} (${res.room.matchState} -> idle by leave)`);
      mgr.broadcast(res.room, 76, build76());
      mgr.resetMatch(res.room);
      mgr.takeMatchRecord(res.room);              // r64: 強制結束不落庫——棄錄
    }
    mgr.broadcast(res.room, 6017, build6017Kind3(name, team));
    if (res.newChiefName) {
      // §9.3.1 4006 房主移交 + kind2 房主旗標更新
      mgr.broadcast(res.room, 4006, build4006(name, res.newChiefName));
      const chief = res.room.members.get(res.newChiefName);
      if (chief) mgr.broadcast(res.room, 6017, build6017Kind2({
        name: chief.name, team: chief.team, chief: chief.chief, ready: chief.ready,
        newMail: chief.newMail, clubLogo: chief.clubLogo, slotNum: chief.slotNum,
      }));
    }
    broadcastRoomList(mgr, allSessions);
  } else if (res.room) {
    mgr.broadcast(res.room, 6017, build6017Kind4());   // 解散
    broadcastRoomList(mgr, allSessions);
  }
}

export function handleLeave(mgr: RoomManager, allSessions: Iterable<any>, s: any): void {
  const room = mgr.roomOf(s);
  const name = mgr.metaOf(s).userName;
  if (!room || !name) return;
  // r79：觀戰者（不在 members）離場＝靜默——不送 6017 kind3/4006/房列表（從未入冊）
  if (!room.members.has(name)) {
    mgr.leave(s);
    dbg(`[room] spectator leave key=${room.roomKey} user=${name} (silent)`);
    return;
  }
  const team = room.members.get(name)?.team ?? 0;
  const res = mgr.leave(s);
  dbg(`[room] leave key=${room.roomKey} user=${name}${res.newChiefName ? ` chief->${res.newChiefName}` : ''}${res.dissolved ? ' (dissolved)' : ''}`);
  leaveBroadcasts(mgr, allSessions, res, name, team);
}

/** 加入房間後新人收的全況 bundle（3007/8005 共用）：4010 + 全員 kind1 + 6030 + 6199 + 6110(room) */
export function sendJoinBundle(mgr: RoomManager, s: any, room: Room): void {
  mgr.sendTo(s, 4010, build4010({
    roomKey: room.roomKey, title: room.title, pwd: room.pwd, roomNo: room.roomNo,
    capacity: room.capacity, winW: 800, winH: 600,
    f66: room.f66, f70: room.f70, f74: room.f74, f83: room.f83, f87: room.f87, f89: room.f89,
    subMode: room.subMode, pcbangExtra: null,
  }, room.members.size));
  for (const m of room.members.values()) mgr.sendTo(s, 6017, build6017Kind1(memberFields(m)));
  mgr.sendTo(s, 6030, build6030([...room.members.values()].map(playerStateFields)));
  mgr.sendTo(s, 6199, build6199([...room.members.values()].map((m) => ({ name: m.name, team: m.team }))));
  mgr.sendTo(s, 6110, build6110Room(selfStateOf(mgr, s)));
}

// ---------- misc builders（8006 配對 §9.3.0／7019 換邊 §9.13；r82 自 lobby.ts 併入） ----------

/** 8006 配對結果（r31 逐行定案 sub_A2D860）：[u32 a][u32 result][u32 c][u8 d] = 13B；
 *  result==0 → 進房路徑（state+4828=d、state+4824=0、layer3(14)+layer5）、result==−21 → T_MSG_MATCH_072 彈窗 */
export function build8006(a: number, result: number, c: number, d: number): Uint8Array {
  const out = new Uint8Array(13);
  out.set(u32le(a >>> 0), 0);
  out.set(u32le(result >>> 0), 4);
  out.set(u32le(c >>> 0), 8);
  out[12] = d & 0xff;
  return out;
}

/** 7019 換邊/座位移動通知（§9.13 sub_A2DBC0）：[u32 a][u32 b] = 8B（client 以自我記錄+32 決定 a/b 解讀序；gate：觀戰 &0x10 忽略） */
export function build7019(a: number, b: number): Uint8Array {
  return new Uint8Array([...u32le(a >>> 0), ...u32le(b >>> 0)]);
}

// ---------- §9.2 builders ----------

/** 6077 點數更新：[u32 x][u32 a][u32 b]（a→state+1416+2500=SP 顯示、b→+2496=BP 顯示） */
export function build6077(x: number, spBpA: number, spBpB: number): Uint8Array {
  return new Uint8Array([...u32le(x), ...u32le(spBpA), ...u32le(spBpB)]);
}

/** 5555 公告：[u8 N][N × {u8 slot; 300B blob}]，N>5 整包被 client 忽略 */
export function build5555(ads: { slot: number; blob: Uint8Array }[]): Uint8Array {
  if (ads.length > 5) throw new Error('5555 N>5 -> packet ignored by client');
  const chunks: Uint8Array[] = [Uint8Array.of(ads.length)];
  for (const ad of ads) {
    const b = new Uint8Array(300);
    b.set(ad.blob.subarray(0, 300));
    chunks.push(Uint8Array.of(ad.slot & 0xff), b);
  }
  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

/** 6135 角色建立/選擇完成：[u32 a][u32 b][u32 c][u32 d]
 *  （+252=a、+240=b、+332=d；c 供 3 次迴圈；旗標→state+6688/6689/6690/6692） */
export function build6135(a: number, b: number, c: number, d: number): Uint8Array {
  return new Uint8Array([...u32le(a), ...u32le(b), ...u32le(c), ...u32le(d)]);
}
