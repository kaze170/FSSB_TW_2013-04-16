// Room C→S dispatch (§9.3.0) — lobby/room handlers (r82 整理輪：view/bundle 層拆至
// roomView.ts、r81 重連流拆至 rejoin.ts；本檔只留 builder-級分派與比賽流狀態機)。

import type { PacketHandler, TcpSession } from '../transport/tcpSession.ts';
import { cstr, u32le } from '../codec/wire.ts';
import { dbg } from '../net/log.ts';
import { RoomManager, type Room } from '../state/rooms.ts';
import { store } from '../state/store.ts';
import {
  build6017Kind1, build6017Kind2, build6030, build4014, build5002,
  build6301, build8304, build6047,
} from './room.ts';
import { onlineSession } from './auth.ts';
import { armChallenge, verify7072, anticheatKick, audit7072 } from '../anticheat.ts';
import {
  build8006, build7019, sendGameSync, ensureLobbyEntry, sendRoomListEntry,
  refreshRoom, broadcastRoomList, sendJoinBundle, handleLeave,
  memberFields, playerStateFields,
} from './roomView.ts';
import { tryRejoinEntry } from './rejoin.ts';
import {
  build9310, build9311, build9312, build9313, build9314, build9316,
  build9322, build9326, build9334, build9191, build9259,
  build9171, build9177,
} from './minigame.ts';

// ---------- C→S handlers (§9.3.0) ----------


export function roomHandlers(mgr: RoomManager, allSessions: Set<TcpSession>): Record<number, PacketHandler> {
  let lobbySeq = 0;
  function ensureName(s: TcpSession): boolean {
    if (!mgr.metaOf(s).userName) {
      // 登入（auth）已寫 _userName；未登入的旁路連線（observer/測試）用進場序暫名
      // r121 盤點修：_playerSeq 自 r115 提取後零寫入點（暫名恆 'player'）——補計數器
      if (s._userName === undefined) s._playerSeq ??= ++lobbySeq;
      mgr.setUserName(s, s._userName ?? `player${s._playerSeq}`);
      if (s._userName === undefined) s._userName = mgr.metaOf(s).userName;
    }
    return true;
  }

  return {
    // 3001 [u32 anchor][u32 dir] / 3003 [u32 kind] → 每房一包 3002
    // r81 P2-12：入口先查 ghost——比賽中斷線的同名 session 接回（restore bundle）→ 不進大廳
    3001: (_op, _p, s) => {
      ensureName(s);
      if (tryRejoinEntry(mgr, allSessions, s)) return;
      ensureLobbyEntry(s, mgr, allSessions);
      for (const r of mgr.rooms.values()) sendRoomListEntry(mgr, s, r);
    },
    3003: (_op, _p, s) => {
      ensureName(s);
      if (tryRejoinEntry(mgr, allSessions, s)) return;
      ensureLobbyEntry(s, mgr, allSessions);
      for (const r of mgr.rooms.values()) sendRoomListEntry(mgr, s, r);
    },
    // 3005 [u32 0][u32 0][title 33][pwd 17][mode][levelLimit][?u8][u32 -1][u32 -1] = 66(+1)B
    3005: (_op, p, s) => {
      ensureName(s); ensureLobbyEntry(s, mgr, allSessions);
      if (mgr.roomOf(s)) return;                        // 已在房中
      const title = cstr(p, 8, 33);
      const pwd = cstr(p, 41, 17);
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const mode = dv.getUint32(58, true);
      const levelLimit = dv.getInt32(62, true) | 0;
      const room = mgr.createRoom(s, title, pwd, 'map_00', mode, levelLimit,
        mode === 4 ? 8 : 6);
      if (!room) return;
      dbg(`[room] 3005 create key=${room.roomKey} no=${room.roomNo} "${title}" mode=${mode} cap=${room.capacity}`);
      refreshRoom(mgr, room);
      broadcastRoomList(mgr, allSessions);
    },
    // 3007 [u32 spectate][u32 quickFlag][u32 roomKey][u32 -1][u32 -1] = 20B
    3007: (_op, p, s) => {
      ensureName(s); ensureLobbyEntry(s, mgr, allSessions);
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const spectate = dv.getUint32(0, true);
      const quickFlag = dv.getUint32(4, true);
      const roomKey = dv.getInt32(8, true) | 0;
      let target: Room | null = null;
      if (quickFlag === 0 && roomKey > 0) target = mgr.rooms.get(roomKey) ?? null;
      else target = mgr.rooms.values().next().value ?? null;   // MVP 快速加入：第一間
      if (!target) { dbg(`[room] 3007 miss spectate=${spectate} quick=${quickFlag} key=${roomKey} rooms=${[...mgr.rooms.keys()].join(',')}`); return; }   // 無此房（key 錯/房已滅）——靜默忽略（客端無 4010 即無進房）
      const room = mgr.joinRoom(s, target.roomKey, spectate !== 0);
      if (!room) return;
      dbg(`[room] 3007 join key=${target.roomKey} user=${mgr.metaOf(s).userName ?? ''} spectate=${spectate}`);
      sendJoinBundle(mgr, s, room);
      // r79：觀戰者不在 members——不送 6017 kind1 自我成員卡（名冊只含參賽者）
      const mem = room.members.get(mgr.metaOf(s).userName ?? '');
      if (mem) mgr.broadcast(room, 6017, build6017Kind1(memberFields(mem)), s);
      broadcastRoomList(mgr, allSessions);
    },
    // 8005 快速/指定房配對（§13.4 item 13；§9.3.0 subcmd1=[u32 1]（dword_11B6A84 時 +[u8 recType][u32 A][u32 B][u8 a3]=14B，r65）、
    // subcmd0=[u32 0][u32 roomKey]；S→C 8006 13B（r31 sub_A2D860 定案））
    8005: (_op, p, s) => {
      ensureName(s); ensureLobbyEntry(s, mgr, allSessions);
      if (mgr.roomOf(s)) return;                        // 已在房中
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const subcmd = p.length >= 4 ? dv.getUint32(0, true) : 1;
      let target: Room | null = null;
      if (subcmd === 0 && p.length >= 8) {
        const key = dv.getInt32(4, true) | 0;
        if (key > 0) target = mgr.rooms.get(key) ?? null;      // 指定房配對
        if (!target) {                                  // 指定房不存在 → MATCH_072（-21）
          mgr.sendTo(s, 8006, build8006(0, -21, key > 0 ? key : 0, 0));
          return;
        }
      }
      if (!target) target = mgr.rooms.values().next().value ?? null; // 快速配對：現有房
      if (!target) {
        // 無房可配：代建一間（mode 4 → cap 8）
        const room = mgr.createRoom(s, 'Match', '', 'map_00', 4, -1, 8);
        if (!room) return;
        dbg(`[pair] 8005 quick: created key=${room.roomKey} no=${room.roomNo}`);
        mgr.sendTo(s, 8006, build8006(0, 0, room.roomKey, 0));
        sendJoinBundle(mgr, s, room);
        broadcastRoomList(mgr, allSessions);
        return;
      }
      const room = mgr.joinRoom(s, target.roomKey, false);
      if (!room) { mgr.sendTo(s, 8006, build8006(0, -21, target.roomKey, 0)); return; } // MATCH_072
      dbg(`[pair] 8005 subcmd=${subcmd} join key=${room.roomKey} user=${mgr.metaOf(s).userName}`);
      mgr.sendTo(s, 8006, build8006(0, 0, room.roomKey, 0));
      sendJoinBundle(mgr, s, room);
      const mem = room.members.get(mgr.metaOf(s).userName ?? '')!;
      mgr.broadcast(room, 6017, build6017Kind1(memberFields(mem)), s);
      broadcastRoomList(mgr, allSessions);
    },
    // 15301（空）準備 toggle → 廣播 kind2
    15301: (_op, _p, s) => {
      const mem = mgr.toggleReady(s);
      if (!mem) return;
      mgr.broadcast(mgr.roomOf(s)!, 6017, build6017Kind2({
        name: mem.name, team: mem.team, chief: mem.chief, ready: mem.ready,
        newMail: mem.newMail, clubLogo: mem.clubLogo, slotNum: mem.slotNum,
      }));
    },
    // 6020 [u32 team] 換隊 → 廣播 kind2 + 6030 刷新
    6020: (_op, p, s) => {
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const mem = mgr.changeTeam(s, p.length >= 4 ? dv.getUint32(0, true) : 0);
      const room = mgr.roomOf(s);
      if (!mem || !room) return;
      mgr.broadcast(room, 6017, build6017Kind2({
        name: mem.name, team: mem.team, chief: mem.chief, ready: mem.ready,
        newMail: mem.newMail, clubLogo: mem.clubLogo, slotNum: mem.slotNum,
      }));
      mgr.broadcast(room, 6030, build6030([...room.members.values()].map(playerStateFields)));
    },
    // 6069（空）離開 → kind3 廣播 + 房列表刷新
    6069: (_op, _p, s) => handleLeave(mgr, allSessions, s),
    // 6022 [u32 0] 開賽（房主；全員 ready）→ 廣播 6301（r39 翻案＝訊息庫重建；MVP 佔位，名冊由 6140/6030 交付）→ loading
    6022: (_op, _p, s) => {
      ensureName(s);
      const err = mgr.startMatch(s);
      const room = mgr.roomOf(s);
      if (!room) return;
      if (err) {
        dbg(`[match] 6022 rejected: ${err}`);
        mgr.sendTo(s, 6047, build6047(2));         // T_MSG_MATCH_012 系統訊息
        return;
      }
      const roster = [...room.members.values()].map((m) => ({ team: m.team, name: m.name }));
      dbg(`[match] 6022 start key=${room.roomKey} roster=${roster.length} -> loading`);
      mgr.broadcast(room, 6301, build6301(roster));
    },
    // 6046 取消開賽 → 回 idle（MVP：僅房主/loading 中）
    6046: (_op, _p, s) => {
      const room = mgr.roomOf(s);
      const name = mgr.metaOf(s).userName;
      const mem = room?.members.get(name ?? '');
      if (room && mem?.chief && room.matchState !== 'idle') {
        dbg(`[match] 6046 cancel key=${room.roomKey}`);
        mgr.resetMatch(room);
        mgr.takeMatchRecord(room);                // r64: 取消不落庫——棄錄防 map 殘留
      }
    },
    9100: (_op, _p, s) => {
      const { all, room } = mgr.memberLoaded(s);
      if (room && all) {   // r81：memberLoaded 自帶 loading 閘——playing 中（rejoin 補送 9100）→ all=false no-op
        const [k1, k2, k3] = room.matchKeys;
        dbg(`[match] all loaded key=${room.roomKey} -> playing (keys ${k1}/${k2}/${k3})`);
        mgr.broadcast(room, 8304, build8304(k1, k2, k3));
        mgr.broadcast(room, 7071);              // 防作弊統計挑戰（r32 item 14；client 回 7072 80B）
        // r160: 比賽內字典下載（同 9102——RE：客端收畢置 state+6612=1；MVP 空示範 N=0/A=0/B=0）
        mgr.broadcast(room, 9171, build9171([]));
        mgr.broadcast(room, 9177, build9177([], []));
        for (const sess of room.sessions) armChallenge(sess);   // r80 P1-11：arm 全房 sessions
        sendGameSync(mgr, room);               // 進場同步（r33 item 15）
      }
    },
    // 9102（空）準備完成：MVP 同 9100 標記（loading 中）
    9102: (_op, _p, s) => {
      const { all, room } = mgr.memberLoaded(s);
      if (room && all) {   // r81：同上——loading 閘在 memberLoaded 內

        const [k1, k2, k3] = room.matchKeys;
        mgr.broadcast(room, 8304, build8304(k1, k2, k3));
        mgr.broadcast(room, 7071);
        // r160: 比賽內字典下載（9171 系統訊息字典＋9177 資源字典——RE：客端收畢置
        // state+6612=1；MVP 空示範 N=0/A=0/B=0（形狀＝契約、內容空＝15014/5555 同族）——
        // 真值/時機 §15.5 #4/#5 實機錄包）
        mgr.broadcast(room, 9171, build9171([]));
        mgr.broadcast(room, 9177, build9177([], []));
        for (const sess of room.sessions) armChallenge(sess);   // r80 P1-11
        sendGameSync(mgr, room);
      }
    },
    // 8499 host 比賽結果回報 43B（r27 逐行更正：v8[0]=this+1228/[4]=+1236/[8]=+1240/
    // [12]=(sub_808D30+70→+16+1)/2/[16..30]=reporter15/[31]=v12 u32(sub_AF0040 輸出)/
    // [35]=a(game+560 比分A 低信心)/[39]=b(game+276 比分B 低信心)——r39 語義標註）
    // → 記錄 + 廣播 8064（GameEND 正常結束）→ 回 idle
    8499: (_op, p, s) => {
      if (p.length < 43) {
        dbg(`[match] 8499 short payload ${p.length}B — ignored`);
        return;
      }
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const f1 = dv.getUint32(0, true);
      const f2 = dv.getUint32(4, true);
      const round = dv.getUint32(8, true);
      const half = dv.getUint32(12, true);
      const reporter = cstr(p, 16, 15);
      const v12 = dv.getUint32(31, true);
      const a = dv.getUint32(35, true);
      const b = dv.getUint32(39, true);
      dbg(`[match] 8499 report f1=${f1} f2=${f2} round=${round} half=${half} reporter="${reporter}" v12=${v12} a=${a} b=${b}`);
      const room = mgr.roomOf(s);
      if (room) {
        if (half === 1) {
          // 中場回報 → 換邊通知（r32 item 14；MVP 假設 half==1=中場換邊，sub_A2DBC0 8B）
          // r68：7019 [a][b]=座位/隊伍槽位對（客端依自我記錄+32 選目的地＋移動 avatar＋音效 25/26，
          // 觀戰 gate &0x10 忽略）——[0][1]=team 0/1 槽位，假設成立
          mgr.broadcast(room, 7019, build7019(0, 1));
        }
        mgr.broadcast(room, 8064);                // GameEND：layer(3) + +996 旗標（正常結束）
        mgr.resetMatch(room);
        // r64: 比賽結束落庫 hook（index.ts 接 store.recordMatchResult → match_results）
        mgr.onMatchEnd?.({ roomKey: room.roomKey, mode: room.mode, a, b, half,
          frames: mgr.takeMatchRecord(room) });
      }
    },
    // 7072 防作弊統計回應（r32 定案 sub_A2A940 送端 80B）→ r80 P1-11 驗證落地：
    // LEN → UNSOLICITED → DUPLICATE → HASH_DOMAIN → HASH_MISMATCH(strict mirror 重算比對)；
    // 違規 → anticheat_reports 落盤 + 7043 [-3][name15]（sub_A2D2A0 踢除流程）+ 拆線；通過 → 無回覆
    7072: (_op, p, s) => {
      const name = mgr.metaOf(s).userName;
      const v = verify7072(s, p);
      if (!v.ok) {
        anticheatKick(mgr, s, v.kind!, `${v.detail} (len=${p.length})`);
        return;
      }
      audit7072(p, name ?? '(anon)');
    },
    // 結算 ACK 族（§9.4）：8502/8504 空、8506 [u32]、8508 [char15][u32×3]=27B — 僅記錄
    8502: (_op, p, s) => dbg(`[match] 8502 pcbang-bonus ack ${p.length}B from ${mgr.metaOf(s).userName}`),
    8504: (_op, p, s) => dbg(`[match] 8504 settlement ack ${p.length}B from ${mgr.metaOf(s).userName}`),
    8506: (_op, p, s) => {
      const v = p.length >= 4 ? new DataView(p.buffer, p.byteOffset, 4).getUint32(0, true) : -1;
      dbg(`[match] 8506 value=${v}`);
    },
    8508: (_op, p, s) => {
      const name = p.length >= 15 ? cstr(p, 0, 15) : '';
      dbg(`[match] 8508 settlement info name="${name}" ${p.length}B`);
    },
    // 6330 一般聊天（§9.5 C→S，r26 Capstone 更正：
    // [u8 receiverLo][char15 target 傾向（r65：UI cmd 6331 寫入 layer 成員→T_MSG_FRIEND_004 流）][u8 flag if receiver==1]；
    6330: (_op, p, s) => {
      const name = mgr.metaOf(s).userName;
      if (!name || p.length < 2) return;
      const text = cstr(p, 1, 15);
      const kind = 1;
      dbg(`[chat] 6330 user=${name} text="${text}"`);
      const room = mgr.roomOf(s);
      const pkt = build5002(kind, 0, name, 0, text);
      if (room) mgr.broadcast(room, 5002, pkt);
      else for (const o of allSessions) if (o._lobbyEntered) mgr.sendTo(o, 5002, pkt);
    },
    // 9232（空）加入小遊戲 → 問答示範鏈廣播房內（r34 item 16；真 server 由遊戲模式驅動，MVP 以 9232 觸發）
    9232: (_op, _p, s) => {
      const room = mgr.roomOf(s);
      if (!room) return;
      dbg(`[minigame] 9232 join -> quiz demo key=${room.roomKey}`);
      const quiz = [
        [9310, build9310(1)],
        [9311, build9311(1, 'Freestyle MVP quiz: 1+1=?')] as [number, Uint8Array],
        [9312, build9312(1)],
        [9313, build9313(1, 1)],
        [9314, build9314(1)],
        [9316, build9316(2)],
        [9322, build9322()],
        [9326, build9326(1)],
        [9334, build9334(3, 2)],
        [9191, build9191()],
        [9259, build9259(1, 0, room.members.size)],
      ] as [number, Uint8Array][];
      for (const [op, pkt] of quiz) mgr.broadcast(room, op, pkt);
    },
    // 9315（空）棄欄（button_giveup）→ 僅記錄（server 端處理未錄製）
    9315: (_op, _p, s) => dbg(`[minigame] 9315 giveup from ${mgr.metaOf(s).userName}`),
    // 6038 名片/詳細資訊請求（sub_45A560：[u16 kind][u32 if kind==1或5][char15 name][u32 if kind==1]）— 僅記錄
    6038: (_op, p, s) => {
      if (p.length < 2) return;
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const kind = dv.getUint16(0, true);
      let off = 2;
      let arg = '';
      if (kind === 1 || kind === 5) { arg = ` d=${p.length >= off + 4 ? dv.getUint32(off, true) : '?'} `; off += 4; }
      const name = p.length >= off + 15 ? cstr(p, off, 15) : '';
      dbg(`[info] 6038 kind=${kind}${arg} name="${name}" from ${mgr.metaOf(s).userName}`);
    },
    // 6095 大廳就緒/拉取（空）／6411 開公會視窗／6413 關公會視窗／6121 公會資訊請求（皆空）— 僅記錄
    6095: (_op, _p, s) => dbg(`[lobby] 6095 ready from ${mgr.metaOf(s).userName}`),
    6411: (_op, _p, s) => dbg(`[guild] 6411 open window from ${mgr.metaOf(s).userName}`),
    6413: (_op, _p, s) => dbg(`[guild] 6413 close window from ${mgr.metaOf(s).userName}`),
    6121: (_op, _p, s) => dbg(`[guild] 6121 info request from ${mgr.metaOf(s).userName}`),
    // 4003 邀請（§9.3.2：[u32 roomKind][char15 name]=19B；button_invite/button_teaminvite）→
    // target 收 **6039 [u32 0]**（T_MSG_FRIEND_007 邀請彈窗；§9.3.2/§9.9 解碼證據，r37）
    4003: (_op, p, s) => {
      ensureName(s);
      const inviter = mgr.metaOf(s).userName;
      if (!inviter || p.length < 19) return;
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const roomKind = dv.getUint32(0, true);
      const name = cstr(p, 4, 15);
      dbg(`[invite] 4003 kind=${roomKind} inviter="${inviter}" -> "${name}"`);
      const target = [...allSessions].find((x) => x._userName === name);
      if (target) mgr.sendTo(target, 6039, u32le(0));
    },
    // 4005 房內玩家列表邀請（[char15 name]）→ 同 4003（6039 彈窗）
    4005: (_op, p, s) => {
      ensureName(s);
      const inviter = mgr.metaOf(s).userName;
      if (!inviter || p.length < 15) return;
      const name = cstr(p, 0, 15);
      dbg(`[invite] 4005 inviter="${inviter}" -> "${name}"`);
      const target = [...allSessions].find((x) => x._userName === name);
      if (target) mgr.sendTo(target, 6039, u32le(0));
    },
    // 4001 大廳好友視窗邀請（[u32 targetIdx][u32 0]=8B）/ 4017 遊戲內邀請（[char16 name]）— MVP 僅記錄
    4001: (_op, p, s) => dbg(`[invite] 4001 idx=${p.length >= 4 ? new DataView(p.buffer, p.byteOffset, 4).getUint32(0, true) : -1} from ${mgr.metaOf(s).userName}`),
    4017: (_op, p, s) => dbg(`[invite] 4017 name="${p.length >= 15 ? cstr(p, 0, 16) : ''}" from ${mgr.metaOf(s).userName}`),
    // 5503 踢人（§9.3.2：[char15 name]=15B）→ 房主對房內 target 強制離開（handleLeave）＋
    // r66：5503 專用 S→C 不存在（五處反證）——kicker 回饋即下方房況廣播
    // target 收 4014 err=-1（T_MSG_MATCH_040；r37 MVP 假設——踢除專用 S→C 未解碼，取最近似已解通知）
    5503: (_op, p, s) => {
      const kicker = mgr.metaOf(s).userName;
      if (!kicker || p.length < 15) return;
      const room = mgr.roomOf(s);
      const mem = room?.members.get(kicker);
      if (!room || !mem?.chief) return;
      const name = cstr(p, 0, 15);
      const target = [...room.sessions].find((x) => mgr.metaOf(x).userName === name);
      if (!target) return;
      dbg(`[kick] 5503 chief="${kicker}" kicks "${name}" key=${room.roomKey}`);
      mgr.sendTo(target, 4014, build4014(0, -1, kicker));
      handleLeave(mgr, allSessions, target);
    },
    // 6133 自我名單回報（r37 逐行定案：Room sub_82DBC0/VSLobby sub_A91D30 兩送出端 case26 同構；
    // UI cmd26 [u8 flag][u32][u32] flag!=0 → memcpy(state+1703/+1670, 15) → C→S [char15]=15B。S→C 回應未解碼）
    6133: (_op, p, s) => dbg(`[room] 6133 self-list "${p.length >= 15 ? cstr(p, 0, 15) : ''}" from ${mgr.metaOf(s).userName}`),
    // 5001 聊天/密語主通道（r77 翻案定案，sub_5E8D70 @0x005E8D70；呼叫端 ClubLobby sub_652190/
    // Lobby sub_702D30/MyClub sub_734180 逐行——kind 3 必帶對象名、其餘必無，11 呼叫端全查）：
    // r26「6330=一般/6343=公會文字」降級為副訊號（guard receiver==0&&flag==0 時 6330/6343/6345
    // 根本不送；文字真通道＝5001，密語 UI 解析 "//名字 訊息" 後 sub_5E8D70(3, text, name)）。
    //   密語 kind3: [u32 kind][char15 target][u32 textLen][asciiz text]
    //   其餘:       [u32 kind][u32 textLen][asciiz text]（len=size_t 4B 寫入，上限 0x400）
    // kind 0=大廳→5002 kind1 廣播／2=公會→kind2 廣播／12=隊伍→kind4 廣播／3=密語→kind3 精準投遞
    // （onlineByName 查線上；發送者無回幀——客端輸入框本地顯示 "//name"）
    5001: (_op, p, s) => {
      if (p.length < 8) return;
      const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
      const kind = dv.getUint32(0, true);
      const sender = mgr.metaOf(s).userName;
      if (!sender) return;
      let off = 4;
      if (kind === 3) {
        const target = p.length >= 19 ? cstr(p, 4, 15) : '';
        off = 19;
        const textLen = p.length >= off + 4 ? dv.getUint32(off, true) : 0;
        const text = textLen > 0 && p.length >= off + 4 + textLen
          ? cstr(p, off + 4, Math.min(textLen, p.length - off - 4, 0x400)) : '';
        const to = onlineSession(target);
        dbg(`[chat] 5001 whisper "${sender}" -> "${target}" text="${text}" ${to ? 'delivered' : 'offline(drop)'}`);
        if (to) mgr.sendTo(to, 5002, build5002(3, 0, sender, 0, text));
        return;
      }
      const textLen = p.length >= 8 ? dv.getUint32(4, true) : 0;
      // r160：0x400 上限 server mirror（r77 RE——client 輸入端 textLen 上限 0x400；
      // server 截斷超限＝謊報/惡意長文防禦，與 r143/r152 謊報語義同族）
      const text = textLen > 0 && p.length >= 8 + textLen
        ? cstr(p, 8, Math.min(textLen, p.length - 8, 0x400)) : '';
      const scKind = kind === 2 ? 2 : kind === 12 ? 4 : 1;
      dbg(`[chat] 5001 kind=${kind} user=${sender} text="${text}" -> 5002 kind${scKind} broadcast`);
      const pkt = build5002(scKind, 0, sender, 0, text);
      const room = mgr.roomOf(s);
      if (room) mgr.broadcast(room, 5002, pkt);
      else for (const o of allSessions) if (o._lobbyEntered) mgr.sendTo(o, 5002, pkt);
    },
    // 6343 公會聊天（r35 逐行定案 sub_45B170 kind2：[char15 text][u8 (a2[0]!=0) if v5==1]=15/16B）
    // → 5002 kind2 廣播（kind 語義 MVP 假設；真 guild channel 未實作）
    6343: (_op, p, s) => {
      const name = mgr.metaOf(s).userName;
      if (!name || p.length < 15) return;
      const text = cstr(p, 0, 15);
      const flag = p.length >= 16 ? p[15] : 0;
      dbg(`[chat] 6343 guild user=${name} text="${text}" flag=${flag}`);
      const room = mgr.roomOf(s);
      const pkt = build5002(2, 0, name, 0, text);
      if (room) mgr.broadcast(room, 5002, pkt);
      else for (const o of allSessions) if (o._lobbyEntered) mgr.sendTo(o, 5002, pkt);
    },
    // 6345 密語（sub_45B170 kind4：[char15][u8 if v5==1]=15/16B；r68：S→C kind3 顯示=T_INFO_DATA_025+
    // T_MSG_MATCH_036 已雙端驗證；C→S 15B 來源分流——room 側=6331 確認存的對象名、大廳側=輸入事件+9 文字）
    // → 5002 kind3 回送發送者（MVP 假設；無 target 路由）
    6345: (_op, p, s) => {
      const name = mgr.metaOf(s).userName;
      if (!name || p.length < 15) return;
      const text = cstr(p, 0, 15);
      const flag = p.length >= 16 ? p[15] : 0;
      dbg(`[chat] 6345 whisper user=${name} text="${text}" flag=${flag}`);
      mgr.sendTo(s, 5002, build5002(3, 0, name, 0, text));
    },
  };
}
