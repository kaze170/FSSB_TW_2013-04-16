// Friend family (§9.9): builders + MVP friend model + write-op handlers.
// §13.4 item 10: 登入（進大廳）送 6300 批次名單 → 狀態變更推 6340 →
// 視窗開啟 ACK 6067 後送 8322 區間表 + 6302 禮物庫批次。
//
// r73 RE 定案（分派器 0x18C8/0x18CA/0x18CC/0x18CE 雙副本 + C→S 送出端 sub_657690/sub_6F34B0）：
// C→S 送出端（UI 事件 [u8 flag][u32][u32 subkind][char15 name@9]=24B，flag!=0 才送）：
//   subkind 1 → 6335 [char15] = 加好友（確認彈窗 T_MSG_FRIEND_006）
//   subkind 2 → 6347 [char15] = 加入黑名單（確認彈窗 T_MSG_FRIEND_031）
//   subkind 4 → 6349 [char15] = 刪除好友（確認彈窗 T_MSG_FRIEND_033）
//   6385 = 0B payload 好友名單重整請求（sub_624070 等 5 處送出端）。
// S→C parser 對應容器操作（好友清單 +1388＝sub_5B71C0 插入/sub_5B7530 移除；
// 黑名單 +1400＝sub_5B7610 插入/sub_5B7840 移除；6300 type 1→好友/4→黑名單）：
//   6344 = 加好友結果：result 2 → +[u8 level][u8 rangeId]=18B → 好友容器插 status=5；
//          3/4 → T_MSG_FRIEND_002、5 → FRIEND_024、6 → FRIEND_035、1 → 靜默
//   6346 = 黑名單結果：result 2 → +[u8 level]=17B → 黑名單容器插 status=4；3/4 → CHAR_034、5 → CHAR_035
//   6348 = 刪除 ACK（發送方）：[char15] → 自好友清單移除 + T_MSG_FRIEND_032
//   6336 = 被刪除通知（對端）：[char15] → 自好友清單移除 + T_MSG_FRIEND_005
//   6350 = 解除黑名單通知：[char15] → 自黑名單移除 + T_MSG_FRIEND_034（MVP 由重加好友隱式達成，不主動送）
import type { PacketHandler, TcpSession } from '../transport/tcpSession.ts';
import { concat, strField, u8, u32le, cstr } from '../codec/wire.ts';
import type { FriendInfo } from '../state/seed.ts';
import { store } from '../state/store.ts';
import { dbg } from '../net/log.ts';
import { build6302Gifts } from './mailbox.ts';
import { onlineSession } from './auth.ts';


// ---------- builders ----------

/** 6300 批次名單：[u32 n] + n × 28B {char15; u8 type; u8×2; u8; u8; u32; u32}（r28 更正 28B；
 *  r39 語義 sub_5B71C0 逐行：wire[15..19]→node+23..27 = **status/online/icon/level/rangeId**
 *  （與 6340 presence 同欄序同欄位！）；尾 2×u32→node+32/node+48（6340 尾 2×u32 同源，語義未定））。
 *  r73：type==4 → client 置入黑名單容器（sub_5B7610）、其餘 → 好友容器（sub_5B71C0）。 */
export function build6300(list: FriendInfo[]): Uint8Array {
  const chunks: Uint8Array[] = [u32le(list.length)];
  for (const f of list) {
    chunks.push(strField(f.name, 15), u8(f.status === 4 ? 4 : 1), u8(0), u8(0), u8(0), u8(0),
      u32le(0), u32le(0));
  }
  return concat(chunks);   // 4 + 28N
}

/** 6331 上/下線通知：flag==1 → [u8 1][char15][u8 subkind][u8][u8][u32][u32] = 29B；flag==0 → 16B（FRIEND_004 確認彈窗） */
export function build6331(flag: 0 | 1, name: string,
                          subkind = 0, b2 = 0, b3 = 0, w1 = 0, w2 = 0): Uint8Array {
  const chunks: Uint8Array[] = [u8(flag), strField(name, 15)];
  if (flag === 1) chunks.push(u8(subkind), u8(b2), u8(b3), u32le(w1), u32le(w2));
  return concat(chunks);   // 16 | 29
}

/** 6340 狀態更新：[char15][u8 status][u8 online][u8 icon][u8 ?][u8 level][u32][u32] = 28B
 *  （wire @15=status→rec+23、@16=online→rec+24、@17=icon→rec+25、@18=level→rec+26、
 *   @19=rangeId→rec+27、u32@20→rec+32、u32@24→rec+48；§9.10.3） */
export function build6340(f: FriendInfo): Uint8Array {
  const out = concat([strField(f.name, 15), u8(f.status), u8(f.online), u8(f.icon),
    u8(0), u8(f.level), u32le(0), u32le(f.rangeId)]);
  if (out.length !== 28) throw new Error(`6340 length ${out.length}`);
  return out;
}

/** 8322 區間表：[u32 N][N × [u32 idx][u32 lo][u32 hi]]（wire 順序 idx→lo→hi） */
export function build8322(ranges: { idx: number; lo: number; hi: number }[]): Uint8Array {
  const chunks: Uint8Array[] = [u32le(ranges.length)];
  for (const r of ranges) chunks.push(u32le(r.idx), u32le(r.lo), u32le(r.hi));
  return concat(chunks);   // 4 + 12N
}

/** 6344 加好友結果：result==2 → [char15][2][u8 level][u8 rangeId] = 18B（好友容器插 status=5）；
 *  其他 → [char15][result] = 16B（3/4→FRIEND_002、5→FRIEND_024、6→FRIEND_035、1→靜默）。 */
export function build6344(name: string, result: number, level = 0, rangeId = 0): Uint8Array {
  const chunks = result === 2
    ? [strField(name, 15), u8(result), u8(level), u8(rangeId)]
    : [strField(name, 15), u8(result)];
  return concat(chunks);   // 18 | 16
}

/** 6346 黑名單結果：result==2 → [char15][2][u8 level] = 17B（黑名單容器插 status=4）；
 *  其他 → [char15][result] = 16B（3/4→CHAR_034、5→CHAR_035）。 */
export function build6346(name: string, result: number, level = 0): Uint8Array {
  const chunks = result === 2
    ? [strField(name, 15), u8(result), u8(level)]
    : [strField(name, 15), u8(result)];
  return concat(chunks);   // 17 | 16
}

/** 6336 被刪除通知（對端）：[char15] = 15B → 自好友清單移除 + T_MSG_FRIEND_005。 */
export function build6336(name: string): Uint8Array {
  return strField(name, 15);
}

/** 6348 刪除 ACK（發送方）：[char15] = 15B → 自好友清單移除 + T_MSG_FRIEND_032。 */
export function build6348(name: string): Uint8Array {
  return strField(name, 15);
}

/** 6350 解除黑名單通知：[char15] = 15B → 自黑名單移除 + T_MSG_FRIEND_034。
 *  MVP 不主動送——重加好友（6335）時 client 端 sub_5B71C0 內建 un-blacklist。 */
export function build6350(name: string): Uint8Array {
  return strField(name, 15);
}

// ---------- handlers ----------

export function friendHandlers(): Record<number, PacketHandler> {
  /** 對端在線 → 推 6336 被刪通知（對端 client 自好友清單移除我方）。 */
  function pushDeleted(peer: string, myName: string): void {
    const target = onlineSession(peer);
    if (target) target.send(6336, build6336(myName));
  }

  return {
    // 6067 [u32 src][u32 a][u32 b] = 12B 社群視窗開啟 ACK → 8322 區間表 + 6302 禮物庫批次
    6067: (_op, p, s) => {
      const src = p.length >= 4 ? new DataView(p.buffer, p.byteOffset, 4).getUint32(0, true) : -1;
      const me = s._userName ?? '';
      dbg(`[friend] 6067 window-open ack src=${src} user="${me}" -> 8322 + 6302gifts`);
      s.send(8322, build8322(store.ranges()));
      s.send(6302, build6302Gifts(store.mailsFor(me).filter((m) => !!m.gift)));   // r156: mailsFor(me) 對齊 r75 owner 可見不變式（原 store.mails()＝全域——addressed 禮物信會洩漏；現 seed 禮物信皆廣播＝零可觀察差）
    },

    // 6385 0B 名單重整請求（sub_624070 等 5 處）→ 6300 名單 + 8322 區間表 + 6302 禮物庫
    6385: (_op, _p, s) => {
      const me = s._userName ?? '';
      dbg(`[friend] 6385 refresh user="${me}" -> 6300(${store.friendListOf(me).length}) + 8322 + 6302gifts`);
      s.send(6300, build6300(store.friendListOf(me)));
      s.send(8322, build8322(store.ranges()));
      s.send(6302, build6302Gifts(store.mailsFor(me).filter((m) => !!m.gift)));   // r156: mailsFor(me) 對齊 r75 owner 可見不變式（同 6067）
    },

    // 6335 [char15] 加好友 → 6344 結果（2=成功 18B / 3=無效 4=已是好友）；對端在線推 6340 新友卡
    6335: (_op, p, s) => {
      const me = s._userName ?? '';
      const name = cstr(p);
      const level = store.characterLevel(name) ?? 1;
      if (!me || !name || name === me) {
        dbg(`[friend] 6335 add user="${me}" name="${name}" -> 6344(3) invalid`);
        s.send(6344, build6344(name, 3));
        return;
      }
      if (store.friendEdges(me).some((f) => f.name === name && f.status === 1)) {
        dbg(`[friend] 6335 add "${name}" -> 6344(4) already friend`);
        s.send(6344, build6344(name, 4));
        return;
      }
      store.upsertFriendEdge(me, name, 1, level);
      dbg(`[friend] 6335 add "${name}" (lv=${level}) -> 6344(2) ok`);
      s.send(6344, build6344(name, 2, level, 1));
      const peer = onlineSession(name);
      if (peer) peer.send(6340, build6340({ name: me, status: 5, online: 0, icon: 0,
        level: store.characterLevel(me) ?? 1, rangeId: 1 }));
    },

    // 6347 [char15] 加入黑名單 → 6346(2+level)=17B；對端好友邊解除並推 6336
    6347: (_op, p, s) => {
      const me = s._userName ?? '';
      const name = cstr(p);
      if (!me || !name || name === me) {
        dbg(`[friend] 6347 block user="${me}" name="${name}" -> 6346(3) invalid`);
        s.send(6346, build6346(name, 3));
        return;
      }
      const level = store.characterLevel(name) ?? 1;
      store.upsertFriendEdge(me, name, 4, level);
      const hadEdge = store.deleteFriendEdge(name, me);
      dbg(`[friend] 6347 block "${name}" (lv=${level}) -> 6346(2) ok${hadEdge ? ' + peer 6336' : ''}`);
      s.send(6346, build6346(name, 2, level));
      if (hadEdge) pushDeleted(name, me);
    },

    // 6349 [char15] 刪除好友 → 6348 ACK（發送方）+ 對端在線推 6336（被刪通知）
    6349: (_op, p, s) => {
      const me = s._userName ?? '';
      const name = cstr(p);
      if (!me || !name) {
        dbg(`[friend] 6349 delete user="${me}" name="${name}" -> ignored (empty)`);
        return;
      }
      const removed = store.deleteFriendEdge(me, name);
      const hadEdge = store.deleteFriendEdge(name, me);
      dbg(`[friend] 6349 delete "${name}" -> 6348 ack${hadEdge ? ' + peer 6336' : ''} (self edge: ${removed})`);
      s.send(6348, build6348(name));
      if (hadEdge) pushDeleted(name, me);
    },
  };
}
