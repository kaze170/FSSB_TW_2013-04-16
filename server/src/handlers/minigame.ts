// Minigame/quiz builders (spec §9.8.1/§9.9.1 layer65; §13.4 item 16) + lobby announcement lists.
import { u8, u16le, u32le, strField } from '../codec/wire.ts';

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

/** 9310 RoundDetailState（sub_A63EB0）：[u32 state] → 狀態機+24 ＋ layer65 */
export function build9310(state: number): Uint8Array { return u32le(state >>> 0); }

/** 9311 題目下發（sub_A64160）：[u32 questionNo][char questionText[301]] = 305B（"%d.%s"；亦作播報員訊息） */
export function build9311(questionNo: number, text: string): Uint8Array {
  const b = new Uint8Array(301);
  b.set(new TextEncoder().encode(text).subarray(0, 301));
  return concat([u32le(questionNo >>> 0), b]);
}

/** 9312 答題結果揭示（sub_A63D90）：[u8 answer]（0=Answer X、1=Answer O） */
export function build9312(answer: number): Uint8Array { return Uint8Array.of(answer & 0xff); }

/** 9313 QuestionResult（sub_A64010）：[u32 iResult][u32 iResultType]（self(+2624)==1 → 結果子模式） */
export function build9313(iResult: number, iResultType: number): Uint8Array {
  return concat([u32le(iResult >>> 0), u32le(iResultType >>> 0)]);
}

/** 9314 回合進行（sub_A63F70）：[u32 v]（≤5；v!=0 → layer(+24) cmd47） */
export function build9314(v: number): Uint8Array { return u32le(v >>> 0); }

/** 9316 回合進度（sub_A63880）：[u32 v]（v<3→UI 8；v≥3→UI 9＋sub_AE46B0(v)；v==0→狀態機+24=4） */
export function build9316(v: number): Uint8Array { return u32le(v >>> 0); }

/** 9317 對數更新（sub_A63930）：[u32 a][u32 b] → layer65[105]/[106]（mode 1/2 擇一寫） */
export function build9317(a: number, b: number): Uint8Array {
  return concat([u32le(a >>> 0), u32le(b >>> 0)]);
}

/** 9318 階段公告（sub_A635B0）：[u32 a][u32 kind][u32 b][u32 c]（kind 1/2/3 → VL_MINIGAME_016/017/018） */
export function build9318(a: number, kind: number, b: number, c: number): Uint8Array {
  return concat([u32le(a >>> 0), u32le(kind >>> 0), u32le(b >>> 0), u32le(c >>> 0)]);
}

/** 9322 self 小遊戲結束（sub_A6D930）：空（AE1C20(layer65,5,0)＋旗標+12/+13=1） */
export function build9322(): Uint8Array { return new Uint8Array(0); }

/** 9326 他人小遊戲結束（sub_A6DC20）：[u32 userIdx]（self→AE1C20(8,0)、他人→7） */
export function build9326(userIdx: number): Uint8Array { return u32le(userIdx >>> 0); }

/** 9334 抓捕計數（sub_A62F60）：[u32 total][u32 now] = 8B */
export function build9334(total: number, now: number): Uint8Array {
  return concat([u32le(total >>> 0), u32le(now >>> 0)]);
}

/** 9191 小遊戲結算層（sub_A72240）：空（sub_A5D220(1)＋layer63 顯示＋sub_A5D530(1)） */
export function build9191(): Uint8Array { return new Uint8Array(0); }

/** 9259 舞台狀態（sub_A642D0）：[u32 state][u32][u32 curUserNum] = 12B */
export function build9259(state: number, f1: number, curUserNum: number): Uint8Array {
  return concat([u32le(state >>> 0), u32le(f1 >>> 0), u32le(curUserNum >>> 0)]);
}

/** 15014 公告清單（sub_A6EDE0，gate dword_11B680C）：[u16 n]×n{[u16 idx][u32][u16]} = 2+8N */
export function build15014(entries: { idx: number; a: number; b: number }[]): Uint8Array {
  const chunks: Uint8Array[] = [u16le(entries.length & 0xffff)];
  for (const e of entries) {
    chunks.push(u16le(e.idx & 0xffff), u32le(e.a >>> 0), u16le(e.b & 0xffff));
  }
  return concat(chunks);
}

/** 15016 公告單筆更新（sub_A6EBF0）：[u32 key][u16 v] = 6B */
export function build15016(key: number, v: number): Uint8Array {
  return concat([u32le(key >>> 0), u16le(v & 0xffff)]);
}

/** 9171 比賽內系統訊息字典（sub_A695A0）：[u32 N][N × {u32 msgId; u32 len; char text[len]}]
 *  （完畢置 state+6612=1） */
export function build9171(entries: { msgId: number; text: string }[]): Uint8Array {
  const chunks: Uint8Array[] = [u32le(entries.length >>> 0)];
  for (const e of entries) {
    const txt = new TextEncoder().encode(e.text);
    chunks.push(u32le(e.msgId >>> 0), u32le(txt.length >>> 0), txt);
  }
  return concat(chunks);
}

/** 9177 比賽資源字典（sub_A697B0）：[u32 A][A × {u32 baseId; u32 n; u32 len; char text[len]; u32 subN; subN × u32; u32}]
 *  ＋[u32 B][B × {u32 id; u32 a; u32 b}]（id = baseId + 模式偏移 5/0，寫入 sub_881E90 表） */
export function build9177(
  aEntries: { baseId: number; n: number; text: string; sub: number[] }[],
  bEntries: { id: number; a: number; b: number }[],
): Uint8Array {
  const chunks: Uint8Array[] = [u32le(aEntries.length >>> 0)];
  for (const e of aEntries) {
    const txt = new TextEncoder().encode(e.text);
    chunks.push(u32le(e.baseId >>> 0), u32le(e.n >>> 0), u32le(txt.length >>> 0), txt,
      u32le(e.sub.length >>> 0));
    for (const v of e.sub) chunks.push(u32le(v >>> 0));
    chunks.push(u32le(0));
  }
  chunks.push(u32le(bEntries.length >>> 0));
  for (const e of bEntries) {
    chunks.push(u32le(e.id >>> 0), u32le(e.a >>> 0), u32le(e.b >>> 0));
  }
  return concat(chunks);
}

// ---------- r161 9111/9132 VS 大廳/NPC 族 builders（§9.8 rows 1291/1296；形狀＝契約） ----------
// 無 server 發送時機 RE（客端消費端 sub_A6A040/sub_A6C9E0 逐行＝形狀依據）——生產接線留 §15.5。

/** 9111 CharacterInfo（VS 大廳角色進場/更新；sub_A6A040 逐行）：
 *  `[u32 kind][u32 matchId?][u32 userKey][char szGameID[15]][u32 iCharacterType]
 *  [u32 ×4 外觀參數][u32 iMiniGameAvatarState][u32 iTeamIDNumber][u32 itemCount]
 *  [itemCount × u32 itemID][u32 pcbangItemType][u32 pcbangItemID]
 *  [f32 x][f32 y][f32 z][u32 dir][f32 rotate][u32 emote]` ＝ 91+4N bytes（items 空＝91）。
 *  kind==2 → NPCInfo 子路徑（sub_A70990）；iTeamIDNumber != −1 走隊伍分布 sub_A74BF0。 */
export interface CharInfo9111 {
  kind: number; matchId: number; userKey: number; gameId: string;
  charType: number; appearance: [number, number, number, number];
  avatarState: number; teamId: number; items: number[];
  pcbangItemType: number; pcbangItemID: number;
  x: number; y: number; z: number; dir: number; rotate: number; emote: number;
}
export function build9111(r: CharInfo9111): Uint8Array {
  const chunks: Uint8Array[] = [
    u32le(r.kind >>> 0), u32le(r.matchId >>> 0), u32le(r.userKey >>> 0),
    strField(r.gameId, 15), u32le(r.charType >>> 0),
    u32le(r.appearance[0] >>> 0), u32le(r.appearance[1] >>> 0),
    u32le(r.appearance[2] >>> 0), u32le(r.appearance[3] >>> 0),
    u32le(r.avatarState >>> 0), u32le(r.teamId >>> 0),
    u32le(r.items.length >>> 0),
  ];
  for (const it of r.items) chunks.push(u32le(it >>> 0));
  chunks.push(u32le(r.pcbangItemType >>> 0), u32le(r.pcbangItemID >>> 0));
  const dv = new DataView(new ArrayBuffer(24));
  dv.setFloat32(0, r.x, true); dv.setFloat32(4, r.y, true); dv.setFloat32(8, r.z, true);
  dv.setUint32(12, r.dir >>> 0, true); dv.setFloat32(16, r.rotate, true);
  dv.setUint32(20, r.emote >>> 0, true);
  chunks.push(new Uint8Array(dv.buffer));
  return concat(chunks);
}

/** 9132 NPC 狀態（kind!=2；sub_A6C9E0 逐行）：`[u8 kind][u32×7][u8][u32][u32]` = 38B。 */
export function build9132(kind: number, d: number[], flag: number, e: number, f: number): Uint8Array {
  if (d.length !== 7) throw new RangeError(`9132 needs 7 dwords (got ${d.length})`);
  return concat([u8(kind), ...d.map((v) => u32le(v >>> 0)), u8(flag), u32le(e >>> 0), u32le(f >>> 0)]);
}

/** 9132 kind==2 NPCMove（37B 整包；sub_A71630 @0xA6CA28 call）：
 *  `[u32 actorId][u32][u32][u32][u32 iDir][f32 rotate][u32][u8][u32 mode][u32]`
 *  （log "ProcessTCPPacket_NPCMove iDir:%d Rotate:%f"；mode 1/2 特殊路徑）。 */
export function build9132npc(actorId: number, d2: number, d3: number, d4: number,
  iDir: number, rotate: number, d7: number, flag: number, mode: number, d10: number): Uint8Array {
  const dv = new DataView(new ArrayBuffer(37));
  dv.setUint32(0, actorId >>> 0, true); dv.setUint32(4, d2 >>> 0, true);
  dv.setUint32(8, d3 >>> 0, true); dv.setUint32(12, d4 >>> 0, true);
  dv.setUint32(16, iDir >>> 0, true); dv.setFloat32(20, rotate, true);
  dv.setUint32(24, d7 >>> 0, true); dv.setUint8(28, flag & 0xff);
  dv.setUint32(29, mode >>> 0, true); dv.setUint32(33, d10 >>> 0, true);
  return new Uint8Array(dv.buffer);
}
