// In-game player sync builders (spec §9.15; §13.4 item 15).
// 進場（8304 後）廣播：6140 加入/更新 → 9135 座標 → 9141 狀態塊 → 9142 VS 狀態；8072 組隊記錄（unicast）。
import { u16le, u32le } from '../codec/wire.ts';

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

function charN(s: string, n: number): Uint8Array {
  const b = new Uint8Array(n);
  b.set(new TextEncoder().encode(s).subarray(0, n));
  return b;
}

/** 6140 遊戲內玩家加入/更新（sub_A65D30「Process_ChangeItemInfoApply」逐行，r39 翻案：**47+4N 非 35B**）：
 *  [u32 userIdx][u32 slotKey][char15 name][u32 rec1@23][u32 charType@27][u32 pos@31][u32 itemN@35]
 *  ＋ N×[u32 itemID]（UI sub_557630 逐件）＋[u32 pcbangItemType][u32 pcbangItemID]（→ sub_8F5E60）。
 *  語義：name==state+4057 → 建自己記錄（sub_5806E0）；否則 sub_579380(slotKey, userIdx, 64, 0)；
 *  rec[1]=d23、rec[167]=d27（新記錄另 sub_53A4F0(actor,d27)）、d31 新記錄以 f32 座標套用（sub_53A0C0）/更新路徑 /100.0（sub_904140）。 */
export function build6140(userIdx: number, slotKey: number, name: string,
                          rec1 = 0, charType = 0, pos = 0,
                          items: number[] = [], pcbangType = 0, pcbangItemID = 0): Uint8Array {
  return concat([
    u32le(userIdx >>> 0), u32le(slotKey >>> 0), charN(name, 15),
    u32le(rec1 >>> 0), u32le(charType >>> 0), u32le(pos >>> 0),
    u32le(items.length >>> 0),
    ...items.map((v) => u32le(v >>> 0)),
    u32le(pcbangType >>> 0), u32le(pcbangItemID >>> 0),
  ]);
}

/** 9135 座標更新（sub_A6D4D0 逐行：僅讀 [u32 userIdx][f32 x]）= 8B（self 且 byte_11B6A98 → idx+=10000） */
export function build9135(userIdx: number, x: number): Uint8Array {
  const out = new Uint8Array(8);
  out.set(u32le(userIdx >>> 0), 0);
  new DataView(out.buffer).setFloat32(4, x, true);
  return out;
}

/** 9141 玩家狀態塊（sub_A6E4D0 逐行，r39）：[u32 userIdx][u32 animState][u32 animSub(u8 取)][u32 posX][u32 posY] = 20B
 *  （c/d→sub_52D0E0(rec+40, x, y) 位置對；a/b→vt+504(rec+40, a, u8(b), 0) 動作狀態＋子狀態；self→+10000 同 9135） */
export function build9141(userIdx: number, s0 = 0, s1 = 0, s2 = 0, s3 = 0): Uint8Array {
  return concat([u32le(userIdx >>> 0), u32le(s0), u32le(s1), u32le(s2), u32le(s3)]);
}

/** 9142 VS 角色狀態（sub_A71950 → sub_913140(rec,a,b,0)＋sub_913210(rec,c,d,1)）：[u32 userIdx][u32 a][u32 b][u32 c][u32 d] = 20B */
export function build9142(userIdx: number, a = 0, b = 0, c = 0, d = 0): Uint8Array {
  return concat([u32le(userIdx >>> 0), u32le(a), u32le(b), u32le(c), u32le(d)]);
}

/** 8072 組隊記錄下發（sub_A74120）：[char16][u16 @16] = 18B（state+6745=1；+32←char16、+48←u16；對應 6740 旗標） */
export function build8072(teamName: string, v16: number): Uint8Array {
  return concat([charN(teamName, 16), u16le(v16 & 0xffff)]);
}
