// Anticheat（r80 P1-11）：7071 挑戰 / 7072 80B 統計回報 驗證＋7043 踢除路徑。
// RE 依據（MD §9.13 r80 逐行定案）：
//   sub_A2A940（C→S 7072 送端）：[14×u32 rec+52+4i][f32 *(rec+40)+1224]
//     [h3=pack(rec+672,blk3)][h4=pack(rec+672,blk4)][h0=pack(rec+736,blk0)][h1=pack(rec+736,blk1)]
//     [h2=pack(rec+736,blk2)] = 80B。
//   sub_5BA950（打包）：block 0/3 → a1[0..31]、1/4 → a1[32..63]、2 → a1[64..83]（僅 20B）；
//     bit i 成立 iff 該 byte == 1（其餘值不設位）。
//   sub_584AF0／sub_579380（記錄生命週期）：記錄＝每角色持續（"GetCharacter already exist" 重用），
//     建立時旗標區 64B@+672＋84B@+736 歸零——MVP mirror 基線＝全 0，ANTICHEAT_STRICT=0 可放寬
//     （實機對接時若客端記錄跨場累積，先放寬再校準 mirror）。
//   sub_A2D2A0（S→C 7043 踢除）：byte_11B13CC != 1 → **無條件**踢除流程（+957=1、+240f/+251f=0）；
//     state+4740 != 16 才顯示訊息；code==-3 → T_MSG_HACK_001（帶 name）、否則 T_MSG_MATCH_002。
//     payload = [u32 code][char15 name] = 19B。

import { dbg, warn } from './net/log.ts';
import { config } from './config.ts';
import { store } from './state/store.ts';
import type { TcpSession } from './transport/tcpSession.ts';
import type { RoomManager } from './state/rooms.ts';

export const OP_ANTICHEAT_CHALLENGE = 7071;   // S→C 空 challenge（arm 全房 sessions）
export const OP_ANTICHEAT_REPORT = 7072;      // C→S 80B 統計＋5×hash
export const OP_HACK_KICK = 7043;             // S→C [u32 -3][char15] → client T_MSG_HACK_001＋踢除流程
export const ANTICHEAT_LEN = 80;              // 14×4 + 4 + 5×4

export type ViolationKind = 'LEN' | 'UNSOLICITED' | 'DUPLICATE' | 'HASH_DOMAIN' | 'HASH_MISMATCH';

/** sub_5BA950 逐位鏡像：block 0/3 → base 0（32B）、1/4 → base 32（32B）、2 → base 64（僅 20B）。
 *  bit i 成立 iff byte == 1（僅 ==1；0 或其他值皆不設位——decompile 逐行）。 */
export function packFlags(a1: Uint8Array, block: number): number {
  const base = block === 1 || block === 4 ? 32 : block === 2 ? 64 : 0;
  const n = block === 2 ? 20 : 32;
  let out = 0;
  for (let i = 0; i < n; i++) if (a1[base + i] === 1) out |= 1 << i;
  return out >>> 0;
}

/** sub_A2A940 重算：flags148 = rec+672(64B) 接 rec+736(84B) → 送出序 [h3,h4,h0,h1,h2]。
 *  v5=rec+672 帶 blk3/4、v7=rec+736 帶 blk0/1/2——以 subarray 對齊基底。 */
export function expectedHashes(flags148: Uint8Array): [number, number, number, number, number] {
  return [
    packFlags(flags148.subarray(0), 3),     // h3 = rec+672..703
    packFlags(flags148.subarray(0), 4),     // h4 = rec+704..735
    packFlags(flags148.subarray(64), 0),    // h0 = rec+736..767
    packFlags(flags148.subarray(64), 1),    // h1 = rec+768..799
    packFlags(flags148.subarray(64), 2),    // h2 = rec+800..819（20B → 僅 bit0..19 可能）
  ];
}

interface ChallengeState {
  armed: boolean;          // 已送 7071、尚未消費
  answered: boolean;       // 本輪 challenge 已收過 7072
  flags: Uint8Array;       // server mirror：rec+672..819 旗標區 148B（基線全 0）
}

const challenges = new WeakMap<TcpSession, ChallengeState>();

/** 7071 廣播時對全房 sessions 設 challenge（lobby.ts 9100/9102 呼叫）。 */
export function armChallenge(s: TcpSession): void {
  challenges.set(s, { armed: true, answered: false, flags: new Uint8Array(148) });
}

export interface Verdict {
  ok: boolean;
  kind?: ViolationKind;
  detail: string;
}

/** 7072 驗證（順序＝由硬到軟）：LEN → UNSOLICITED → DUPLICATE → HASH_DOMAIN → HASH_MISMATCH(strict)。
 *  LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN 為零誤殺硬不變量；HASH_MISMATCH 僅 strict 模式
 *  （ANTICHEAT_STRICT != '0'，預設開）以 mirror 重算比對。 */
export function verify7072(s: TcpSession, p: Uint8Array, strict = config.anticheatStrict): Verdict {
  if (p.length !== ANTICHEAT_LEN) {
    return { ok: false, kind: 'LEN', detail: `len=${p.length} (expect ${ANTICHEAT_LEN})` };
  }
  const st = challenges.get(s);
  if (!st?.armed) return { ok: false, kind: 'UNSOLICITED', detail: 'no challenge armed' };
  if (st.answered) return { ok: false, kind: 'DUPLICATE', detail: 'challenge already answered' };
  const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
  const h2 = dv.getUint32(76, true);
  if (h2 & 0xFFF00000) {
    return { ok: false, kind: 'HASH_DOMAIN', detail: `h2=0x${h2.toString(16)} has bits ≥ 2^20 (block2 packs 20B only)` };
  }
  if (strict) {
    const [e3, e4, e0, e1, e2] = expectedHashes(st.flags);
    const h3 = dv.getUint32(60, true), h4 = dv.getUint32(64, true);
    const h0 = dv.getUint32(68, true), h1 = dv.getUint32(72, true);
    if (h3 !== e3 || h4 !== e4 || h0 !== e0 || h1 !== e1 || h2 !== e2) {
      return { ok: false, kind: 'HASH_MISMATCH', detail: `h=${h3}/${h4}/${h0}/${h1}/${h2} expect=${e3}/${e4}/${e0}/${e1}/${e2}` };
    }
  }
  st.answered = true;
  return { ok: true, detail: 'ok' };
}

/** S→C 7043 [u32 -3][char15 name] = 19B（sub_A2D2A0：T_MSG_HACK_001＋踢除流程 +957=1）。 */
export function build7043(name: string): Uint8Array {
  const p = new Uint8Array(19);
  new DataView(p.buffer).setInt32(0, -3, true);
  p.set(new TextEncoder().encode(name.slice(0, 15)), 4);
  return p;
}

/** 違規收束：errReportLog（anticheat_reports 落盤）→ 7043 踢除幀 → 50ms 後拆線。 */
export function anticheatKick(mgr: RoomManager, s: TcpSession, kind: ViolationKind, detail: string): void {
  const name = mgr.metaOf(s).userName || '(anon)';
  store.recordAnticheat(name, kind, detail);
  warn(`[anticheat] violation kind=${kind} user="${name}" ${detail} -> 7043 kick`);
  try { s.send(OP_HACK_KICK, build7043(name)); } catch { /* 已死連線略 */ }
  setTimeout(() => { try { s.terminate(); } catch { /* ignore */ } }, config.kickCloseDelayMs);
}

/** 正常回報稽核 log（r80：語義級欄位 stats/f32 低信心——僅記錄不比對）。 */
export function audit7072(p: Uint8Array, name: string): void {
  const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
  dbg(`[anticheat] 7072 ok stats0=${dv.getUint32(0, true)} f=${dv.getFloat32(56, true).toFixed(3)} ` +
    `h=${dv.getUint32(60, true)}/${dv.getUint32(64, true)}/${dv.getUint32(68, true)}/` +
    `${dv.getUint32(72, true)}/${dv.getUint32(76, true)} user="${name}"`);
}
