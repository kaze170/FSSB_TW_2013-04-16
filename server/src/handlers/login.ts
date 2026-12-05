// Login response builders (spec §9.1 — byte-exact 1004 & 3408).

import { createHash } from 'node:crypto';
import { u32le, u16le } from '../codec/wire.ts';

export function i32le(v: number): Uint8Array { return u32le(v); }

function writer(): { bytes: Uint8Array; push: (...chunks: Uint8Array[]) => void } {
  const chunks: Uint8Array[] = [];
  return {
    get bytes(): Uint8Array {
      const total = chunks.reduce((s, c) => s + c.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.length; }
      return out;
    },
    push(...cs: Uint8Array[]) { chunks.push(...cs); },
  };
}

export interface ServerLoad { serverId: number; load: number; }

export interface Login1004Params {
  userName: string;           // ← 1031/1003/1023 cert 內 15B GameID（實名 state+4057）
  userGrade: number;
  cashPoints: number;
  pcBangGrade: number;        // 0<v<100 才存 state+3857
  ageFlag2: number;           // 0<v<3 才存 state+3858
  servers: ServerLoad[];      // server 列表負載（sub_5A3000）
  cert37: Uint8Array;         // 37B 登入憑證回填（state+1527，對應 client 送出之同區塊）
  adultFlag: number;          // ==1 → state 旗標（實名/成人認證）
}

/** resultCode==0 登入成功。長度 = 39 + 8N + 37 + 1 = 77 + 8N bytes。 */
export function buildLogin1004(p: Login1004Params): Uint8Array {
  const w = writer();
  w.push(i32le(0));
  const name = new Uint8Array(21);
  w.push(name);                                   // [4..24] userName[21]
  w.push(u32le(p.userGrade));                     // [25..28]
  w.push(u32le(p.cashPoints));                    // [29..32]
  const b = new Uint8Array(2);
  b[0] = p.pcBangGrade & 0xff; b[1] = p.ageFlag2 & 0xff;
  w.push(b);                                      // [33] pcBangGrade [34] ageFlag2
  w.push(u32le(p.servers.length));                // [35..38] serverCount
  for (const s of p.servers) {
    w.push(u32le(s.serverId), u32le(s.load));     // [39+8k] {serverId, load}
  }
  const cert = new Uint8Array(37);
  cert.set(p.cert37.subarray(0, 37));
  w.push(cert);                                   // 37B 憑證回填 → state+1527
  w.push(Uint8Array.of(p.adultFlag & 0xff));      // adultFlag
  const out = w.bytes;
  if (p.userName) {                               // 填 userName（見上 name buffer 的語義）
    const enc = new TextEncoder().encode(p.userName);
    // name is the second chunk (offset 4); locate and copy up to 21 bytes
    out.set(enc.subarray(0, 21), 4);
  }
  return out;
}

export const LOGIN_ERR = {
  NET_044: -51,
  CUSTOM: -50,      // 彈窗文字 = payload[4..131] 128B 自訂字串
  NET_048: -31,
  NET_005: -11,
  NET_008: -3,
  NET_003: -2,      // 設斷線旗標 state+440
  NET_004: 999,     // 其他任何非 0 code → T_MSG_NET_004
} as const;

// 重連族（r61，§9.1）：S→C 1004 [i32 code] 4B——−18/−19 → 客端（lobby sub_5F0CD0
// 與 room sub_A37FD0 行為一致）設重連旗標 state+0x19C1(=6593)=1＋sub_C6E5C0 斷線
// ＋清空重建；彈窗僅文字異：−18=T_MSG_ENTH_001、−19=T_MSG_ENTH_002（0x1088084/0x1088074）。
// MVP 觸發＝同帳二登（duplicate login）：舊 session 收 −18 後關閉；−19 實機觸發點未錄，保留。
export const LOGIN_RECONNECT_KICK = -18;  // T_MSG_ENTH_001
export const LOGIN_RECONNECT_ALT = -19;   // T_MSG_ENTH_002（僅彈窗文字異；MVP 未用）

/** 錯誤路徑：resultCode 非 0；code==-50 時 custom 必填（128B 自訂字串）。 */
export function buildLoginError(code: number, custom?: string): Uint8Array {
  const w = writer();
  w.push(i32le(code));
  if (code === LOGIN_ERR.CUSTOM) {
    const msg = new Uint8Array(128);
    if (custom) msg.set(new TextEncoder().encode(custom).subarray(0, 127));
    w.push(msg);
  }
  return w.bytes;
}

/** CMD5Checksum::FinalHex = 小寫 32-hex（"%02x" 逐 byte，無分隔）→ strcmp 比對 */
export function md5hexLower(data: Uint8Array): string {
  return createHash('md5').update(data).digest('hex'); // node digest('hex') 已為小寫
}

/** 3408 好友名單：[u32 count][N × {51B rec; 33B MD5hex(32+'\0')}]
 *  ★ 51B 記錄對 client 不透明（逐 byte 餵 CMD5 後丟棄），唯一約束＝MD5 必須吻合。
 *  count==0 → client 走 T_MSG_NET_031 錯誤流程（回登入）。 */
export function buildFriends3408(friends51B: Uint8Array[]): Uint8Array {
  const w = writer();
  w.push(u32le(friends51B.length));
  for (const rec of friends51B) {
    if (rec.length !== 51) throw new Error(`friend record must be 51B, got ${rec.length}`);
    w.push(rec);
    const hex = new Uint8Array(33);
    hex.set(new TextEncoder().encode(md5hexLower(rec)).subarray(0, 32)); // [32] 保留 \0
    w.push(hex);
  }
  return w.bytes;
}

/** 從登入 cert（1003/1023=205B 區塊、1031=172B）取出 37B 憑證區（state+1527 對應）與 15B GameID。 */
export function parseLoginCert(payload: Uint8Array): { cert37: Uint8Array; userName: string } {
  const cert37 = payload.slice(118, 155);
  const raw = payload.slice(70, 85);
  const nameEnd = raw.indexOf(0);
  const nameBytes = nameEnd >= 0 ? raw.subarray(0, nameEnd) : raw;
  return { cert37, userName: new TextDecoder().decode(nameBytes).replace(/\0+$/, '') };
}

/** 6013 角色建立結果（S→C）：[u32 kind]（kind==1 → T_MSG_CHAR_002 彈窗；r37 builder-only，無建立流） */
export function build6013(kind: number): Uint8Array { return u32le(kind >>> 0); }
