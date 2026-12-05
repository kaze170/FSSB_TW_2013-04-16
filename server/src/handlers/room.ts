// Room packet builders + C→S handlers (spec §9.3.0/9.3.1, byte-exact).
import { concat, strField, u16le, u8, u32le } from '../codec/wire.ts';


// ---------- 6017 RoomUserList (§9.3.1) ----------

export interface UserListFields {
  name: string; team: number; chief: boolean; ready: boolean;
  newMail: number; actGate: number; sex: number; inPCRoom: number;
  level: number; iClass: number; unknown1: number; position: number;
  charType: number; face: number; height: number; items: number[];
  clubNum: number; emblemNum: number; clubGrade: number; uniformNum: number;
  clubName: string; missions: number[]; clubLogo: number; slotNum: number;
  unknown2: number; titleID: number; pcbangItemType: number; pcbangItemID: number;
}

/** kind1 Add User — 全封包 = 150 + 4×itemCount bytes（含 8B 頭） */
export function build6017Kind1(m: UserListFields): Uint8Array {
  const chunks: Uint8Array[] = [
    u32le(1), u32le(m.team),
    strField(m.name, 15),
    u32le(m.chief ? 1 : 0),
    u32le(m.ready ? 1 : 0),
    u16le(m.newMail), u16le(m.actGate),
    u8(m.sex), u8(m.inPCRoom),
    u32le(m.level), u32le(m.iClass), u32le(m.unknown1), u32le(m.position),
    u32le(m.charType), u32le(m.face), u32le(m.height),
    u32le(m.items.length),
  ];
  for (const it of m.items) chunks.push(u32le(it));
  chunks.push(
    u32le(m.clubNum), u32le(m.emblemNum), u32le(m.clubGrade), u32le(m.uniformNum),
    strField(m.clubName, 17),
  );
  for (const ms of m.missions) chunks.push(u32le(ms));
  chunks.push(
    u32le(m.clubLogo), u32le(m.slotNum), u32le(m.unknown2), u32le(m.titleID),
    u32le(m.pcbangItemType), u32le(m.pcbangItemID),
  );
  const out = concat(chunks);
  if (out.length !== 150 + 4 * m.items.length) throw new Error(`6017 kind1 length ${out.length}`);
  return out;
}

/** kind2 Update User — 43 bytes（含 8B 頭） */
export function build6017Kind2(m: { name: string; team: number; chief: boolean; ready: boolean;
                                   newMail: number; clubLogo: number; slotNum: number }): Uint8Array {
  const out = concat([
    u32le(2), u32le(m.team), strField(m.name, 15),
    u32le(m.chief ? 1 : 0), u32le(m.ready ? 1 : 0),
    u16le(m.newMail), u16le(0),
    u32le(m.clubLogo), u32le(m.slotNum),
  ]);
  if (out.length !== 43) throw new Error(`6017 kind2 length ${out.length}`);
  return out;
}

/** kind3 Delete User — 23 bytes（含 8B 頭） */
export function build6017Kind3(name: string, team: number): Uint8Array {
  const out = concat([u32le(3), u32le(team), strField(name, 15)]);
  if (out.length !== 23) throw new Error(`6017 kind3 length ${out.length}`);
  return out;
}

/** kind4 Clear All — 8 bytes */
export function build6017Kind4(team = 0): Uint8Array {
  return concat([u32le(4), u32le(team)]);
}

// ---------- 6030 房內玩家狀態（r25 更正：每筆 113B） ----------

export interface PlayerStateFields {
  name: string; boostCount: number; boostFlag: number;
  eventFlag: number; mailCount: number; team: number; height: number;
  unknown: number; abilities: number[];
  slot186_3: number; slot186_4: number; slot202_0: number; slot202_1: number; slot202_2: number;
}

export function build6030(users: PlayerStateFields[], pairs: [number, number][] = [], singletonV = 0): Uint8Array {
  const chunks: Uint8Array[] = [u32le(users.length)];
  for (const u of users) {
    const rec = new Uint8Array(113);
    rec.set(strField(u.name, 15), 0);
    rec[15] = u.boostCount & 0xff; rec[16] = u.boostFlag & 0xff;
    const dv = new DataView(rec.buffer);
    dv.setUint32(17, u.eventFlag >>> 0, true);
    dv.setUint32(21, u.mailCount >>> 0, true);
    dv.setUint32(25, u.team >>> 0, true);
    dv.setUint32(29, u.height >>> 0, true);
    dv.setUint32(33, u.unknown >>> 0, true);
    if (u.abilities.length !== 14) throw new Error('6030 abilities must be 14 dwords');
    for (let j = 0; j < 14; j++) dv.setUint32(37 + 4 * j, u.abilities[j] >>> 0, true);
    // wire 順序：v33(+186 slot3), v35(+186 slot4), v34(+202 slot0), v32(+202 slot1), v36(+202 slot2)
    dv.setUint32(93, u.slot186_3 >>> 0, true);
    dv.setUint32(97, u.slot186_4 >>> 0, true);
    dv.setUint32(101, u.slot202_0 >>> 0, true);
    dv.setUint32(105, u.slot202_1 >>> 0, true);
    dv.setUint32(109, u.slot202_2 >>> 0, true);
    chunks.push(rec);
  }
  chunks.push(u32le(pairs.length));
  for (const [a, b] of pairs) chunks.push(u32le(a), u32le(b));
  chunks.push(u32le(singletonV));
  return concat(chunks);
}

// ---------- 4010 房間完整資訊 ----------

export interface Room4010 {
  roomKey: number; title: string; pwd: string; roomNo: number;
  capacity: number;
  winW: number; winH: number;
  f66: number; f70: number; f74: number; f83: number; f87: number; f89: number;
  subMode: number;
  pcbangExtra: number | null;   // PCbang build 再 +[u32]（MVP: null）
}

/** 91 + 10×playerCount + 20 (+4 pcbang) bytes
 *  （sub_812930 逐行：每人 wire = u32+u16+u32=10B，儲存 stride 12；尾段 = matchFlags u32
 *  + 跳過 dword（Src+=4 未存）+ 3 dword；MD r25 更正） */
export function build4010(r: Room4010, playerCount: number): Uint8Array {
  const chunks: Uint8Array[] = [
    u32le(r.roomKey), strField(r.title, 33), strField(r.pwd, 17),
    u32le(r.roomNo), u32le(playerCount), u32le(r.capacity),
    u32le(r.f66), u32le(r.f70), u8(r.f74),
    u32le(r.winW), u32le(r.winH),
    u32le(r.f83), u16le(r.f87), u16le(r.f89),
  ];
  for (let i = 0; i < playerCount; i++) {
    // 10B/人 wire：{u32; u16; u32}（儲存 stride 12B；UI 未個別讀取）— 填座位序
    chunks.push(u32le(i), u16le(0), u32le(0));
  }
  chunks.push(u32le(0));                 // matchFlags（wire 值 client 讀了就丟→本地重算 16/128/0）
  chunks.push(u32le(0));                 // 跳過 dword（sub_812930 讀後 Src+=4 不存）
  chunks.push(u32le(0), u32le(r.subMode), u32le(0)); // →state+4752 / subMode / →state+4768
  if (r.pcbangExtra !== null) chunks.push(u32le(r.pcbangExtra));
  return concat(chunks);
}

/** 4014 加入/操作結果通知（sub_8239F0）：[u32 kind][u32 err][char15 name] = 23B
 *  （err==-1 → T_MSG_MATCH_040 彈窗；r37 MVP：4003 邀請→target 收 err=0、5503 被踢→err=-1） */
export function build4014(kind: number, err: number, name: string): Uint8Array {
  const out = new Uint8Array(23);
  out.set(u32le(kind >>> 0), 0);
  out.set(u32le((err | 0) >>> 0), 4);
  const b = new Uint8Array(15);
  b.set(new TextEncoder().encode(name).subarray(0, 15));
  out.set(b, 8);
  return out;
}

/** GameEND 變體（§9.4 GameENDPacket sub_A2C910：不解析 payload，線路 opcode 決定分支）：
 *  8064=正常結束（r27 已送）、**8107**=清旗標結束、**76**（0x4C，重編碼 8280）=異常/強制結束 T_MSG_NET_045、
 *  **201**（0xC9，重編碼 8405）=錦標賽結束——皆空 payload */
export const build8107 = (): Uint8Array => new Uint8Array(0);
export const build76 = (): Uint8Array => new Uint8Array(0);
export const build201 = (): Uint8Array => new Uint8Array(0);

// ---------- §9.4 賽制配置/PCBang 加成族（S→C builders，r38） ----------

/** 8497 [u8 flag]（state+4504 = flag） */
export const build8497 = (flag: number): Uint8Array => Uint8Array.of(flag & 0xff);

/** 8498 賽制配置 [u32 mode][u32×5] = 24B（state+3888=mode；4010 引用 mode%100） */
export function build8498(mode: number, cfg: number[]): Uint8Array {
  if (cfg.length !== 5) throw new Error('8498 needs 5 config dwords');
  const out = new Uint8Array(24);
  out.set(u32le(mode >>> 0), 0);
  cfg.forEach((v, i) => out.set(u32le(v >>> 0), 4 + 4 * i));
  return out;
}

/** 8500 [u32 v]（state+6732 = v） */
export const build8500 = (v: number): Uint8Array => u32le(v >>> 0);

/** 8501 [u32 kind]＋kind 0/1→[u32]、kind 2/3→[char15]、kind 4→空（直勝流程） */
export function build8501(kind: number, arg?: number | string): Uint8Array {
  const chunks: Uint8Array[] = [u32le(kind >>> 0)];
  if (kind === 0 || kind === 1) {
    if (typeof arg !== 'number') throw new Error('8501 kind0/1 needs dword');
    chunks.push(u32le(arg >>> 0));
  } else if (kind === 2 || kind === 3) {
    if (typeof arg !== 'string') throw new Error('8501 kind2/3 needs name');
    const b = new Uint8Array(15);
    b.set(new TextEncoder().encode(arg).subarray(0, 15));
    chunks.push(b);
  }
  return chunks.reduce((acc, c) => { const o = new Uint8Array(acc.length + c.length); o.set(acc); o.set(c, acc.length); return o; });
}

/** 8503 PCBang 加成 [u32 a][u32 b][u32 xmlId][u32 percent][u32 N][N × u32]（c%d.xml、percent/100） */
export function build8503(a: number, b: number, xmlId: number, percent: number, items: number[]): Uint8Array {
  const out = new Uint8Array(20 + 4 * items.length);
  out.set(u32le(a >>> 0), 0); out.set(u32le(b >>> 0), 4);
  out.set(u32le(xmlId >>> 0), 8); out.set(u32le(percent >>> 0), 12);
  out.set(u32le(items.length >>> 0), 16);
  items.forEach((v, i) => out.set(u32le(v >>> 0), 20 + 4 * i));
  return out;
}

/** 8505 空（T_PCBANG_ERROR_01/02） */
export const build8505 = (): Uint8Array => new Uint8Array(0);

/** 8507 三位數數字 UI [u32 v][u32][u32] = 12B */
export function build8507(v: number, x = 0, y = 0): Uint8Array {
  const out = new Uint8Array(12);
  out.set(u32le(v >>> 0), 0); out.set(u32le(x >>> 0), 4); out.set(u32le(y >>> 0), 8);
  return out;
}

/** 8509 [i16 kind]（-1 → T_MSG_CHAR_012、-2 → 另一錯誤流程） */
export const build8509 = (kind: number): Uint8Array =>
  Uint8Array.of(kind & 0xff, (kind >> 8) & 0xff);

// ---------- 3002 房間列表記錄 ----------

export interface RoomListRecord {
  roomKey: number; title: string; mapName: string; roomNo: number;
  playerCount: number; filledSeats: number;
  unknown17: number; specialState: number; hasPwd: boolean;
  listIcon: number; unknown41: number; unknown19: number;
  state1: number; state2: number;
  seats: number[];    // 每人 10B：{u32 seatStyle; u16; u32}
}

export function build3002(record: RoomListRecord, action = 1, listKind = 1): Uint8Array {
  const chunks: Uint8Array[] = [u32le(action), u32le(listKind)];
  chunks.push(
    u32le(record.roomKey), strField(record.title, 33), strField(record.mapName, 17),
    u32le(record.roomNo), u32le(record.playerCount), u32le(record.filledSeats),
    u32le(record.unknown17), u32le(record.specialState),
    u8(record.hasPwd ? 1 : 0),
    u32le(record.listIcon), u32le(record.unknown41), u32le(record.unknown19),
    u16le(record.state1), u16le(record.state2),
  );
  for (const seatStyle of record.seats) chunks.push(u32le(seatStyle), u16le(0), u32le(0));
  return concat(chunks);   // 8 + 91 + 10P
}

// ---------- 5002 聊天廣播（§9.5 S→C；全 UI 圖層同一解析） ----------

/** [u32 kind][u8 flag](kind==5→[u32 extra])[char15 sender][u32 param][asciiz message] */
/** 5002 聊天（kind 語義 r39 逐行驗證 sub_819DD0）：1=一般（textscroll_chat）、**2=公會 "(Club:%s) %s"**、
 *  **3=密語 T_INFO_DATA_025**、4="%s : %s"（隊伍過濾 0/4/9→textscroll_chat_team）、5=系統 T_MSG_CHAT_001（帶 extra dword）。
 *  wire=[u32 kind][u8 flag][kind==5? u32 extra][char15 sender][u32 param][text NUL-terminated 變長] */
export function build5002(kind: number, flag: number, sender: string, param: number,
                          message: string, extra = 0): Uint8Array {
  const chunks: Uint8Array[] = [u32le(kind), u8(flag)];
  if (kind === 5) chunks.push(u32le(extra));
  chunks.push(strField(sender, 15), u32le(param));
  const msg = new TextEncoder().encode(message);
  const m = new Uint8Array(msg.length + 1);
  m.set(msg);                                 // NUL 結尾
  chunks.push(m);
  return concat(chunks);
}

// ---------- 6110 自我狀態（§9.3.2 兩形態） ----------

export interface SelfState {
  name: string; level: number;
  base: number[];    // 12
  equip: number[];   // 14
  train: number[];   // 14
  unk1: number; unk2: number;
}

/** 大廳形態 159B：[char15][u32 level][u32 ?][u32 ?][u32×12][u32×14][u16×14] */
export function build6110Lobby(s: SelfState): Uint8Array {
  if (s.base.length !== 12 || s.equip.length !== 14 || s.train.length !== 14)
    throw new Error('6110 base=12 equip=14 train=14');
  const chunks: Uint8Array[] = [
    strField(s.name, 15), u32le(s.level), u32le(s.unk1), u32le(s.unk2),
  ];
  for (const b of s.base) chunks.push(u32le(b));
  for (const e of s.equip) chunks.push(u32le(e));
  for (const t of s.train) chunks.push(u16le(t));
  const out = concat(chunks);
  if (out.length !== 159) throw new Error(`6110 lobby length ${out.length}`);
  return out;
}

/** 房間形態 155B：[char15][u32 ?][u32 ?][u32×12][u32×14][u16×14] */
export function build6110Room(s: SelfState): Uint8Array {
  if (s.base.length !== 12 || s.equip.length !== 14 || s.train.length !== 14)
    throw new Error('6110 base=12 equip=14 train=14');
  const chunks: Uint8Array[] = [strField(s.name, 15), u32le(s.unk1), u32le(s.unk2)];
  for (const b of s.base) chunks.push(u32le(b));
  for (const e of s.equip) chunks.push(u32le(e));
  for (const t of s.train) chunks.push(u16le(t));
  const out = concat(chunks);
  if (out.length !== 155) throw new Error(`6110 room length ${out.length}`);
  return out;
}

// ---------- 6199 房內成員名單（sub_A3DFC0） ----------

/** [u32 count][count × {char name[15]; u8 team}] = 4+16N */
export function build6199(members: { name: string; team: number }[]): Uint8Array {
  const chunks: Uint8Array[] = [u32le(members.length)];
  for (const m of members) chunks.push(strField(m.name, 15), u8(m.team));
  return concat(chunks);
}

// ---------- 4006 房主移交（§9.3.1） ----------

/** [char myName[15]][char newChief[15]] = 30 bytes */
export function build4006(myName: string, newChief: string): Uint8Array {
  const out = concat([strField(myName, 15), strField(newChief, 15)]);
  if (out.length !== 30) throw new Error(`4006 length ${out.length}`);
  return out;
}

// ---------- 比賽流 S→C（§9.4） ----------

/** 6301（r39 翻案）＝**訊息庫（信件通知緩衝）批次重建**，非比賽名冊：[u8 N] + N × 42B
 *  {u8 kind; u8 unread; char sender[15]; char title[21]; u32 id} → client 清空 state+1376 訊息庫
 *  （sub_A73C50 遊戲分派器 case6301／sub_64FDB0 大廳 0x189D，記錄 48B：+0 kind/+4 id/+8 unread/+9 寄件者/+24 標題）。
 *  MVP：比賽流 6022 後仍廣播本幀為佔位（wire 相容；名冊實際由 6140/6030 交付），送 unread=0。
 *  （sub_A73C50 記錄：+0=a、+1=b、+4=c、+9=name、+24=blob；MVP a=team、c=0） */
export function build6301(roster: { team: number; name: string }[]): Uint8Array {
  const chunks: Uint8Array[] = [u8(roster.length)];
  for (const r of roster) {
    chunks.push(u8(r.team), u8(0), strField(r.name, 15), new Uint8Array(21), u32le(0));
  }
  return concat(chunks);   // 4? no — 無 8B 頭之 payload 部分：1 + 42N
}

/** 8304 開賽三 key（r39 語義定案 sub_A73FE0/sub_5EEFA0 → sub_5B89D0）：
 *  三個 dword = **比賽週期 player key**（鏈式：k1 不在 state+1512 週期表 → 插入；已存在 → sub_5B8B20
 *  從 +6048 表移除後續 k2/k3……key rotation ring）——**非** roomKey/roomNo/count（MVP 舊解）。
 *  真值由原廠 server 配發；MVP 仍以 [roomKey, roomNo, memberCount] 占位（client 未驗證）。 */
export function build8304(k1: number, k2: number, k3: number): Uint8Array {
  return concat([u32le(k1), u32le(k2), u32le(k3)]);
}

/** 6047 房內系統訊息：[u8 kind]（kind0/1/2 → MATCH_055|029 / 056|024 / 012） */
export function build6047(kind: number): Uint8Array {
  return u8(kind);
}

export const roomBuilders = { build4014, build8107, build76, build201, build8497, build8498, build8500, build8501, build8503, build8505, build8507, build8509, build6017Kind1, build6017Kind2, build6017Kind3, build6017Kind4, build6030, build4010, build3002, build5002, build6110Lobby, build6110Room, build6199, build4006, build6301, build8304, build6047 };
