// MVP seed data (§15.2 #9「假資料群」) — ALL placeholder content in ONE module.
// 每個 seed 對應 db/schema.sql 的表；db 整合後以此檔為唯一替換點（handlers/tests
// 皆改讀真 db，wire 不變）。欄位語義出處見各表註解與 MD §9。

// ---------- 5057 伺服器列表（accounts / sessions；§9.1） ----------
export interface ServerLoad { serverId: number; load: number }
export const MVP_SERVERS: ServerLoad[] = [
  { serverId: 1, load: 10 },
  { serverId: 2, load: 5 },
];

// ---------- 8713 頻道表（channels 表；[u16 idx][u16 val]→state+76，§9.14） ----------
export interface ChannelEntry { idx: number; val: number }   // val: -1/0（r31 定案）
export const MVP_CHANNELS: ChannelEntry[] = [
  { idx: 0, val: 0 }, { idx: 1, val: 0 }, { idx: 2, val: 0 }, { idx: 3, val: 0 },
  { idx: 4, val: -1 }, { idx: 5, val: -1 }, { idx: 6, val: -1 },
];

// ---------- 5203 事件旗標批次（characters.flags；§9.14，七面旗全 0） ----------
export const MVP_FLAGS: number[] = [0, 0, 0, 0, 0, 0, 0];

// ---------- 6110 自我狀態（characters 基礎 12/裝備 14/訓練 14；§9.3.3） ----------
export interface SelfProfile {
  level: number; unk1: number; unk2: number;
  base: number[];    // 12×u32 = stat_run..stat_close 順序
  equip: number[];   // 14×u32（裝備加成；MVP 全 0）
  train: number[];   // 14×u16（訓練值；MVP 全 0）
}
export const MVP_PROFILE: SelfProfile = {
  level: 1, unk1: 0, unk2: 0,
  base: [50, 40, 45, 55, 48, 42, 38, 44, 46, 40, 35, 52],
  equip: new Array(14).fill(0) as number[],
  train: new Array(14).fill(0) as number[],
};

// ---------- 帳號/錢包（1004 cashPoints／6077 點數；r159 集中化——原 auth.ts/roomView.ts
// 內联 100000 雙處違反 r147「demo 值唯一來源」軸；真值待 §15.5 #5 實機錄包替換） ----------
export const MVP_ACCOUNT = { grade: 1, cashPoints: 100000, pcBangGrade: 0 };
export const MVP_WALLET = { sp: 100000, bp: 50000 };

// ---------- 好友（friends 表；§9.9：status 1線上/2房內/4第二清單/5遊戲中） ----------
export interface FriendInfo {
  name: string; status: number; online: number;
  icon: number; level: number; rangeId: number;   // rangeId → 8322 區間表 idx
  memo?: string; kind1?: number; kind2?: number;   // 6300 尾 2×u32 同源欄（語義未定，r39）
}
export const MVP_FRIENDS: FriendInfo[] = [
  { name: 'friend1', status: 1, online: 1, icon: 0, level: 5, rangeId: 1 },
  { name: 'friend2', status: 1, online: 0, icon: 0, level: 3, rangeId: 1 },
];

// ---------- 8322 好友區間表（friends.range；[u32 N][N×[idx][lo][hi]]，§9.9） ----------
export const MVP_RANGES = [
  { idx: 1, lo: 1, hi: 10 },
  { idx: 2, lo: 11, hi: 20 },
];

/** 3408 好友 51B 記錄（對 client 不透明——MD5 防竄改而已，§9.1/r42；填可辨識 pattern） */
export function mvpFriendRecord(i: number): Uint8Array {
  const rec = new Uint8Array(51);
  rec[0] = i + 1;
  rec.set(new TextEncoder().encode(`friend${i + 1}`), 4);
  return rec;
}

// ---------- 信箱（mails 表；§9.12 三庫：kind 0訊息/1禮物/6公會邀請） ----------
export interface GiftEntry { kind: number; val: number }
export interface Mail {
  id: number;              // u8 id（6301/6302 清單與 6306/6308 內容回應共用）
  from: string;            // [15]
  title: string;           // [21]
  text: string;            // 本文
  gift?: GiftEntry[];      // 禮物信（有值 → 6308）
  giftFields?: number[];   // subkind1 的 [u32×6]（f1..f6；MVP 全 0）
  to?: string;             // r75：收件角色名（NULL/缺 → 全域示範信，所有人可見）
  claimed?: boolean;       // r75：禮物已領（6309 落庫；僅帳本用途——重領允許，client 端按鈕自停用）
  clubId?: number;         // r93：公會邀請信（db kind=6；6727 開信 → 6728 subkind6 載體）
}
export const MVP_MAILS: Mail[] = [
  { id: 1, from: 'GM', title: 'Welcome', text: 'Welcome to FreeStyle!' },
  { id: 2, from: 'GM', title: 'Notice', text: 'Server maintenance Sunday.' },
  { id: 3, from: 'GM', title: 'Gift', text: 'Here is your gift.',
    gift: [{ kind: 20, val: 100 }, { kind: 21, val: 1 }],
    giftFields: [0, 0, 0, 0, 0, 0] },
  { id: 4, from: 'MyClub', title: 'Club Invite', text: 'Welcome to MyClub!', clubId: 42 },
];

// ---------- 公會（clubs + club_members 表；§9.11：grade 1=會長） ----------
export interface ClubMember { id: number; name: string; grade: number; level: number }
export const MVP_CLUB = {
  clubId: 42,
  name: 'MyClub',
  notice: 'Welcome to MyClub',
  leader: 'Leader1',
  members: [
    { id: 1, name: 'Leader1', grade: 1, level: 10 },
    { id: 2, name: 'Alice', grade: 2, level: 3 },
    { id: 3, name: 'Bob', grade: 3, level: 1 },
  ] as ClubMember[],
  memberCount: 3,
};
export interface ClubSearch { id: number; name: string; count: number }
export const MVP_CLUB_SEARCH: ClubSearch[] = [{ id: 42, name: 'MyClub', count: 3 }];

// ---------- 8367 錦標賽隊伍（tournament_teams 表；r148 自 tournament.ts 集中化——r147 硬編碼軸 #1） ----------
// demo 值＝r144 行為釘死的種子狀態（key 7/8·各 M2）；in-file 註解「原廠語義值需實機錄包；
// wire 形狀為契約」沿用。f2/f48/f52/f56 語義低信心（§15.5 #4）——demo 0 值。
export interface TourMember { key: number; name: string }
export interface TourTeam {
  idx: number; key: number; f2: number; name: string;
  f48: number; f52: number; f56: number; members: TourMember[];
}
export const MVP_TOURNAMENT_TEAMS: TourTeam[] = [
  { idx: 0, key: 7, f2: 0, name: 'TeamAlpha', f48: 0, f52: 0, f56: 0,
    members: [{ key: 1, name: 'Alice' }, { key: 2, name: 'Bob' }] },
  { idx: 1, key: 8, f2: 0, name: 'TeamBravo', f48: 0, f52: 0, f56: 0,
    members: [{ key: 3, name: 'Carol' }, { key: 4, name: 'Dave' }] },
];

// ---------- 8370 TournamentEnter_Res 房名（r148 集中化） ----------
export const MVP_TOURNAMENT_ROOM = { name: 'Tournament Lobby', name2: 'lobby' } as const;
