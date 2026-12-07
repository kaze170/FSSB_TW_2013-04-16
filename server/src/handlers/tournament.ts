// Tournament family (r52, §附錄 A.5): full C→S send-side payload decode (24 ops,
// Capstone-verified against Hex-Rays garbage) + S→C builders (A.5 payload 級) +
// demo lobby chain. RE anchors (senders): sub_8A9FA0=8360, sub_8AA4A0=8361,
// sub_8AB390=8366, sub_8A4E30 UI cmd 10019→8368 / 10020→8369, sub_8AC390=8374
// (button_troom_join), sub_8A0F10=8376, sub_600210=8379 (UserMenu sub_88FB90),
// sub_5F96F0=8380, sub_8ABA70=8384, sub_8A15F0=8386, sub_8ABBC0=8389
// (button_troom_changeteamname), sub_8ABF60=8391 (button_troom_changepass),
// sub_8A1750=8393, sub_8AC1C0=8396 (post-8421-dissolve re-send), sub_8A1C70=8402
// (PopupJoinTournament pwd submit),
// sub_8AE4B0=8406 (button_troom_start), sub_8AE1A0=8409 (pump default),
// sub_8AD8F0=8411 (button_troom_exitteam), sub_6F6B20=8412 (lobby sub_6F6950
// ＋CInterfaceLayer_VSLobby::sub_A8AA60), sub_89CC50=8415 (PopupCreateTournament),
// sub_8B4850=8423 (UI cmd 17 ← button_totbatting_N bracket click),
// sub_8B49C0=8425, sub_5E0FA0=8371 (main UI pump).
// Consumers: sub_8A9360 / CInterfaceLayer_Tournament::sub_8A9510 (MD A.5).
// NOTE: C→S→S→C pairing below is an MVP demo chain (all response opcodes are
// client-bound per A.5); real-server sequencing needs 実機 capture.

import type { PacketHandler, TcpSession } from '../transport/tcpSession.ts';
import { cstr, concat, strField, u32le } from '../codec/wire.ts';
import { dbg } from '../net/log.ts';
import { store } from '../state/store.ts';
import { MVP_TOURNAMENT_ROOM, type TourMember, type TourTeam } from '../state/seed.ts';

// r148：TourMember/TourTeam 界面＋demo 隊伍種子＋8370 房名集中 state/seed.ts（r147 硬編碼軸）；
// teams 落 db tournament_teams（schema v6）——重啟持久（r147 疑慮軸解）。行為面不變：
// 8391 密碼仍僅 log 不儲存（r144 釘死）；selectedKey/roomID 仍為行程內 UI 狀態。
export type { TourMember, TourTeam };

let teams: TourTeam[] = store.tournamentTeams();
let selectedKey = teams[0]?.key ?? 0;   // *(layer+420) 對應；r149：空表防禦（store 自癒閘前的最後防線）
let roomID = 1;


// ---------- S→C builders（A.5 逐行反編譯確認） ----------

/** 8367 錦標賽隊伍列表 sub_8AB4C0：[u32 →layer+428][u32 →layer+420][u32 →singleton+112]
 *  [u32 N][u32 →singleton+116] + N×{[u32 idx][u32 key][u32 →node+2][char33 name]
 *  [u32 →node+48][u32 →node+52][u32 M] + M×([u32 memberKey][char15 name]) + [u32 →node+56]} */
export function build8367(list: TourTeam[], a: number, b: number, c: number, e: number): Uint8Array {
  const parts: Uint8Array[] = [u32le(a), u32le(b), u32le(c), u32le(list.length), u32le(e)];
  for (const t of list) {
    parts.push(u32le(t.idx), u32le(t.key), u32le(t.f2), strField(t.name, 33), u32le(t.f48), u32le(t.f52), u32le(t.members.length));
    for (const m of t.members) parts.push(u32le(m.key), strField(m.name, 15));
    parts.push(u32le(t.f56));
  }
  return concat(parts);
}

/** 8370 TournamentEnter_Res sub_8AAC70 (78B)：[i32 result][u32 roomID][u32 a][u32 b][u32 c]
 *  [u32 d][u32 e][char33 name][char17 name2]；result 0=進場、-31 回大廳、-4 開房 UI、-1 彈窗 */
export function build8370(result: number, roomId: number, a: number, b: number, c: number, d: number, e: number, name: string, name2: string): Uint8Array {
  return concat([u32le(result), u32le(roomId), u32le(a), u32le(b), u32le(c), u32le(d), u32le(e), strField(name, 33), strField(name2, 17)]);
}

/** 8388 TournamentChief sub_8AAB50：空 payload（state+188=1 → T_MSG_TOURNAMENT_001） */
export const build8388 = new Uint8Array(0);

/** 8390 賽事房標題 sub_8ABE40：[char33 title] → singleton+133 */
export function build8390(title: string): Uint8Array { return strField(title, 33); }

/** 8392 賽事房密碼 sub_8AC0C0：[char17 pwd] → singleton+168 */
export function build8392(pwd: string): Uint8Array { return strField(pwd, 17); }

/** 8394 隊員異動 sub_8AC5F0 (19B)：[u32 flag][char15 name]；flag==0 且 name==我 → 隊長移除 */
export function build8394(flag: number, name: string): Uint8Array { return concat([u32le(flag), strField(name, 15)]); }

/** 8398 隊伍更新 sub_8AD2A0 (41B)：[u32 ?][u32 chiefIdx →singleton+192][char33 teamName →singleton+92] */
export function build8398(f: number, chiefIdx: number, teamName: string): Uint8Array {
  return concat([u32le(f), u32le(chiefIdx), strField(teamName, 33)]);
}

/** 8399 ExitMakingTeam sub_8AD490 (15B)：[char15 teamName]；非空 → T_MSG_TOURNAMENT_012、空 → _019 */
export function build8399(teamName: string): Uint8Array { return strField(teamName, 15); }

/** 8400 賽程階段切換 sub_8AC830 (8B)：[u32 phase →singleton+128][u32 sub →singleton+196] */
export function build8400(phase: number, sub: number): Uint8Array { return concat([u32le(phase), u32le(sub)]); }

/** 8401 階段收尾 sub_8ACDF0 (4B)：[u32 kind]（kind==1 → 關閉彈窗） */
export function build8401(kind: number): Uint8Array { return u32le(kind); }

/** 8407 TournamentStart_Res sub_8AE560 (4B)：[u32 result]（0 → T_MSG_TOURNAMENT_007） */
export function build8407(result: number): Uint8Array { return u32le(result); }

/** 8421 隊伍解散 sub_8B3380：空 payload */
export const build8421 = new Uint8Array(0);

// ---------- C→S handlers（23 op；payload 逐欄 Capstone 定案） ----------

export function tournamentHandlers(getName: (s: TcpSession) => string): Record<number, PacketHandler> {
  const log = (tag: string, msg: string) => dbg(`[${tag}] ${msg}`);
  const dv = (p: Uint8Array, off: number) => new DataView(p.buffer, p.byteOffset + off).getUint32(0, true);
  const teamOf = (key: number) => teams.find(t => t.key === key);

  return {
    // 8371/sub_5E0FA0、8412/sub_6F6B20（大廳＋VS 大廳）：進入錦標賽（空）→ 8370(0)＋8367 列表
    8371: (_op, p, s) => {
      log('tournament', `8371 enter (${p.length}B)`);
      s.send(8370, build8370(0, roomID, 0, 0, 0, 0, 0, MVP_TOURNAMENT_ROOM.name, MVP_TOURNAMENT_ROOM.name2));
      s.send(8367, build8367(teams, teams.length, 0, 0, 0));
    },
    8412: (_op, p, s) => {
      log('tournament', `8412 enter from lobby (${p.length}B)`);
      s.send(8370, build8370(0, roomID, 0, 0, 0, 0, 0, MVP_TOURNAMENT_ROOM.name, MVP_TOURNAMENT_ROOM.name2));
      s.send(8367, build8367(teams, teams.length, 0, 0, 0));
    },
    // 8360/sub_8A9FA0 (12B)：[u32 A=控制項(layer+0x108)成員@0xA8][u32 B=控制項(layer+0x10c)成員@0xEC][u32 idx]
    8360: (_op, p, s) => {
      if (p.length >= 12) log('tournament', `8360 page A=${dv(p, 0)} B=${dv(p, 4)} idx=${dv(p, 8)} (${p.length}B)`);
      else log('tournament', `8360 ${p.length}B`);
    },
    // 8361/sub_8AA4A0 (16B)：[u32 A][u32 B][u32 v5=singleton 走訪][u32 dir −1/0/+1]
    8361: (_op, p, s) => {
      if (p.length >= 16) log('tournament', `8361 page A=${dv(p, 0)} B=${dv(p, 4)} cur=${dv(p, 8)} dir=${dv(p, 12) | 0} (${p.length}B)`);
      else log('tournament', `8361 ${p.length}B`);
    },
    // 8366/sub_8AB390 (8B)：[u32 *(layer+428)][u32 sel=*(layer+420)±1]（button_troom_prev/next）
    //   → demo：回所選隊伍 8390 標題＋8392 密碼
    8366: (_op, p, s) => {
      const sel = p.length >= 8 ? dv(p, 4) : 0;
      const t = teams[sel] ?? teams[0];
      selectedKey = t.key;
      log('tournament', `8366 select a=${p.length >= 4 ? dv(p, 0) : '?'} sel=${sel} -> team ${t.name}`);
      s.send(8390, build8390(t.name));
      s.send(8392, build8392(''));
    },
    // 8368/sub_8A4E30 case 10019 (58B)：[u32 a][u32 b][char33 teamName][char17 pwd] — 建隊直通轉發
    //   → demo：同名隊伍存在→更新密碼，否則新建（key=max+1）；回 8388 chief＋8398 更新
    8368: (_op, p, s) => {
      const name = p.length >= 41 ? cstr(p, 8, 33) : '';
      const pwd = p.length >= 58 ? cstr(p, 41, 17) : '';
      let t = name ? teams.find(x => x.name === name) : undefined;
      if (!t) {
        const key = teams.reduce((m, x) => Math.max(m, x.key), 0) + 1;
        t = { idx: teams.length, key, f2: 0, name: name || `Team${key}`, f48: 0, f52: 0, f56: 0, members: [] };
        teams.push(t);
        store.saveTournamentTeam(t);   // r148：建隊落盤
      }
      selectedKey = t.key;
      log('tournament', `8368 create team a=${p.length >= 4 ? dv(p, 0) : '?'} b=${p.length >= 8 ? dv(p, 4) : '?'} name="${name}" pwd="${pwd}" (${p.length}B)`);
      s.send(8388, build8388);
      s.send(8398, build8398(0, 0, t.name));
    },
    // 8369/sub_8AB0C0 (29B，UI cmd 10020)：[u32 A][u32 B][u32 key][char17 pwd] — 加入隊伍（帶密碼）
    8369: (_op, p, s) => {
      const key = p.length >= 12 ? dv(p, 8) : selectedKey;
      const pwd = p.length >= 29 ? cstr(p, 12, 17) : '';
      const t = teamOf(key) ?? teams[0];
      const me = getName(s);
      if (me && !t.members.some(m => m.name === me)) { t.members.push({ key: t.members.length + 1, name: me }); store.saveTournamentTeam(t); }
      log('tournament', `8369 join A=${p.length >= 4 ? dv(p, 0) : '?'} B=${p.length >= 8 ? dv(p, 4) : '?'} key=${key} pwd="${pwd}" (${p.length}B)`);
      s.send(8394, build8394(1, me));
    },
    // 8374/sub_8AC390 (空)：button_troom_join — 加入當前選取隊伍 → 8394 異動
    8374: (_op, p, s) => {
      const t = teamOf(selectedKey) ?? teams[0];
      const me = getName(s);
      if (me && !t.members.some(m => m.name === me)) { t.members.push({ key: t.members.length + 1, name: me }); store.saveTournamentTeam(t); }
      log('tournament', `8374 join team ${t.name} (${p.length}B)`);
      s.send(8394, build8394(1, me));
    },
    // 8376/sub_8A0F10 (19B)：[u32 key][char15 name] — PopupJoinTournament 列表動作
    8376: (_op, p, s) => {
      const name = p.length >= 19 ? cstr(p, 4, 15) : '';
      log('tournament', `8376 key=${p.length >= 4 ? dv(p, 0) : '?'} name="${name}" (${p.length}B)`);
    },
    // 8379/sub_600210 (23B，UserMenu sub_88FB90)：[u32 flag −1/0][u32 kind+1][char15 name]
    8379: (_op, p, s) => {
      const name = p.length >= 23 ? cstr(p, 8, 15) : '';
      log('tournament', `8379 user-menu flag=${p.length >= 4 ? dv(p, 0) | 0 : '?'} kind=${p.length >= 8 ? dv(p, 4) : '?'} name="${name}" (${p.length}B)`);
    },
    // 8380/sub_5F96F0 (空)：大廳側錦標賽請求（滑鼠點 handler）
    8380: (_op, p, s) => log('tournament', `8380 lobby aux (${p.length}B)`),
    // 8384/sub_8ABA70 (4B)：[u32 page]（gate singleton+112 > 0）
    8384: (_op, p, s) => log('tournament', `8384 page=${p.length >= 4 ? dv(p, 0) : '?'} (${p.length}B)`),
    // 8386/sub_8A15F0 (41B)：[char33 name=strncpy(*(this+47))][u32 *(this+280)][u32 *(this+284)]
    8386: (_op, p, s) => {
      const name = p.length >= 33 ? cstr(p, 0, 33) : '';
      log('tournament', `8386 name="${name}" a=${p.length >= 37 ? dv(p, 33) : '?'} b=${p.length >= 41 ? dv(p, 37) : '?'} (${p.length}B)`);
    },
    // 8389/sub_8ABBC0 (33B)：button_troom_changeteamname（textinput_troom_title，過 T_MSG_CURSE_002 過濾）
    //   → demo：更新隊名 → 8390 echo
    8389: (_op, p, s) => {
      const name = p.length >= 33 ? cstr(p, 0, 33) : '';
      const t = teamOf(selectedKey) ?? teams[0];
      if (name) { t.name = name; store.saveTournamentTeam(t); }   // r148：改名落盤
      log('tournament', `8389 rename -> "${name}" (${p.length}B)`);
      s.send(8390, build8390(t.name));
    },
    // 8391/sub_8ABF60 (17B)：button_troom_changepass（textinput_troom_pass）→ 8392 echo
    8391: (_op, p, s) => {
      const pwd = p.length >= 17 ? cstr(p, 0, 17) : '';
      log('tournament', `8391 pass -> "${pwd}" (${p.length}B)`);
      s.send(8392, build8392(pwd));
    },
    // 8393/CInterfaceLayer_PopupJoinTournament::sub_8A1750 (空)
    8393: (_op, p, s) => log('tournament', `8393 join-popup aux (${p.length}B)`),
    // 8396/sub_8AC1C0 (8B)：[u32 *(layer+492)][u32 *(layer+496)] — S→C 8421 解散後回發（567241）
    8396: (_op, p, s) => log('tournament', `8396 post-dissolve a=${p.length >= 4 ? dv(p, 0) : '?'} b=${p.length >= 8 ? dv(p, 4) : '?'} (${p.length}B)`),
    // 8402/sub_8A1C70 (15B)：PopupJoinTournament::sub_8A0B50 密碼提交 [char15 pwd]
    8402: (_op, p, s) => log('tournament', `8402 pwd="${p.length >= 15 ? cstr(p, 0, 15) : ''}" (${p.length}B)`),
    // 8406/sub_8AE4B0 (空)：button_troom_start → demo：8400 階段＋8407(0)
    8406: (_op, p, s) => {
      log('tournament', `8406 start (${p.length}B)`);
      s.send(8400, build8400(1, 0));
      s.send(8407, build8407(0));
    },
    // 8409/sub_8AE1A0 (空)：pump default（v32[128]==null 分支）— 刷新類
    8409: (_op, p, s) => log('tournament', `8409 refresh (${p.length}B)`),
    // 8411/sub_8AD8F0 (空)：button_troom_exitteam → 8399 退出通知
    8411: (_op, p, s) => {
      const t = teamOf(selectedKey) ?? teams[0];
      const me = getName(s);
      const i = t.members.findIndex(m => m.name === me);
      if (i >= 0) { t.members.splice(i, 1); store.saveTournamentTeam(t); }   // r148：退出落盤
      log('tournament', `8411 exit team ${t.name} (${p.length}B)`);
      s.send(8399, build8399(t.name));
    },
    // 8415/sub_89CC50 (空)：PopupCreateTournament pump（建立賽事彈窗）
    8415: (_op, p, s) => log('tournament', `8415 create-popup (${p.length}B)`),
    // 8423/sub_8B4850 (12B，UI cmd 17 ← button_totbatting_N)：[u32 key][u32 *(layer+428)][u32 *(layer+420)]
    //   → demo：重發 8367 全列表
    8423: (_op, p, s) => {
      const key = p.length >= 4 ? dv(p, 0) : selectedKey;
      if (key) selectedKey = key;
      log('tournament', `8423 team-detail key=${key} a=${p.length >= 8 ? dv(p, 4) : '?'} b=${p.length >= 12 ? dv(p, 8) : '?'} (${p.length}B)`);
      s.send(8367, build8367(teams, teams.length, 0, 0, 0));
    },
    // 8425/sub_8B49C0 (空)：sub_8A35A0 wrapper — 刷新類
    8425: (_op, p, s) => log('tournament', `8425 refresh (${p.length}B)`),
  };
}
