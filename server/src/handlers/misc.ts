// Misc C→S log handlers (r43 coverage audit): high-frequency opcodes the real
// client sends during normal play that need no server reaction beyond logging.
// Payload layouts from r43 round-by-round reads; see MD §9.14.1 / row 90.

import type { PacketHandler } from '../transport/tcpSession.ts';
import { cstr } from '../codec/wire.ts';
import { dbg } from '../net/log.ts';

function log(s: any, tag: string, msg: string): void { dbg(`[${tag}] ${msg}`); void s; }


export function miscHandlers(): Record<number, PacketHandler> {
  return {
    // 5001 已於 r77 升級為聊天/密語主通道真 handler（lobby.ts roomHandlers；原 club slash-command
    // 佔位退役——RE 定案 sub_5E8D70 = C→S 聊天 [u32 kind][char15 target?][u32 len][asciiz text]）
    // 6061/6101/6151 視窗開啟請求（開背包/技能店/排名；client 期待對應清單，MVP 不發＝空窗）— 記錄
    6061: (_op, p, s) => log(s, 'ui', `6061 open backpack (${p.length}B)`),
    6101: (_op, p, s) => log(s, 'ui', `6101 open skill shop (${p.length}B)`),
    6151: (_op, p, s) => log(s, 'ui', `6151 open ranking (${p.length}B)`),
    // 6073 房間內小型操作族（離開/準備周邊；主操作另有專用 opcode）— 記錄
    6073: (_op, p, s) => log(s, 'room', `6073 minor room op (${p.length}B)`),
    // 6428/6445 club 清單翻頁對（sub_65E250 同站雙發）— 記錄
    6428: (_op, p, s) => log(s, 'club', `6428 club list page (${p.length}B)`),
    6445: (_op, p, s) => log(s, 'club', `6445 club list page-2 (${p.length}B)`),
    // 6335/6347/6349 好友寫操作三兄弟自 r73 起為真 handler（handlers/friend.ts）——此處不再佔位
    // 8043 創角流程 47B（sub_668200 CreateChar_Special1：16B0＋23B blob＋u32(this+500)＋u32(視窗值)）— 記錄
    8043: (_op, p, s) => log(s, 'create-char', `8043 ${p.length}B (expect 47)`),
    // 7103 商城分頁開關狀態回報（r47 解碼：sub_656CC0/sub_7790E0，17 個呼叫點）：
    //   [u8 tabId][u8 flag]（flag = UI 分頁 byte == 0；tab 0–4 依商城模式全域
    //   dword_11B69A8/11B69DC/11B6A38/11B6A58 走不同組合）— fire-and-forget，記錄
    7103: (_op, p, s) => {
      const tab = p.length >= 1 ? p[0] : -1;
      const flag = p.length >= 2 ? p[1] : -1;
      log(s, 'mall', `7103 tab=${tab} flag=${flag} (${p.length}B)`);
    },
    // 6221 fire-and-forget 探測（client 只送不收；附錄 A 直通不處理）— 記錄
    // 6385 自 r73 起為真 handler（friend.ts 名單重整，會回 6300+8322+6302）——此處不再佔位
    6221: (_op, p, s) => log(s, 'probe', `6221 ping (${p.length}B)`),
    // GroupBattle（公會戰）族（r55 語義定案，MD §9.13 註）：MVP 無公會戰玩法 → 具名 log。
    // 8014 [u32 a][u32 b] → sub_5BCB70(state,1,a,b)：+6912 flag=1、+6916/+6920 進場參數緩存
    //   （Room 層 pump sub_806050 → sub_8429B0、VSLobby sub_A82520 → sub_AB42A0 消費）
    8014: (_op, p, s) => {
      const dv = p.length >= 8 ? new DataView(p.buffer, p.byteOffset) : null;
      log(s, 'groupbattle', `8014 enter-params a=${dv ? dv.getUint32(0, true) : '?'} b=${dv ? dv.getUint32(4, true) : '?'} (${p.length}B)`);
    },
    // 8017 空 → state+7304=1（開 GroupBattle 介面觸發；Room pump sub_806050 → sub_842C80 後重置）
    8017: (_op, p, s) => log(s, 'groupbattle', `8017 open-ui trigger (${p.length}B)`),
    // 8431 GroupBattle 賽程表重算（sub_8F5760 表＋layer2 UI cmd 10032）
    8431: (_op, p, s) => log(s, 'groupbattle', `8431 bracket rebuild (${p.length}B)`),
    // 8432 [u32][u32] → sub_8F58F0 查表 → T_MSG_GROUPBATTLE_029 彈窗
    8432: (_op, p, s) => {
      const dv = p.length >= 8 ? new DataView(p.buffer, p.byteOffset) : null;
      log(s, 'groupbattle', `8432 lookup a=${dv ? dv.getUint32(0, true) : '?'} b=${dv ? dv.getUint32(4, true) : '?'} (${p.length}B)`);
    },
    // 8433 [u32 kind] → 表+120 dword = (kind==2 || kind==4)（sub_A29B20）
    8433: (_op, p, s) => {
      const kind = p.length >= 4 ? new DataView(p.buffer, p.byteOffset).getUint32(0, true) : -1;
      log(s, 'groupbattle', `8433 kind=${kind} (table+120 = ${kind === 2 || kind === 4 ? 1 : 0}) (${p.length}B)`);
    },
  };
}
