#!/usr/bin/env python3
"""附錄 C（opcode 全命名總表）產生器 — r79 定版。

素材（同目錄）：
  curated.py   CUR dict：opcode → (名稱, 通道 T/P/O)。唯一命名權威（752 op）。
  opreg.json   MD 全文表格解析出的 692 個 row-key（聯集來源；op → [name, …]）。
  opbest.json  各 op 在 MD 表列的「最佳簡述」快取（來源：MD §9/§10/§11/附錄 B）。
  mods.json    97 個 server 具名 handler 的 op → 模組歸屬（由 router 組合導出）。

行為：讀上述素材 → 套用 OVR 覆寫（§9 專節定案語義）→ 生成 C.1/C.2/C.3 →
以「`## 附錄 C：Opcode 全命名總表`」為界整段替換 MD 尾段 → 同進程讀回驗證。

斷言（全部必須通過才會寫入）：
  ①MD 聯集(opreg) ⊆ CUR ②97 handlers ⊆ CUR ③名稱唯一 ④C.1 枚舉載體 op 存在
  ⑤server 發送 opcode ⊆ CUR（grep src/handlers + src/net 動態收集）

用法：python3 server/opnames/generate_appendix_c.py   （repo 根目錄執行亦可，路徑自定位）
冪等：重複執行輸出逐位元組一致。
"""
import collections
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]          # repo root（server/..）
MD = ROOT / "FREESTYLE_PACKET_PROTOCOL.md"
sys.path.insert(0, str(HERE))
import curated  # noqa: E402

CUR = curated.CUR
mods = {int(k): v for k, v in json.load(open(HERE / "mods.json")).items()}
handlers = sorted(mods)
best = json.load(open(HERE / "opbest.json"))["best"]

# ── OVR：核心 op 簡述由 §9 專節定案語義覆寫（MD 表列原文過時/過簡時） ─────────────
OVR = {
    10: "握手首幀：plain 明文 8B 頭（opcode 10），啟動對稱金鑰協商（§1）",
    12: "握手：cert 送出（PLAIN，172B 認證塊接力；§1/§9.1）",
    1497: "S→C 握手挑戰 [u32 already]（16B 幀；already!=0 → NET_048 斷線）",
    1031: "認證登入 172B（§9.1：state+1412/1416/3860/3864/4057/1457/1527 + key \"A187FC0631150D53\"）",
    20000: "ALIVE 心跳：client 20s gate 自送；server 即時 mirror＋sessions.last_alive_at（§5.2）",
    32118: "socket 錯誤報告 [u16 op][u32 sent][u32 WSAerr]（send-fail 鏈）",
    5002: "S→C 聊天事件 [u32 kind][u8 flag][kind==5? u32][char15 sender][u32][text]（§9.5；C.1 kind 枚舉）",
    5001: "C→S 聊天/密語主通道（r77 翻案；§9.5：kind 3 密語 [u32 3][char15 target][u32 len][text]）",
    6110: "S→C 進房成員資料兩形態 159B(room)/155B(lobby)（§9.3）",
    6314: "S→C 新信通知 41B 單筆（§9.12；6310 寫信後對線上收件人推送）",
    6317: "S→C 刪除回執 [2][flag][n]+ids（flag 0=訊息庫/1=禮物庫；§9.12 r75）",
    8713: "S→C 旗標批次 [u16 n]{[u16 idx][u16 val]}（§9.2）",
    6316: "C→S 刪除勾選信（r75 翻案；[u8 a][u8 b][u8 sel]×n，三送出點 button_del_choice）→ 6317",
    6450: "C→S 建會（r76 翻案；[char17 name][jointype][url][intro]）→ 6451+6009",
    6440: "C→S 公會清單/翻頁（[u32 clubId][u8 kind 0/1/2][asciiz name]）→ 6446+6441",
    6020: "C→S 換隊 [u32 team]（r79：UI 閘=開賽鎖 room+1853 非 ready；ready 持續；目標隊人數閘 capacity/2）",
    6022: "C→S 開賽（房主；**空 payload**——r79 sub_812240(1) 定案；全員 ready）→ 6301 名冊 → loading",
    6046: "C→S 取消開賽（**空 payload**——sub_812240(0)）→ 回 idle",
    3007: "C→S 加入房間 [u32 spectate][u32 quickFlag][i32 roomKey]（r79：spectate=1 只進 sessions 不進 members＝觀戰者隔離）",
    76: "S→C 比賽中強制結束（r38：離場路徑；client 重編碼 8280 T_MSG_NET_045 異常）",
    3002: "S→C 房列表單房條目（playerCount=members.size——r79：觀戰者不計入）",
    6047: "S→C 開賽拒絕（T_MSG_MATCH_012 系統訊息；非房主/未全 ready/非 idle）",
    7071: "S→C 空挑戰（8304 後廣播＋arm 全房 sessions）→ 客端 sub_A2A940 收集自我記錄回 7072 80B（r80 P1-11 驗證落地）",
    7072: "C→S 80B 防作弊統計回報＝[14×u32 rec+52..104][f32 *(rec+40)+1224][5×u32 packFlags hash：h3=+672..703/h4=+704..735/h0=+736..767/h1=+768..799/h2=+800..819(20B)]；r80 驗證鏈 LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN/HASH_MISMATCH",
    7043: "S→C [u32 -3][char15 name]＝防作弊踢除（r80 翻案：byte_11B13CC!=1 → 踢除流程無條件 +957=1；+4740!=16 僅閘 T_MSG_HACK_001 顯示）→ 50ms 拆線",
    7052: "同 7043（共用 sub_A2D2A0：HACK_KICK 家族 B 入口；r80 落地採 7043 載體）",
    7063: "同 7043（共用 sub_A2D2A0：HACK_KICK 家族 C 入口；r80 落地採 7043 載體）",
}

# ── C.1：子 opcode／旗標枚舉族 ─────────────────────────────────────────────────
SUBS = [
    ("5002 CHAT_EVENT kind", "聊天事件種類（§9.5 r39/r68）",
     "1=NORMAL 一般(textscroll_chat)、2=CLUB 公會(\"(Club:%s) %s\")、3=WHISPER 密語(T_INFO_DATA_025+T_MSG_MATCH_036 帶 sender)、4=TEAM \"%s : %s\"、5=SYSTEM(T_MSG_CHAT_001, payload 帶 extra u32)、0/9=隊伍頻道過濾(≥6人房 textscroll_chat_team)"),
    ("6300 FRIEND_LIST type", "好友清單批次種類（§9.9 r73）", "1/5=好友表、4=黑名單表"),
    ("6331 FRIEND_NOTIFY flag/subkind", "好友通知種類（§9.9/附錄）",
     "0=T_MSG_FRIEND_004 確認彈窗(10s 倒數, 回調13)、1=開聊天頁籤、2/3/4=各種彈窗；payload [u8 flag][15B name][subkind==1: +u8×2+u32×2]"),
    ("6344 FRIEND_ADD_RESULT r2", "加好友結果（§9.9 r73）", "2=好友容器插 {status=5,online=0}；r2=18B status5"),
    ("6346 FRIEND_BAN_RESULT r2", "黑名單結果（§9.9 r73）", "2=黑名單容器插 {status=4,online=0}；r2=17B status4"),
    ("6009 CLUB_JOIN_RESULT result", "入會回應/錯誤表（§9.9 r30）",
     "0=彈窗路徑、−41=帶尾 blob 201B、負值=錯誤表(−38…−1→LEAGUE/CLUB/MATCH_* 訊息表)、1=成功"),
    ("6451 CLUB_CREATE_RESULT result", "建會/申請結果訊息（§9.11）",
     "0=T_MSG_CLUB_001、1=002、2=無訊息、3=004、4=005；0/3/4 啟用 button_myclub"),
    ("6457 CLUB_STATE kind", "公會狀態變更（§9.11）",
     "0=離開(T_MSG_CLUB_075)、1=CLUB_010、2=CLUB_042(延遲2s)、3=CLUB_079、4=CLUB_080＋停用 button_myclub"),
    ("6446 CLUB_INFO kind", "公會資訊形態（§9.11）", "0=基本、1=尾加 [u32×5] 補充塊"),
    ("6450 CLUB_CREATE jointype", "建會加入型（§9.11 r76）", "1=公開、2=審核"),
    ("5202 MAIL_CLAIM_RESULT flag", "領禮結果（§9.12 r75）",
     "0=成功(slot160 處理)、!=0=client 靜默忽略（失敗不回幀）；payload [u32 flag][u32 id]"),
    ("6317 MAIL_DELETED_LIST flag", "刪除回執庫別（§9.12 r75）", "0=訊息庫1376、1=禮物庫1380；payload [2][flag][n]+ids"),
    ("6310 MAIL_COMPOSE kind", "寫信 UI 副本（§9.12 r75）", "0/1=兩 UI 副本（分頁來源）"),
    ("6316 MAIL_DELETE_CHECKED wire", "刪除勾選列（§9.12 r75）", "[u8 a][u8 b][u8 sel]×n——sel=勾選列索引"),
    ("§9.12 信箱 UI 子分派 kind（無 wire，client 內部）", "信箱庫 1376/1380 子分派（§9.12）",
     "0=純文字信、1=禮物信、2=刪除信、3=刷新＋自動開信、4=選取遮罩(無S→C載體)、5=戰績/錦標賽板、6=公會邀請信、7=領禮結果"),
    ("6315 MAIL_GIFT_NOTIFY rec", "新禮物記錄欄（§9.12）", "0x30B: kind@0/id@4/sender@9/title@24"),
    ("6017 ROOM_USERLIST kind", "房間列表形態（§9.13）", "1=一般房列表、2=錦標賽隊伍（15301 回應）"),
    ("6110 ROOM_MEMBER_DATA 形態", "進房成員資料兩形態（§9.3）", "159B(room 內)/155B(大廳)"),
    ("5314 EVENT_NOTICE type", "事件公告類型（§9.7）", "u32@0 ∈ −1 後 1..9（jump 表九 case）"),
    ("5051 SYSTEM_ANNOUNCE", "系統公告分支（§9.7）", "code==−2→彈窗；含 SYSTEMTIME→聊天捲動公告"),
    ("5504 GM_NOTICE code", "GM 廣播分支（§9.7）", "code==−10→T_MSG_GM_001 彈窗＋this+172=1"),
    ("6741 S2C_LOOSE_LIST type", "無綁定清單類型（§9.4 r40）", "1=12×u32/筆、2=5×u32/筆"),
    ("8306 EVENT_BOARD kind", "事件看板分支（§9.4）", "kind==130→sub_5ECD30(type)、type==32→…"),
    ("6383 HS_EVENT_ROUTE sub", "HackShield 事件子碼（§9.9.1）",
     "0x1C040→HS_023、0x1C041→HS_024、0x1C042→HS_025(cmd2)、0xE904000C→…"),
    ("40001 ANTICHEAT_CMD subcmd", "反外掛通道子命令（§9.14.1 r50）", "1/2/3＋[u32 arg][u32 −1]；log-and-ignore"),
    ("8713 EVENT_FLAGS wire", "旗標批次（§9.2）", "[u16 n]{[u16 idx][u16 val]}"),
    ("32118 SOCK_ERR_REPORT wire", "socket 錯誤報告（Misc）",
     "[u16 op][u32 sent][u32 WSAerr]；32100/32101→重組 32118、32106/32107/32109→P2P 同族"),
    ("1497 HS_CERT_CHALLENGE", "握手挑戰（§1）", "[u32 already]；!=0 → T_MSG_NET_048 斷線"),
    ("1004 AUTH_LOGIN_RESULT code", "登入結果碼（§9.1）",
     "−18→T_MSG_ENTH_001＋斷線、−19→ENTH_002、其他→T_MSG_MENTOR_*"),
    ("8370 TOUR_ENTER_RESULT", "錦標賽進入結果（A.5）", "0=成功（state+96=roomID…）、失敗→錯誤彈窗"),
    ("8400 TOUR_PHASE_SWITCH", "賽程階段（A.5）", "prev==2 且 new==3→singleton+204=1；phase 1/2/… 版式"),
    ("20005 P2P_ALIVE", "P2P 活性偵測（§10.2）", "(this+39)++ % 50000 與 peer 值互換"),
    ("3007 ROOM_JOIN flags", "加入房間旗標（§9.3.0）",
     "quickFlag=0 指定房 roomKey；spectate=(layer+161==2)——r79：spectate=1 只進 sessions 不進 members（觀戰者隔離）"),
    ("15301 TOUR_READY_TOGGLE", "錦標賽準備開關（§9.3.2）", "回 6017 kind2"),
]
CH = {"T": "TCP", "P": "P2P", "O": "OBS"}
HEADER = "## 附錄 C：Opcode 全命名總表"


def desc_of(op: int) -> str:
    if op in OVR:
        return OVR[op]
    b = best.get(str(op))
    if not b:
        return ""
    t = re.sub(r"\s+", " ", b[1]).strip()
    return (t[:62] + "…") if len(t) > 64 else t


def collect_sent_ops() -> set:
    """從 server 原始碼動態收集所有發送的 opcode（斷言 ⑤）。

    呼叫形態：send(OP,…)／sendTo(target,OP,…)／broadcast(target,OP,…)／broadcast(OP,…)／
    send(cond ? A : B)；OP 亦接受 OP_* 常數（先掃同檔/他檔 `const OP_X = 1234` 宣告再解析）。
    掃 src/**/*.ts（排除 test-*.ts）。
    """
    lit_pats = [
        re.compile(r"\b(?:send|broadcast)\(\s*(\d{2,5})[,)]"),
        re.compile(r"\b(?:send|sendTo|broadcast)\(\s*(?:[^(),]|\([^()]*\))+,\s*(\d{2,5})[,)]"),
        re.compile(r"\bsend\([^()?,]*\?\s*(\d{2,5})\s*:\s*(\d{2,5})"),  # send(cond ? A : B)
    ]
    const_pat = re.compile(r"\b(OP_[A-Z_]+)\s*=\s*(\d{2,5})")
    id_pats = [
        re.compile(r"\b(?:send|broadcast)\(\s*(OP_[A-Z_]+)[,)]"),
        re.compile(r"\b(?:send|sendTo|broadcast)\(\s*(?:[^(),]|\([^()]*\))+,\s*(OP_[A-Z_]+)[,)]"),
    ]
    out: set = set()
    consts: dict = {}
    sources: list = []
    for f in (ROOT / "server/src").rglob("*.ts"):
        if f.name.startswith("test-"):
            continue
        src = f.read_text()
        sources.append(src)
        for name, val in const_pat.findall(src):
            consts[name] = int(val)
        for p in lit_pats:
            for m in p.findall(src):
                g = m if isinstance(m, tuple) else (m,)
                out |= {int(x) for x in g if x}
    for src in sources:
        for p in id_pats:
            for name in p.findall(src):
                if name in consts:
                    out.add(consts[name])
    return out


def main() -> None:
    byop = collections.defaultdict(list)
    for op, (name, ch) in CUR.items():
        byop[op].append((name, ch))
    reg = json.load(open(HERE / "opreg.json"))["rows"]
    allops = {r[0] for r in reg} - set(range(0, 8))
    # 斷言
    assert allops <= set(byop), sorted(allops - set(byop))
    assert set(handlers) <= set(byop), sorted(set(handlers) - set(byop))
    nm = collections.defaultdict(list)
    for op, (n, _c) in CUR.items():
        nm[n].append(op)
    dups = [n for n, ops in nm.items() if len(ops) > 1]
    assert dups == [], dups
    for carrier, _fam, _vals in SUBS:
        m = re.match(r"^(\d+)", carrier)
        if m:
            assert int(m.group(1)) in byop, carrier
    sent = collect_sent_ops()
    miss_sent = sent - set(byop)
    assert not miss_sent, sorted(miss_sent)

    L = []
    a = L.append
    a(f"{HEADER}（r78；r79 簡述同步）\n")
    a("> **命名層**＝本文件所有已表格化 opcode（§9/§10/§11/附錄 A/B 聯集，**692** 個 row-key；另信箱 UI 子分派 0–7 歸 C.1）＋server 實際收發 opcode 的唯一命名來源。")
    a("> 名稱慣例：`FAMILY_VERB_NOUN` 大寫蛇式；前綴＝家族（HS_/AUTH_/NET_/ROOM_/INVITE_/CHAT_/MAIL_/FRIEND_/CLUB_/GB_/TOUR_/GAME_/VS_/MG_/OBS_/P2P_/META_/UI_/SYS_）。")
    a("> **通道**：TCP＝大廳/房間/遊戲 TCP 分派器；P2P＝ENet 內層應用（§10.2/A.4，**與 TCP 同號異通道**，如 1000–1245、6701–6737）；OBS＝觀戰通道（§11）。")
    a("> 附錄 B 的送出點清單為跨通道紀錄，不作通道判準。**來源**：〔定案〕＝server 具名 handler＋§9 語義交叉核對；〔語義〕＝MD 表列語義（未實作）。簡述欄＝MD 表列原文節錄（核心 op 由 §9 專節覆寫；r79 同步 6020/6022/6046/3007/76/3002/6047）。\n")
    a("### C.1 子 opcode／旗標枚舉總表\n")
    a("| 載體 | 家族 | 值枚舉 |")
    a("|---|---|---|")
    for carrier, fam, vals in SUBS:
        a(f"| {carrier} | {fam} | {vals} |")
    a("")
    a("### C.2 全量命名總表\n")
    a("| opcode | hex | 通道 | 名稱 | 來源 | server | 簡述（MD 表列） |")
    a("|---|---|---|---|---|---|---|")
    n_rows = 0
    for op in sorted(byop):
        d = desc_of(op)
        seen = set()
        for name, ch in byop[op]:
            if name in seen:
                continue
            seen.add(name)
            tier = "定案" if op in handlers else "語義"
            srv = mods.get(op, "—")
            a(f"| {op} | 0x{op:04X} | {CH.get(ch, ch)} | **{name}** | 〔{tier}〕 | {srv} | {d} |")
            n_rows += 1
    a("")
    a("### C.3 覆蓋統計\n")
    a(f"- 表列 row-key opcode 聯集：**{len(allops)}**＋CUR 補充（server S→C builders 等，如 6110/6314/6317/76/3002/6047）＝**{len(byop)}** 個 opcode 全數命名——覆蓋率 **100%**（產生器斷言）。")
    a(f"- server 具名 handler：**97**＋router ALIVE echo＝98——全數〔定案〕命名並標註所屬模組；server 全部發送 opcode（{len(sent)} 個）亦 100% 命名。")
    a(f"- C.2 行數：**{n_rows}**；C.1 枚舉家族：**{len(SUBS)}**（r79 增補 3007 spectate 隔離註記）。")
    a("- 交叉確認（r78 產生器斷言＋r79 重生成）：①MD 聯集⊆C.2 ②97 handlers⊆C.2 ③名稱唯一 ④C.1 枚舉載體 op 皆存在於 C.2 ⑤模組歸屬由 router 組合程式導出（35 room/14 misc/24 tournament/6 auth/5 friend/8 mailbox/5 guild）⑥server 發送 opcode⊆C.2。\n")

    s = MD.read_text()
    i = s.find(HEADER)
    assert i > 0, "appendix C header not found in MD"
    MD.write_text(s[:i] + "\n".join(L) + "\n")

    # 同進程讀回驗證
    chk = MD.read_text()
    assert chk.count(HEADER) == 1
    rows = chk.split(HEADER)[1]
    for op in (76, 3002, 6047, 6046, 3007, 6020, 6022):
        assert any(l.startswith(f"| {op} | 0x") for l in rows.split("\n")), op
    print(f"OK: appendix C regenerated — {n_rows} rows / {len(byop)} ops / {len(SUBS)} families / {len(sent)} sent-ops named")


if __name__ == "__main__":
    main()
