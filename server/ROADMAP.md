# Server 2.0 路線圖（r70 起「專注寫 Server」階段的執行清單）

> 前提：wire 層已飽和定案（MD §9/§10/A.1–A.5；r51–r69 收案），**本清單全部零 wire 變更**——
> 每項只動 server 內部（db／狀態機／品質）。執行時逐項跑 `npm run smoke`＋`e2e-live.py` 守冪等。

## P0 骨架強化（不改任何封包行為）

| # | 項目 | 現況 → 目標 | 涉及 |
|---|---|---|---|
| ~~1~~ | **db 落檔** ✅ r71 | `store.ts` 全 `:memory:`、每次啟動重灌種子 → `DB_PATH`（env/CLI）開檔案 db；**僅空庫時**跑 `seedAll()`；升級時跑 schema v3 DDL | store.ts/index.ts |
| ~~2~~ | **accounts/characters/sessions 持久化** ✅ r71 | 登入只 echo cert → 1031/1003/1023 寫 accounts(cert_blob/last_ip)；sessions 表記 session_id/char_id/last_alive_at（alive.ts 踢除判定接真欄） | auth.ts/alive.ts |
| ~~3~~ | **graceful shutdown** ✅ r71（SIGTERM 實證 log） | 無 SIGTERM 處理 → stop 三 listener＋alive.stop()＋db close＋flush log | index.ts |
| ~~4~~ | **config 化** ✅ r71（--help＋DB_PATH；log 分級留 #5） | 埠與開關走 env（已有 PORT/P2P_PORT/OBSERVER_PORT/DB_PATH）→ 集中 config 物件＋`--help` | index.ts |
| ~~5~~ | **log 分級** ✅ r74 | console.log 直接輸出 → **net/log.ts**（tag 內嵌訊息慣例；info=生命週期/稽核、dbg=逐包 VERBOSE=1、warn/error 恒出；67 站全數分類路由）＋32118 err_reports 表落盤（store.recordErrReport，cap 100） | 全域 |

## P1 遊戲流完整化（wire 形狀不變、從 log/占位升級為真狀態）

| # | 項目 | 現況 → 目標 |
|---|---|---|
| ~~6~~ | **好友寫操作** ✅ r73 | 6335/6347/6349 misc log 佔位＋6314 誤置 friend.ts → **真 handler**（RE 定案 §9.9：6335 加好友/6347 黑名單/6349 刪除，[char15] 15B）＋**friend_edges(owner,peer,kind)** 落庫＋6344/6346/6348 回應＋對端在線 6340/6336 推送＋6385 重整（6300+8322+6302 禮物庫）＋6067 佔位 6302 改真禮物庫批次 |
| ~~7~~ | **信箱寫操作** ✅ r75 | 規劃猜測經 RE 訂正：真寫操作＝**6316 刪除勾選信**（button_del_choice，→6317）/6309 領禮（→5202 [0][id]）/6310 寫信（→mails 落庫＋線上收件人 6314）；6305/6727＝開信（u32 id）；6307/6729 語義不變（開信/公會邀請接受） | mailbox.ts/store.ts |
| ~~8~~ | **公會持久化** ✅ r76 | RE 訂正：6450＝**建會**（原猜測「入會申請」）→ clubs+club_members 落庫（建會者 grade1）＋6452 退會落庫（空會自刪）＋6440/6456 → myClub(owner) 真會視角＋6444 搜尋名稱帶入；**seed 展示會不可寫**（myClubId 排除 MIN(id)） | guild.ts/store.ts |
| ~~9~~ | **密語路由** ✅ r77 | RE 翻案：主通道＝**C→S 5001**（kind3 密語 [u32 3][char15 target][u32 len][asciiz text]；6330/6343/6345＝副訊號降級）→ onlineByName 精準投遞 5002 kind3 [sender][text]（離線靜默、發送者無回幀）＋kind0/2/12 廣播 kind1/2/4；misc.ts 5001 佔位退役 | lobby.ts/misc.ts |
| ~~10~~ | **房間狀態機邊界** ✅ r79 | RE 定案：6022/6046＝**空 payload**（sub_812240 a1 分流）；6020 UI 閘＝開賽鎖 room+1853 **非 ready**——ready 成員可換隊且 ready 持續＋server 鏡像目標隊人數閘（capacity/2＝客端 sub_834A00<3）；**觀戰者隔離**（3007 spectate=1 只進 sessions——名冊/ready 閘/載入閘全 members 權威，觀戰者 ops no-op、離場靜默） | rooms.ts/lobby.ts |
| ~~11~~ | **7071/7072 防作弊落地** ✅ r80 | `src/anticheat.ts`：`sub_5BA950` 逐位鏡像 packFlags＋7072 80B 驗證鏈（LEN→UNSOLICITED→DUPLICATE→HASH_DOMAIN→HASH_MISMATCH strict mirror 重算比對；`ANTICHEAT_STRICT=0` 放寬）→ 違規走 anticheat_reports 落盤（schema v5）＋**7043 [-3][name15]** 踢除（r80 翻案：byte_11B13CC!=1 即無條件踢除）＋50ms 拆線；7071 廣播 arm 全房 sessions。stats/f32 僅稽核（語義低信心）；記錄＝每角色持續（`sub_579380`）——實機對接先放寬再校準 mirror |

## P2 服務品質

| # | 項目 | 現況 → 目標 |
|---|---|---|
| ~~12~~ | **重連完整流** ✅ r81 | TCP close 分流：比賽中成員＝ghost（detach 拆 session↔房、席位/ready/loaded 保留、**比賽繼續不 76**；grace `RECONNECT_GRACE_MS` 逾時 sweep→原離場語義）＋3001/3003 入口同名 rejoin（restore bundle＝join bundle＋8304/7071 arm＋gamesync unicast）；idle/loading/觀戰者語義不變。−19 觸發點＋真 client 重連 UI 留實機錄製（§9.1 r61） |
| ~~13~~ | **P2P host 強化** ✅ r83 | `sweep(now)` peer 逾時清理（lastSeen>30s 移除；週期 timer unref＋注入時鐘測試）＋每-peer rate limit（1s 滑動窗 240/s 超額丟棄不除名）＋房間繫結校驗（bindRoom：sender 繫結 → relay 只達同 roomKey；未繫結＝全域舊行為）——零 wire 變更 |
| ~~14~~ | **觀戰上傳落庫** ✅ r84 | `ObserverHost.onReplay`：session close 且 9004 buffer 非空 → store.recordMatchResult（roomKey＝buffer 內首個 8304 內層 [u32 a]＝r66 matchKeys[0]，無 → 0；mode/scores 不可得＝0）；8499 路徑並存不變；flush 例外隔離 |
| ~~15~~ | **replay 回放器** ✅ r85＋r88 | `net/replay.ts` ReplayPlayer：store.matchResult(id) FSRE decode → 9005 序重播——**r88 FSRE v2 timed 排程**（原時間差 clamp ≤2000ms）＋fixed fallback 50ms＋loop 壓測；觸發＝啟動 env REPLAY_ROW＋REPLAY_LOOP（零 wire 發明）；e2e-replay.py 自管 server 雙 phase（上傳→落庫→重啟重播；節奏實測命中） |

## P3 實機對接準備（§15.5 作業的工具側）

| # | 項目 | 說明 |
|---|---|---|
| ~~16~~ | **`reference/fsdissect.py`** ✅ r86＋r87＋r89＋r90（P2P UDP dissect＋fsre2pcap 閉環） | pcap 切片器（LE/BE µs/ns＋VLAN/SLL）：逐向 TCP 重組→握手 10/1497/12 金鑰還原（fscodec_reference 同源）→剝殼解流→per-op 欄位 dump——**r87**：§10.2 72-op 表→layout DSL 引擎（56 op）＋1004/8499/7043 族/5555/7114/6702-05/1497 專解＋stats 直方圖；test 37 斷言 3 連綠 |
| 17 | **ENet shim 雛形** | 真 client P2P 連入模擬（0xD1 tag wire r53 定案；ENet 事件層模擬 connect/disconnect/receive） |

## 守則

- 每完成一項：`npm run smoke`（15 套）＋`e2e-live.py` 264 checks 冪等×2（VERBOSE=1 可開逐包 debug log）；動到 wire 形狀即止步回報。（r162 計數同步）
- wire/文檔以 `FREESTYLE_PACKET_PROTOCOL.md` 為唯一權威；本清單不重複 wire 定案，只連結。
