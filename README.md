# FreeStyleU DEVM（TW 2013-04-16）逆向＋MVP server

本 repo 兩件事：

1. **`FREESTYLE_PACKET_PROTOCOL.md`** — 客戶端網路協定完整逆向文檔（Hex-Rays＋Capstone 交叉驗證；
   wire 定案／流程細節／分派器對照／殘餘清單 §15）。
2. **`server/`** — 依該文檔實作的 zero-dependency TypeScript MVP server（`node:net`＋`node:sqlite`），
   已可讓原版 client 走完登入→大廳→房間→比賽→觀戰→P2P 的完整 wire 流。

## 目錄

| 路徑 | 內容 |
|---|---|
| `FreeStyleU_DEVM.exe` / `.exe.c` | 逆向本體：原始 PE＋Hex-Rays 反編譯輸出（1,898,268 行） |
| `FREESTYLE_PACKET_PROTOCOL.md` | 協定文檔（開頭有「閱讀路線」；§15＝唯一殘餘清單） |
| `server/README.md` | server 布局／測試／現況（**先讀這個再動 server**） |
| `server/OPERATIONS.md` | 運維手冊：env/埠分配/訊號與生命週期/DB/觀察性/測試閘門/排解（r116） |
| `server/src/` | MVP server 本體（handlers／codec／net／state） |
| `server/db/schema.sql` | SQLite schema v3（`state/store.ts` 建表＋灌種子＋查詢） |
| `reference/fscodec_reference.py` | wire 協定的 Python 參考實作（跨語言驗證用） |

## 快速開始

```bash
cd server
npm start                    # Node 22（tsx）：三 listener TCP 52200 ＋ P2P UDP 52201 ＋ 觀戰 TCP 52202
npm run start:bun            # 或 Bun 1.4.5（同代碼零改動；藍圖 TS 7.1 + Bun 1.4.5 已實證）
npm run smoke                # 15 套 offline suites（selftest/integration/各族 unit tests）
python3 e2e-live.py          # live E2E 195 checks（需 server 已啟動；冪等可重跑）
```

原版 client 連入：host 指向本機 52200 即可走完 entry bundle；P2P/觀戰埠由 server 自動配置（主埠＋1/＋2）。

## 現況（r172）

- **wire 定案**：四大分派器 payload 級全量——遊戲 87 組（A.1.1）、P2P 72 op（A.4，u32v＝u32）、
  房間 ~60（A.2）、大廳 62（A.3 cmp 樹）＋登入層 7；MVP server 發送的 35 個 S→C opcode 全數有
  客端分派器對照，C→S router 註冊 98（r75 import 程式計數：97 具名 key＝room 34/misc 15/tournament 24/auth 6/guild 5/mailbox 8/friend 5＋ALIVE echo；plain 握手 10/12 在 TcpSession 內部）。殘餘語義僅剩 §15.1 低信心清單（均已證實無害或需實機值）。
- **server**：zero-dependency TypeScript（node:net＋node:sqlite）；db schema v3＋store 演練走通
  （r104 總盤點：修 insertMail 滿盒 P0 崩潰向量＋router dispatch 守衛——mail id＝1..255 最小空位；
  r105：P2P host 同語義健壯性——UDP error handler＋datagram try/catch，滿盒回歸釘入 soak-memory M2；
  r106：fuzz-lite——92 handler ×4 畸形 payload＋垃圾加密幀全存活，賽後比賽流無損）
  （seed＝種子載入器）；比賽結束落 match_results（FSRE 容器）；重連族（同帶二登 kick 1004 −18）；
  ALIVE echo＋12s 推送＋120s 踢除（真時鐘 soak 驗證 131s/124s EOF）；防作弊落地
  （r80：7071 挑戰 arm → 7072 80B 驗證鏈 LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN/HASH_MISMATCH
  strict mirror 重算比對 → anticheat_reports 落盤 schema v5＋7043 [-3][name] 踢除＋拆線）；
  重連完整流（r81：比賽中斷線＝ghost 席位保留比賽繼續＋3001 同名 rejoin restore bundle；
  grace 逾時 sweep）；r82 整理輪（行為不變）：config 集中（src/config.ts env getter＋行為常數
  命名，零散落硬編碼）＋handlers 分層（lobby 690→412 行；roomView view/bundle 層＋rejoin
  重連流拆出，單向依賴無循環）；P2P host 強化（r83：peer 逾時 sweep 30s＋每-peer rate limit
  240/s＋房間繫結 relay 校驗——零 wire 變更）；觀戰上傳落庫（r84：9004 buffer →
  match_results，roomKey 由 8304 抽取；8499 路徑並存）；replay 回放器（r85：store.matchResult
  FSRE decode → 9005 序重播，REPLAY_ROW/REPLAY_LOOP 啟動觸發；e2e-replay 上傳→落庫→重啟重播
  全鏈）；錄包分析工具（r86：reference/fsdissect.py——pcap 切片＋握手金鑰還原＋per-op 欄位
  dump；**ROADMAP 16 項全收案**；r87 解碼擴充——§10.2 72-op 表 DSL 引擎＋1004/8499/7043
  族等專解＋stats 直方圖）；FSRE v2（r88：replay blob 逐幀 time——timed 重播尊重原始節奏
  clamp ≤2000ms，v1 向後相容）；fsdissect P2P UDP dissect（r89：§10 [0xD1][inner]
  datagram 解剖＋20005 ALIVE 雙向欄位＋tag 契約＋peers 統計，CLI --p2p）；fsre2pcap（r90：
  FSRE blob → 合成 pcap，fsdissect 閉環互證——落庫重播與 wire 捕獲等價）。
- **測試板**：15 套 offline suites＋codec selftest＋live E2E 264 checks（冪等×2）＋e2e-replay
  全鏈 E2E＋四十五場次 soak（`npm run soak`；r98 併發正確性／r99+r105 churn＋滿盒／r106 fuzz-lite
  ／r109 容量 500 並發持連／r110 耐久 600s——cap 逐出 50/101＋零慢洩漏，
  `npm run soak:endurance` standalone／r111 重啟韌性——SIGTERM 零 stale online／r112 config 矩陣——
  13 實例＋anticheat 硬不變量釘死＋bind 碰撞 fail-fast／r113 P2P deep soak——
  relay fan-out byte-exact＋football 狀態機 log 契約＋真 30s sweep／r114 盤點——
  club 回繞 PK 碰撞＋shutdown 重入修復＋埠表／r115 型別債收斂——
  ~35 處 as any 歸零／r116 運維手冊——OPERATIONS.md 單一來源（env/埠/訊號/DB/排解）／
  r117 TCP 速率閘——2000/s/conn 僅丟溢不踢（UDP 對稱語義）／
  r118 crash recovery——boot sweep 清殘留＋SIGKILL round／
  r119 混合負載——五執行緒並行 soak＋跨域斷言／
  r120 收官盤點——七批掃描／r121 再盤點——
  盤點自勘誤＋shutdown 可觀測＋playerSeq 兌現／r122 效能閘——
  bench --check 回歸防線／r123 chaos——
  負載下 crash＋恢復完整性／r124 bun＋busy_timeout——
  第二運行時 soak＋SQLITE_BUSY 靜默失落修復／r125 frag——TCP 位元組時序 torture
  （逐位元組／分塊／coalesced／pipelined／dup-login race／ring 邊界／半帧中 SIGTERM——行為釘死輪）／
  r126 frag:bun——同電池第二運行時＋dup-login 恰一 loser 不變量定案（bun 同 poll 週期派發序自由度）／
  r127 socket 遽拆——RST→close 清理鏈實證（sessions row 落 closed）＋幀中斷線／churn ×50 行為釘死）／
  r128 再盤點——九批次掃描（計數三方/埠表雙向/硬編碼/as-any 基線/MD 結構）＋OPERATIONS §8 三處陳舊修復）／
  r129 輔助通道暴力——observer TCP 運拆（RST→close→flush 落庫實證）＋P2P UDP 畸形 datagram 電池＋churn ×60）／
  r130 長生命週期——跨 sweep 流量交錯＋timeout 前救援釘（116s 靜默逃生）＋壽命中途 RST 不波及）／
  r131 房間生命週期——churn ×20 roomKey 不重用＋host 交接 4006＋kick 5503＋滿員 null 靜默＋
  **真 bug #9 修復**——framer ring 讀塊溢位（負載 64KB 讀塊→合法 pipeline 遭拆；feed 切塊＋D3 blast 釘）／
  r132 再盤點——十批次（計數四方/埠碰撞矩陣/frame.ts 深查/wire offset 十項零 drift）＋時長宣稱實測回填 ×5 處）／
  r133 ghost-churn——grace 窗 churn ×3／雙 ghost 交錯／第三人 playing join 拒／逾時 sweep 後同名正常入場）／
  r134 比賽併發——50 房×2P 全流同時推進＋recordMatchResult 真實並發（busy_timeout 實戰）＋cap 50 恰滿／
  r135 auth 邊界——握手閘三態 destroy＋payload 截斷/空名/垃圾名＋dup-kick cascade ×5＋50 名 burst／
  r137 P2P/observer 邊界——datagram 註冊閘／垃圾洪生存／recordCap shift 驅逐（room_id 0 對照 888）／
  r139 social 持久化——friend/guild/mail 跨重啟＋在線推送（6340/6314/6336）＋黑名單 kind 1→4→1／
  r140 replay e2e——REPLAY_ROW 真庫（FSRE v2→restart→9005 序：loop 回繞×3／timed suffix 捕捉／missing skip）／
  r142 handler sweep——16 個三層全零 handler 首測（13 log-only 靜默＋4005/8371/9102 變體語義）／
  r143 chat 邊界——textLen 謊報 payload-bound 空廣播／未知 kind fallback／5 人×10 輪互播 50 組全對／whisper ×50 無失落／
  r144 tournament——25-op 狀態機 live wire（teams/selectedKey 模組級共享·建隊 key=max+1·同名不重建·dedup·跨 session 可見）／
  r145 盤點 IV——三層全零 op 歸零（16→0）＋鏈實測 1899s 訂正 ~32min·verify ~34min／
  r146 offline-only 升級——14 op 補上 wire 實測（91 op 全數 ≥1 層·log-only 27 op 全數釘死；r147 勘誤「≥2」→17 op 單層 soak）／
  r148 三項修復——tournament_teams 落 db v6＋seed 集中化·17 單層 op 升二層（**91 op 全 ≥2**）·8370 非 0 路徑演練／
  r149 舊庫相容——legacy db boot 崩潰實證＋自癒閘（teams 空表補種）＋K18 wire e2e／
  r150 盤點 VI——兩輪 src 變更回歸總檔（91 op ≥2 程式化背書成立·v6 雙保險一致·零缺失）／
  r151 bench 2b tour/chat RTT（PERF GATE 6 閘）／r152 廣播風暴——3002 事件型 per-member 完整性（55/310/55 幀精確對帳·room/lobby 雙通道語義）／
  r153 endurance 輪檢——10min gate E1-E7 全綠（101 cycles·RSS +0.9MB·零洩漏零漂移）／
  r154 盤點 VII——鏈 est 算術對帳訂正 ~34min（增量 160s·r132 熱點第三度）＋零功能缺失／
  r155 房內對帳——15301 ready 風暴＝6017 kind2 廣播（反轉發現）＋join/leave in-room per-member 幀（每事件 10 房條目）／
  r156 信箱族深挖——6302 owner-scope 洩漏防禦（6067/6385→mailsFor 對齊 r75）＋6316 flag 首筆釘死＋6310 四邊界（len 謊報截斷/short ignored/to='' 廣播/offline 持久鏈）＋kind=6 註解修×3／
  r157 盤點 VIII——98 op ≥2 層程式化背書＋§14 rows 集合重驗＋r156 src 變更面零殘餘＋第七次沙盒重置恢復（r155 程序重放）／
  r158 公會族深挖——6450 reject 邊界（空名/短<17B 零回幀）＋同名雙建 id 相鄰（無 UNIQUE）＋多重會籍矩陣（latest-wins/舊會浮出/逐一退會連會刪）＋無會籍 6452 仍回 6457——零修復＝邊界釘死輪／
  r159 三維盤點——硬編碼歸一（MVP_ACCOUNT/WALLET seed 集中——auth/roomView 內联點數雙處）＋疑慮 14 處全文件化背書＋§13.4 未做三行過期訂正（6022/4003/5503/6336 族已實作；builder-only 群釐清）＋§15.3 229→251 對帳／
  r160 三軌接線——9171/9177 比賽內字典接線（三開賽路徑＋rejoin；空示範 N=0/A=0/B=0）→playing bundle 13 幀＋5001 server 0x400 clamp（r77 RE 上限 mirror）＋kind12 隊伍 pin＋GameEND 四變體 codec 直送演練（8107/201 無觸發源 RE 零發明）＋+2 幀漣漪全板同步（soak 群 10 檔三形態期望式——verify 57 ALL GREEN 2330.5s=38.8min 零 retries）／
  r161 第十度盤點＋guild 深挖——18 builder-only op 全分類＋9111/9132 builder NEW（91+4N CharacterInfo／38B＋37B NPCMove）＋18 op wire 演練（test-room/test-guild）＋6444 搜尋過濾 NEW＋6440 加 6443（r76 RE 清單頁對齊）＋§15.2 #1 商城空窗翻案（清單＝client 本地 ItemShop.txt）＋e2e 259 checks＋verify 57 ALL GREEN 2275.1s=37.9min 零 retries（第 8 次沙盒重置零損失恢復）／
  r162 LIKE 逸出修正＋營運對帳——clubSearch filter ESCAPE（原廠字面子串比對 RE 對齊）＋e2e 264 checks＋bench 6 閘全過＋ROADMAP 守則訂正＋覆蓋重掃零單層＋verify 57 ALL GREEN 2270.4s=37.8min 零 retries／
  r163 第十一度盤點＋u8 上限防護——變長清單 builder 計數欄掃描（6300/6773/8322/8367 u32 安全）→6443 真溢出面（clubs 無界）＋6441/6301/6302 防禦 slice(0,255)＋260 會/260 信實測 n=255＋計數三重核清（57 階段✓·OPERATIONS 補 bench·opreg 887 口徑對帳）＋verify 57 ALL GREEN 2379.6s=39.7min 零 retries／
  r164 第十二度盤點＋遏制面稽核——三入站面（TCP r104/P2P r105/Observer case 守衛＋innerDecompose total）例外遏制全綠＋5001 kind12 clamp 覆蓋核清＋增量掃描零魔數＋第 9 次沙盒重置零損失恢復（內容標記驗證法）／
  r165 第十三度盤點＋出站資源上限——TCP slow-consumer（tcpWriteBufferCap 1MB＋TcpSession slowCheck＋dead 早退）＋P2P peers cap 512（join 前置 rate 閘外）＋test-room/test-p2p 單元＋verify 57 ALL GREEN 2331.7s=38.9min 零 retries／
  r166 第十四度盤點＋DB 無界成長面——sessions 唯一真無界（每 login 一列）→SESSIONS_CAP 500＋pruneSessions（online 永不淘汰）＋accounts accepted growth 文檔化＋test-store r166 段＋第 10 次沙盒重置零損失（MD 回捲 checkout＋四處編輯重放）＋verify 57 ALL GREEN 2347.1s=39.1min 零 retries／
  r167 第十五度盤點＋未知面＋整理——MD 未知 marker 21 處全數帳內（零孤兒）＋auth._internals 死代碼移除＋MD rows 1..213 完整＋coverage 零單層＋第 11 次沙盒重置零損失（僅一行 WIP 重做）＋verify 57 ALL GREEN 2273.9s=37.9min 零 retries（終審電池）／
  r168 第十六度盤點——§15.1 #8 封案（§3.1 codec 84 列逐列核銷：功能列 22 全數 coder.ts 實作、59 常數列 client 內部零角色）＋src 全量魔數再掃零未歸檔（row 185 再認證）＋零 src 變更＋verify 57 ALL GREEN 2291.7s=38.2min 零 retries＋第 12 次沙盒重置零損失（r168 文檔 patch 收割重放）／
  r169 第十七度盤點——電池覆蓋完整性：codec_selftest.py（Python 參照自檢）不入電池＝真間隙→接入 verify codec-selftest 階段（58 階段）＋audit 2b 語義 bug 修復（mid-round audit 有效）＋豁免對帳零未接線資產＋verify 58 ALL GREEN 2271.6s=37.9min 零 retries／
  r170 第十八度盤點——UDP/P2P 專軸：72 op 對帳唯一漏網 1300 補列 relay＋1245 接線 shotTimer=0＋sweep 清理 peerRooms＋test-p2p §10 四探針＋oversized 容量閘由構造封閉＋host lifetime/room-binding deviation 文檔化＋第 13 次沙盒重置零損失＋verify 58 ALL GREEN 2345.2s=39.1min 零 retries／
  r171 第十九度盤點——觀戰/回放通道專軸：observerConnCap=512（無 ALIVE 驅逐＝唯一生命週期閘）＋9004 邊界精確化（>=10）＋test-observer §7＋對帳全綠（9001 無 server 發送點）＋verify 58 ALL GREEN 2273.1s=37.9min 零 retries／
  r172 第二十度盤點——啟動/關閉生命週期面：主 listener＋observer fail-fast（r112 同語義）＝三 listener 對齊＋soak-config X4＋shutdown 補 replayer.stop＋第 14 次沙盒重置零損失＋verify 58 ALL GREEN 2327.0s=38.8min 零 retries）＋效能基準 bench（r97 `bench.py`＋r151 2b tour/chat RTT 段——PERF GATE 6 閘，`npm run bench`）＋文檔稽核（r100/r116
  `server/opnames/audit_docs.py` 8 檢查：TOC/附錄 C 冪等/鏈↔磁碟/狀態三頭/OPERATIONS env 同步）
  ＋**一鍵總閘 `npm run verify`**（r101 起；r152 起；r169 增 codec-selftest：58 階段全電池——bootstrap 環境自癒＋typecheck＋smoke
  node/bun＋audit＋bench＋replay node/bun＋fsdissect 53 斷言＋自管 soak x42＋live node/bun ×2＋alive/p2p/kick；
  暫態段 retries=1；VERIFY ALL GREEN）
  ＋TOC 15/15 程式驗證。
- **殘餘工作**：全部在 MD **§15.5** 實機錄包作業清單＋**§15.6** 逐項執行劇本（r107：採集總表
  四場次＋每項 fsdissect 命令/收案判準/回折位置——六項：P2P 欄位語義、RakNet 0x0A、ENet 週期、
  低信心欄位群、真 db 值、db 整合檢核）。
- **Server 2.0 進度**：r71 完成 ROADMAP **P0-1～4**（DB_PATH 檔案 db＋登入持久化 accounts/
  characters/sessions＋graceful shutdown＋--help）；r72 Bun 1.4.5＋TS 7.1 strict 落地；
  r73 完成 **P1-6 好友寫操作**（6335/6347/6349/6385 真 handler＋friend_edges 落庫＋對端推送）；
  r74 整理輪完成 **P0-5 log 分級**（net/log.ts：VERBOSE=1 開逐包 debug＋32118 err_reports 落盤）
  與全域去重（codec/wire.ts＋test-support.ts）——**P0 全數收案**；r75 完成 **P1-7 信箱寫操作**
  （6316 刪除→6317／6309 領禮→5202／6310 寫信→線上收件人 6314；mails.recipient/claimed 落庫）；
  剩 P1-8～11、P2–P3（見 `server/ROADMAP.md`）。

## 沙盒邊界

真 client 的 ENet shim、真 db 資料、低信心欄位語義需實機錄包——作業清單見文檔 **§15.5**。
