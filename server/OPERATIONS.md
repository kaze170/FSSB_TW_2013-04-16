# Freestyle MVP Server — 運維手冊（OPERATIONS）

> r116 彙編：運維知識單一來源（env/埠/訊號/DB/觀察性/測試閘門）。env 表與 `src/config.ts`
> 由 `opnames/audit_docs.py` check 8 機器同步（漂移即 FAIL）。快速理論與協定見
> `../FREESTYLE_PACKET_PROTOCOL.md`；開發面見 `README.md`。

## 1. 快速開始

```bash
cd server && npm install          # 僅 devDeps（typescript）；runtime 零依賴（node:sqlite 內建）
npm start                         # :memory: db，0.0.0.0:52200（+P2P 52201/observer 52202）
DB_PATH=/var/lib/fsb/main.db PORT=52200 npm start   # 持久化部署形態
node --experimental-strip-types src/index.ts --help # env 一覽（與 config.ts 同源）
```

需求：Node ≥ 22.5（`node:sqlite` DatabaseSync）。無 build 步驟——strip-types 直跑。

## 2. 環境變數（audit check 8 同步表）

| env | 預設 | 語義 |
|---|---|---|
| `PORT` | 52200 | 主 TCP（§13）。非法值/被佔 → **fail fast exit 1**（r112 X1-X3） |
| `P2P_PORT` | PORT+1 | P2P **UDP**（§10）。bind 碰撞 → fail fast（r112；TCP/UDP 不同命名空間，與主埠同號**不**碰撞） |
| `OBSERVER_PORT` | PORT+2 | 觀戰 TCP（§11）。碰撞 → crash（EADDRINUSE unhandled——部署前確認空閒） |
| `DB_PATH` | `''`（:memory:） | SQLite 檔案路徑。**檔案庫僅空庫灌種子**（既有庫不動；r112 C3） |
| `VERBOSE` | off | `=1`/`=true` 開逐包 debug（**strict parse** 非 truthy——`VERBOSE=junk` 即 off，r112 C5/C6） |
| `RECONNECT_GRACE_MS` | 60000 | r81 ghost 寬限（賽中斷線保留席位多久）；`0` = next-tick sweep（r114 C10 實證） |
| `ANTICHEAT_STRICT` | on（≠`'0'`） | `=0` 放寬**僅 HASH_MISMATCH**；UNSOLICITED 等零誤殺硬不變量**不受閘**（r112 C8 語義釘死） |
| `REPLAY_ROW` | 空＝不自動 | 啟動時重播 match_results 列 id 為 9005 序（r85 壓測/偵錯） |
| `REPLAY_LOOP` | off | `=1` 重播循環；停機是唯一出口 |

## 3. 行為常數（非 env；`src/config.ts`／wire RE 定案值）

`kickCloseDelayMs` 50（踢除幀後拆線寬限）·`ringCap` 100（err/anticheat ring）·`recordCap` 1000（比賽/觀戰 buffer）·
`p2pPeerTimeoutMs` 30000（P2P peer 逾時 sweep，週期 = 值/3）·`p2pRateLimitPerSec` 240＋`rateWindowMs` 1000
（r114 入 config；r117 起 TCP/P2P 共用窗寬）·**`tcpRateLimitPerSec` 2000（r117；0=off——TCP 每-conn opcode
閘 @Router.dispatch，僅丟溢不踢，UDP 對稱語義）**·`replayFrameIntervalMs` 50·`replayMaxGapMs` 2000；`alive.ts`：ALIVE 推送 12s／無 client
ALIVE 踢除 120s；`store.ts`：`MATCH_CAP` 50（match_results 保留最新、舊列連 FSRE blob 逐出，r110 實證）。
**r165 出站資源上限**：`p2pPeerCap` 512（peers Map 上限——join 在 rate 閘前，spoofed unique-source flood
防禦；超限丟新 peer、既有不受影響）＋`tcpWriteBufferCap` 1MB（慢速消費者寫緩衝上限——sock.write 無界
緩衝、超限拆線；TcpSession.slowCheck @index/observer 接線，dead 旗標早退）。
調整 = 改碼重啟（凍結設計——RE 定案值不入 env，避免漂移）。

## 4. 埠分配（權威表）

**Server 預設**：PORT 52200 / P2P(UDP) 52201 / observer 52202（+1/+2 自動位移）。

**測試腳本專用**（併行手動跑前先對照；verify.py served_block 自管不衝突）：

| 腳本 | PORT | /tmp 檔 |
|---|---|---|
| e2e-live / soak-alive / soak-alive-kick / soak-p2p（手動） | 52200（live） | — |
| bench.py | 52450 | — |
| soak-observer | 52410 | — |
| soak-ghost | 52420 | — |
| soak-concurrency | 52470 | r98.db/r98.log |
| soak-memory | 52472 | r99 |
| soak-fuzz | 52474 | r106 |
| soak-scale | 52475 | — |
| soak-endurance | 52477 | r110.db/r110.log（r153 輪檢 E1-E7 綠） |
| soak-restart | 52478 | r111.db |
| soak-config | 52510–52595 | r112-* |
| e2e-replay | 52400 | r85.db |
| soak-fuzz rate 子段（r117 自管第二台） | 52600 | r117-ratel.log |
| soak-mixed | 52610 | r119.db/r119-mixed.log |
| soak-chaos | 52630 | r123.db/r123-chaos.log |
| soak-bun | 52640 | r124.db/r124-bun.log |
| soak-frag | 52650 | r125.db/r125-frag.log |
| soak-frag:bun | 52654 | r126.db/r126-frag-bun.log |
| soak-aux | 52660 | r129.db/r129-aux.log |
| soak-aux:bun | 52664 | r130.db/r130-aux-bun.log |
| soak-longlife | 52670 | r130.db/r130-longlife.log（真時鐘 ~135s） |
| soak-longlife:bun | 52674 | r131.db/r131-longlife-bun.log |
| soak-room | 52680 | r132.db/r132-room.log |
| soak-room:bun | 52684 | r133.db/r133-room-bun.log |
| soak-ghostchurn | 52690 | r134.db/r134-ghostchurn.log（grace 3000ms） |
| soak-ghostchurn:bun | 52694 | r135.db/r135-ghostchurn-bun.log |
| soak-match | 52700 | r136.db/r136-match.log（50 並發比賽） |
| soak-match:bun | 52704 | r137.db/r137-match-bun.log |
| soak-auth | 52710 | r138.db/r138-auth.log（握手/payload/dup-kick 邊界） |
| soak-auth:bun | 52714 | r139.db/r139-auth-bun.log |
| soak-p2pobs | 52720 | r140.db/r140-p2pobs.log（P2P/observer 邊界） |
| soak-p2pobs:bun | 52724 | r141.db/r141-p2pobs-bun.log |
| soak-social | 52730 | r142.db/r142-social.log（friend/guild/mail 持久化） |
| soak-social:bun | 52734 | r143.db/r143-social-bun.log |
| soak-replay | 52740 | r144.db/r144-replay.log（REPLAY_ROW e2e） |
| soak-replay:bun | 52744 | r145.db/r145-replay-bun.log |
| soak-hsweep | 52750 | r146.db/r146-hsweep.log（16 handler 首測掃描） |
| soak-hsweep:bun | 52754 | r147.db/r147-hsweep-bun.log |
| soak-chat | 52760 | r148.db/r148-chat.log（chat 邊界＋負載互播） |
| soak-chat:bun | 52764 | r149.db/r149-chat-bun.log |
| soak-tournament | 52770 | r150.db/r150-tour.log（tournament 25-op 狀態機） |
| soak-tournament:bun | 52774 | r151.db/r151-tour-bun.log |
| soak-promote | 52780 | r152.db/r152-promote.log（offline-only 14 op 升級） |
| soak-promote:bun | 52784 | r153.db/r153-promote-bun.log |
| soak-lobbycast | 52790 | r154.db/r154-cast.log（3002 廣播風暴完整性） |
| soak-lobbycast:bun | 52794 | r155.db/r155-cast-bun.log |
| soak-p2p-deep | 52586（r114 挪位避 C9） | r113 |

/tmp 檔案命名 = 當輪 r 號（歷史檔名保留原輪號）。

## 5. 訊號與生命週期

- **SIGTERM/SIGINT → graceful shutdown**（r71/r111/r114）：alive 停推 → server/observer listener close →
  p2p stop → **逐 live session `closeSession` 落庫** → store.close → `exit(0)`。重入守衛（r114）——
  雙訊號安全。保證：**零 stale state='online' rows**（`soak-restart.py` 三輪 SIGTERM 實證，含 held session）。
- **部署 runbook**：`kill -TERM <pid>` → 等 exit 0 → 換 code → start。`kill -9`（crash 等價）＝跳過收尾——
  sessions 殘留 online 行，**下次啟動 boot sweep 自動標 closed**（r118），資料（accounts/mails/match blob）不受影響。
- **備份**：`DB_PATH` 檔案庫 = 停機後複製（MVP 無 WAL/backup API）。`:memory:` 無法備份——要持久必設 DB_PATH。
- 每輪 verify 的 `soak-restart` 段即關機路徑回歸閘。

## 6. 資料庫

- schema v6、19 表（`db/schema.sql`＝唯一 DDL 源＋store 內 v4/v5/v6 `CREATE TABLE IF NOT EXISTS` 升級鏡像：friend_edges/err_reports/anticheat_reports/tournament_teams——audit check 9 守衛兩側同步；r176 註記）。
- 種子（`src/state/seed.ts` 單一來源，r82）：空庫灌入（seed 帳號/角色/好友/公會 42/頻道/事件旗標等）；**既有檔案庫零寫入**。
- **單進程假設（r121 記錄）**：一個 DB 檔案同時僅供**一個** server 進程使用——誤啟第二進程會被 boot sweep（r118）把第一進程的活躍 session 行標 closed（SQLite 檔案鎖 MVP 未實作）。部署以進程管理器確保單例。
- **framer 讀塊切分（r131 真 bug #9）**：`TcpFramer.feed` 對單次 socket 讀取切 16KB 塊逐塊 drain——負載下 kernel backlog 使單次讀取可 >ring 32KB，修前直接 `ring full → destroy`（160KB pipeline blast 實證 ConnectionReset；verify 重載暫態即此 bug）。合法 pipeline 不得因讀塊大小被拆；單帧 > ring 仍 destroy（soak-frag R1 釘）。
- **busy_timeout 3s**（r124）：SQLITE_BUSY 標準解——任何外部 reader（備份/監控）與 server 寫入瞬時競爭時等待而非丟失寫入（chaos 輪實證 match_results INSERT 可撞 BUSY 靜默失落）。
- 容量政策：mails id=1..255 最小空位（滿盒 -1）；clubs id 線性探測 43..3999（r114 修 PK 碰撞）；match_results 保留最新 50。
- sessions 表 = 斷線回溯（close 時 `state='closed'`）；稽核式樣：`SELECT COUNT(*) FROM sessions WHERE state!='closed'` 應為 0。**r166：保留最新 500 列**（SESSIONS_CAP——insertSession 後淘汰最舊非 online 列；online 列永不淘汰＝alive-kick 依賴；accounts 表＝憑證 upsert keyed by name＝accepted growth）。

## 7. 觀察性

- 預設（quiet）：lifecycle/audit——`[server]`、`[store]`、`[alive]`、`[auth]`、`[rejoin]`、match/store 摘要。
- `VERBOSE=1` 增：`[session ip:port]` 逐包、`[router]` dispatch/no-handler、`[p2p]` datagram 契約行
  （peer join／rate limited／6702-6705 狀態機——`soak-p2p-deep.py` 即以此為斷言面）、`[anticheat]` 違規。
- 錯誤面：32118 錯誤回報 → `err_reports`（ring 100 鏡像）；7072 違規 → `anticheat_reports`（ring 100）＋
  7043 踢除。**踢除語義**：LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN 為零誤殺硬不變量（strict=0 仍踢）；
  HASH_MISMATCH 僅 strict 模式（r80/r112）。

## 8. 測試閘門（部署前/後建議）

| 閘 | 命令 | 耗時 | 覆蓋 |
|---|---|---|---|
| 單元+煙囪 | `npm run smoke` | ~11s | 15 項 npm-run（store/handlers/p2p/observer/replay…） |
| soak 四十五場次（30 支＋frag/aux/longlife/room/ghostchurn/match/auth/p2pobs/social/replay/hsweep/chat/tournament/promote/lobbycast bun 變體） | `npm run soak` | ~35min | 前段 alive/kick/p2p 需 live server 52200；段 4 起自管 |
| bench | `npm run bench` | ~1min | 吞吐四段＋2b tour/chat RTT（r151）；**`--check` = 回歸閘**（r122＋r151：login p50≤200ms／echo p50≤5ms 且 ≥500/s／db ≥50/s／tour p50≤5ms／chat p50≤5ms——歷史實測 ×2.5-4x，verify 內啟用） |
| 耐久 | `npm run soak:endurance` | 10min | 600s 背靠背（時間維度；standalone 不入 verify）——**最後輪檢 r153：E1-E7 全綠 101 cycles·RSS +0.9MB·db 156KB** |
| 一鍵總閘 | `npm run verify` | ~37min | 58 階段全電池（served_block 自動起停 server；fsdissect＋codec-selftest（r169 Python 參照自檢入電池）；bench/bun/fuzz/restart/config/chaos/frag/aux/longlife/room/ghostchurn/match/auth/p2pobs/social/replay/hsweep/chat/tournament/promote/lobbycast 段 retries=1——r163 補 bench：r122 起即 retries=1）。**執行環境慣例＝bash 直跑/nohup**（r136 實錄：特定代跑環境下 smoke 觀戰清理斷言假陽——`npm run smoke` 直跑與 bash 內 verify 全綠） |

暫態對策（內建）：`wait_port` 15-45s 依段別（早期自管段 15s——**r180 起 soak-ghost spawn 45s、r181 起 soak-observer 主+觀察兩埠 45s**（r179b 冷啟暫態教訓——wait_port 早返回＝常態零成本）／config 25s／restart/fuzz/bench/chaos/bun/frag 45s——r121/r122 對齊；r128 盤點勘誤；**r184 起 soak-frag login handshake 20s＋read_login 10s**——D3 160KB blast 後 server echo 積壓 churn 期新 login 需餘裕，逾時僅慢時生效）／spawn 前 free_wait 埠探測（r114——**r184 訂正＋r185 全域統一：探測 bind 不得設 REUSEADDR**——須與 node 真 bind 同約束，否則 TIME_WAIT 期探測誤報 free；26 支 soak 腳本 free_wait 全數訂正＋timeout 75s 蓋滿 60s 窗
node 無 REUSEADDR 會 EADDRINUSE crash）／verify retries=1。單段 FAIL 先重跑該段再追因。

## 9. 疑難排解

| 症狀 | 原因 | 對策 |
|---|---|---|
| 啟動即 `EADDRINUSE` crash | 前進程遲釋/仍活著 | 確認無殘留進程；等數秒重試（TIME_WAIT）；或換 PORT |
| `[p2p] bind failed ... exit(1)` | P2P_PORT 被佔 | 釋放或指定別埠（r112 fail fast＝正常防線） |
| sessions 有 state='online' 殘留 | graceful 路徑不應發生（r111）；crash（SIGKILL）後必有殘留＝語義 | crash 殘留由**下次啟動 boot sweep 自動清**（r118）；graceful 後仍殘留＝回歸，查 close hook/shutdown |
| 6450 建會無回應 | 不應發生（r114 修 PK 探測） | 若重現＝回歸；router catch 吞錯誤會只留 dbg |
| client 賽中斷線後席位消失太快 | grace 太短 | 調 `RECONNECT_GRACE_MS`（0 = 立即 sweep） |
| 大量 7043 踢除 | anticheat 硬不變量 | 查 `anticheat_reports` 表＋`[anticheat]` log 的 kind |
| 正常操作部分無回應 | TCP 速率閘（2000/s/conn）丟溢 | 查 VERBOSE `[router] rate limited`；調 `tcpRateLimitPerSec`（0=off） |
| 6077 點數恆為 100000/50000 | view 層 placeholder（wire 欄位已 RE 定案） | 真帳戶點數落地時改讀 store（r121 記錄決策，非 bug） |
| 同帳二登互踢 | 設計（1004 kick 2） | 正常行為（r61 重連族註冊表） |
