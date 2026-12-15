# FreeStyle DEVM — MVP server

FreeStyle TW（2013-04-16 DEVM build）逆向再實作：lobby／房間／比賽／好友／信箱／公會／
小遊戲問答／P2P UDP／觀戰 TCP／錦標賽族的零依賴 MVP server。

- **協定權威文檔**：[`../FREESTYLE_PACKET_PROTOCOL.md`](../FREESTYLE_PACKET_PROTOCOL.md)
  （wire §1–§6、分派器 §7–§9、P2P §10、觀戰 §11、缺口總表 §15、附錄 A）
- **Python 參考 codec**：`../reference/fscodec_reference.py`（live E2E 亦使用）
- Node ≥ 22.6（原生 `--experimental-strip-types`）；零 runtime 依賴。

## 快速開始

```bash
npm start          # 主 TCP 52200（PORT env）＋ P2P UDP 52201（+1）＋ 觀戰 TCP 52202（+2）
```

## 佈局

```
server/
  selftest.ts               codec 移植自檢（對照 reference/codec_selftest.py）
  test-login.ts             登入 builder 測試
  src/
    codec/coder.ts          Endpoint/DirState/headA/headB/crypt — §3 忠實移植
    codec/frame.ts          RingBuffer(0x8000)＋TcpFramer（8B header、peekLen 驅動）
    codec/inner.ts          CPacketComposer/Decomposer 5-byte 內層格式（§6）
    transport/tcpSession.ts PLAIN → SENT_HELLO(1497) → ENCRYPTED 狀態機（§4）
    config.ts               集中 config（r82：env 單一來源 getter＋行為常數命名——零散落硬編碼）
    handlers/               router.ts＋各族 handler：auth/login/lobby(房間)/friend/mailbox/
                            guild/misc/tournament/minigame/event/gamesync（builder room.ts）；
                            roomView.ts（join/refresh/leave 廣播＋entry bundle 層，r82 拆出）＋
                            rejoin.ts（r81 ghost/rejoin 流，r82 拆出）
    state/rooms.ts          房間/比賽狀態機（broadcast 在 playing 時 tap onMatchFrame）
    state/seed.ts           假資料群常數（種子載入器；型別定義）
    state/store.ts          node:sqlite 薄 repository（schema v3＋v4→灌種子→handlers 讀寫真表）
    net/log.ts              log 分級（P0-5：info 生命週期/稽核＋dbg 逐包 VERBOSE=1＋warn/error）
    net/alive.ts            ALIVE 20000（echo＋12s 推送；契約見 MD §5.2 r54 定案）
    net/p2p.ts              P2P UDP host（§10：20005＋忠實 relay/translate＋足球權威）
    net/observer.ts         觀戰 TCP host（§11：9000 族＋比賽 9005 鏡像＋9004 上傳 buffer
                            ——r84 close 落庫 hook）
    net/replay.ts           replay 回放器（r85 P2-15＋r88：FSRE v2 decode → 9005 序重播——
                            timed/fixed 排程＋loop 壓測）
    index.ts                node:net 接線（三 listener）
    integration.ts          in-memory client ↔ TcpSession 全握手/邊界/並發測試
  test-support.ts           offline suite 共用骨架（makeClient/login/assert/finish；r74 集中）
  e2e-live.py               跨語言 live E2E（python 參考 codec，264 checks）
  e2e-replay.py             replay 全鏈 live E2E（自管 server 雙 phase：9004 上傳→檔案 db→
                            重啟 REPLAY_ROW →9005 timed 重播；r85/r88）
  db/schema.sql             SQLite schema v3＋v4 friend_edges（r73，由 state/store.ts 建表＋灌種子＋查詢）
```

## 測試（15 套 offline＋codec selftest；`npm run smoke:bun`＝Bun 全套）

```bash
npm run selftest        # 6000 筆交錯加密 round-trip＋tag 破壞檢查
npm run integration     # 全握手＋ALIVE＋32118＋tag mismatch destroy＋7.5/7.6/7.7 邊界/並發
npm run test-login      # 1004/3408 builder
npm run test-room       # 大廳/房間/比賽流：builder 長度＋雙 client in-memory 流＋onMatchEnd hook
npm run test-store      # r63/r64 store：seed 形狀鏡像＋match_results FSRE 容器 roundtrip＋cap
npm run test-friend     # 好友族 6300/6302/6314/6331/6340/8322＋6067 流
npm run test-mailbox    # 信箱族 6741/6306/6308/6315＋6316/6307 流
npm run test-guild      # 公會族 6441/6443/6446/6451/6457/6009＋6440/6450/6452 流
npm run test-pairing    # 8713/5203 entry＋8005→8006 quick/target/-21 流
npm run test-event      # 事件彈窗 6901/8306/8309＋字典 9171/9177＋4014/6013
npm run test-misc       # r43 misc C→S log handlers（5001 club 斜線指令等）
npm run test-tournament # r52 錦標賽族：A.5 builders＋24 C→S demo 鏈
npm run test-p2p        # P2P UDP host：20005＋relay/translate＋tag 契約（r53）
npm run test-observer   # r51 觀戰：握手＋9000→9008＋9005 鏡像＋9004（r84 §6 上傳落庫 hook）
npm run test-replay     # r85/r88 回放器：FSRE decode→9005 序（timed/fixed＋loop＋stop）
```

## Live E2E

```bash
npm start &                      # 先起 server
python3 e2e-live.py              # 264 checks；連跑冪等（再跑一次應 0 FAIL）
PORT=52203 bun src/index.ts &    # r102: bun 運行時同電池——PORT=52203 python3 e2e-live.py（264 冪等×2 實證）
python3 e2e-replay.py            # replay 全鏈 E2E（自管 server；連跑冪等；SERVER_RUNTIME=bun 同電池 r103）
python3 soak-alive.py            # ALIVE 真時鐘 soak（~45s；週期 20000 間隔 12s±1.5s＋存活確認）
python3 soak-p2p.py              # P2P UDP 真時鐘 soak（~35s；r83 rate limit/sweep——flood 239≤240/s＋window 重置＋30s sweep＋TCP 健康）
python3 soak-observer.py         # 觀戰 flood soak（~15s；自管 server——9004×1200 上傳→cap 1000 shift→close flush→file DB/parse_fsre 實證）
python3 soak-ghost.py            # ghost grace soak（~20s；自管 server RECONNECT_GRACE_MS=3000——grace 內 rejoin restore＋grace 後 sweep [76,6017,3002]）
python3 soak-concurrency.py      # 併發正確性 soak（~30s；自管 server——16 並發 login／環形互寄 cross-talk 隔離／4 並行房間比賽流＋isolation）
python3 soak-memory.py           # 資源 churn＋邊界 soak（~60s；自管 server——360 login churn／mail 滿盒 255＋溢位拒收＋hole reuse（r104 P0 永久回歸）／50 房 dissolve——RSS bounded＋sessions 全 closed）
python3 soak-fuzz.py             # fuzz-lite 邊界 soak（~12s；自管 server——92 handler ×4 畸形 payload＋垃圾加密幀——server 存活＋賽後全比賽流無損；op 清單 import 自附錄 C 產生器零漂移）
python3 soak-config.py           # config 矩陣煙囪（r114 起 spawn 前埠 free 探測——TIME_WAIT/遲釋暫態硬化）
python3 soak-bun.py             # bun runtime soak（~17s；第二運行時負載——login x20／比賽全流／mail pair／P2P echo／SIGTERM exit 0／boot sweep under bun；bun 缺失自 SKIP）
python3 soak-chaos.py            # chaos soak（~8s；混合負載下 SIGKILL→恢復完整性——boot sweep／accounts 穩定／mail rows==max 無半寫／in-flight 失落＝crash 語義／負載下 SIGTERM exit 0）
python3 soak-mixed.py            # 並行混合負載 soak（~25s；五執行緒同打一台——churn×15／比賽×3／mail pair×10／observer 200 帧／P2P relay×250；跨域 DB 斷言 room_id 集合＋FSRE 200 帧＋seed 信永存語義）
python3 soak-p2p-deep.py         # P2P deep soak（~45s；與 r94 soak-p2p.py 分立——relay 1022×60 依序 byte-exact／爆破 400→精確 240 滑動窗／football 6702-6705 live log 契約／真 30s sweep＋rejoin）
python3 soak-config.py           # config 矩陣煙囪（~13s；自管 server×13——PORT 位移/三埠顯式＋P2P UDP echo/DB file vs :memory:/VERBOSE strict parse/grace 500ms sweep/anticheat UNSOLICITED 硬不變量/REPLAY_ROW 空庫 no-op/非法 PORT×2＋TCP 碰撞 fail fast）
python3 soak-restart.py          # 重啟韌性 soak（~11s；自管 server——3 輪 SIGTERM：優雅關機**零 stale online**（r111 shutdown 修復——含 held session）＋seed 未重灌＋mail id 續接無 PK 碰撞＋FSRE blob 跨三次重啟持久）
python3 soak-scale.py            # 容量邊界 soak（~10s；自管 server——500 並發持連 login+entry 178 conn/s／per-conn ~64KB／ALIVE echo 500/500 p50 1.58ms／拆線 500 全 closed）
python3 soak-endurance.py        # 耐久 soak（~10 分鐘，ENDURANCE_SECS 可調；npm run soak:endurance；時間維度——背靠背比賽 x101／cap 逐出 50/101 實證／roomKey 102 單調／RSS +1.5MB 零慢洩漏／db 148KB 有界；不入 verify 標準鏈）
python3 soak-alive-kick.py       # ALIVE 真踢除 soak（~130s；120s 不 echo → EOF 落 (120,132]s＋重登確認）
python3 bench.py                 # 效能基準 bench（~12s；`--check` = r122 回歸閘——login p50≤200ms／echo p50≤5ms 且 ≥500/s／db ≥50/s／tour·chat p50≤5ms（r151 2b 段）底線，歷史實測 x2.5-4x）
npm run soak                     # 四十五場次 soak 串跑（frag/aux/longlife/room/ghostchurn/match/auth/p2pobs/social/replay/hsweep/chat/tournament/promote/lobbycast x2＝node＋bun 雙變體；前段 alive/kick/p2p 為外接 server 型——先 npm start；段 4 起自管——verify.py 已自動 served_block 編排）（~35 分鐘總入口；r155 算術 2086s＝34.8min＝r154 2060s＋L2b 實測增量 26s——lobbycast 71s×2→84.5s/83.8s）
npm run bench                    # 效能基準 bench（r97；~10s 四段全綠）
**測試埠分配表**：見 **`OPERATIONS.md` §4**（r116 起單一來源在此；本表原 r114 內文已移併）。

npm run verify                   # 一鍵總閘（r152；r169 起 58 階段 ~36 分——bootstrap 自癒＋typecheck＋smoke node/bun＋audit 11 檢查＋bench＋replay node/bun＋fsdissect 78 斷言（固定＋seeded 三角驗證入）＋codec-selftest（Python 參照編解碼器自檢，r169 入電池）＋自管 soak x42（observer/ghost/concurrency/memory/fuzz/scale/restart/config/p2p-deep/mixed/chaos/bun/frag/frag:bun/aux/aux:bun/longlife/longlife:bun/room/room:bun/ghostchurn/ghostchurn:bun/match/match:bun/auth/auth:bun/p2pobs/p2pobs:bun/social/social:bun/replay/replay:bun/hsweep/hsweep:bun/chat/chat:bun/tournament/tournament:bun/promote/promote:bun/lobbycast/lobbycast:bun）＋served_block live node/bun x2＋alive/p2p/kick；bun/fuzz/restart/config/chaos/frag/aux/longlife/room/ghostchurn/match/auth/p2pobs/social/replay/hsweep/chat/tournament/promote/lobbycast 段暫態 retries=1）
```

涵蓋：登入→大廳 entry→房間 create/join/switch→聊天→準備/換隊/踢人/邀請→比賽流
6022→6301→9100→8304→8499→8064（含中場 7019 換邊）→問答鏈→信箱→公會→錦標賽族
→觀戰通道（第二 TCP＋9005 鏡像＋9002/9009）→>8KB 幀→第三 client 並發→P2P UDP→踢除/解散/交接（細項見 MD §15.3 #1）。

## 下一步

**`ROADMAP.md`**＝Server 2.0 執行清單（P0 骨架/db 落檔 → P1 遊戲流真狀態 → P2 品質 → P3 實機對接；全部零 wire 變更）。

## 狀態（r187）

### 現況總覽

- **專案**：FSSB TW 2013-04-16 協定逆向（`../FREESTYLE_PACKET_PROTOCOL.md` §1–§15＋附錄 A–C）
  → zero-dependency TypeScript MVP server；原版 client 可走完登入→大廳→房間→比賽→觀戰→P2P
  的完整 wire 流。
- **wire**：四大分派器 payload 級全量（A.1.1 遊戲 87 組／A.2 房間 ~60／A.3 大廳 62／
  A.4 P2P 72 op）＋登入層 7；MVP 發送 35 個 S→C op 全數有 client 分派器綁定（零發明）；
  C→S 註冊 98 op；命名權威＝附錄 C 758 rows（`opnames/curated.py`——r175 補全 8497/8498/1039 命名）。
- **server**：db schema v3+（`state/store.ts` node:sqlite 薄 repository）；比賽落庫
  （8499＋觀戰 9004 兩路；FSRE v2 容器 cap 50）；重連族（ghost 席位保留＋同帶二登 kick −18）；
  ALIVE echo/12s 推送/120s 踢除；防作弊鏈（7071 arm→7072 驗證→7043 踢除）；密語路由；
  好友/信箱/公會/錦標賽寫操作全持久化。
- **韌性**：三 listener fail-fast（r172——EADDRINUSE/無效埠＝可觀測 exit(1)）；三運輸面
  生命週期閘對齊（主通道 ALIVE kick／P2P peerCap 512＋sweep／觀戰 observerConnCap 512——r171）；
  出站寫緩衝閘 1MB（r165）；TCP 速率閘 2000/s（r117）；DB cap 全數有界（sessions 500／
  ring 100／match 50／mail 255）。
- **驗證**：verify **58 階段**一鍵總閘 ALL GREEN 慣例（~38min 零 retries——bootstrap 自癒＋
  typecheck＋smoke node/bun＋audit 11 檢查＋bench 6 閘＋replay node/bun＋fsdissect 78 斷言＋
  codec-selftest＋自管 soak ×42＋live ×2 node/bun＋alive/p2p/kick；暫態段 retries=1）＋
  e2e-live 264 checks 冪等 ×2＋四十五場次 soak＋endurance 10min standalone 閘＋
  `opnames/audit_docs.py` 11 檢查＋TOC 15/15 程式驗證。

### 史略（逐輪全錄＝MD §14 rows 1..220；此處為時代摘要）

#### 壹 奠基：wire 逆向＋MVP 骨架（r1–r36）

- 握手/codec（§3 忠實移植；`reference/fscodec_reference.py` 跨語言交叉驗證）／內層格式（§6）／
  分派器骨架／§13.4 items 1–17 完成（r36）。

#### 貳 語義深挖：分派器全量（r37–r70）

- r39–r48 四大分派器 payload 級全量＋附錄 A.1–A.3；r49 faithful relay set（→NOP/translate/
  empty 分類）＋§15 缺口總表；r50–r56 P2P 忠實化／觀戰通道／錦標賽族／0xD1 唯一前綴＋
  channel 0／ALIVE 契約／GroupBattle／u32v 定案；r57–r58 seed 集中／schema v2＋TOC；
  r59–r64 live 邊界／ALIVE soak／§15.5 錄包清單／重連族定案（−18/−19＋二登 kick）／
  db 演練／8499 落庫（FSRE）；r65–r68 8005/6330/5503/8304/9500/5314/7019 深挖；
  r69–r70 狀態板＋全面稽核＋ROADMAP.md 誕生。

#### 參 Server 2.0：持久化與寫操作（r71–r100）

- r71 P0 骨架（DB_PATH 檔案 db＋graceful shutdown＋--help）；r72 Bun 1.4.5＋TS strict 雙
  runtime；r73–r76 好友/信箱/公會寫操作＋friend_edges/mails/clubs 落庫；r77 密語路由
  （5001 kind3）；r78 附錄 C 全命名總表；r79 房間狀態機邊界（換隊/觀戰者隔離）；
  r80 防作弊落地；r81 ghost 重連完整流；r82 config 集中＋handlers 分層（lobby 拆
  roomView/rejoin）；r83 P2P host 強化（sweep/rate/房間繫結）；r84 觀戰上傳落庫；
  r85–r90 回放器／FSRE v2 timed 排程／fsdissect 工具鏈（P2P UDP＋fsre2pcap 閉環）；
  r91–r100 opnames 命名權威（curated/opreg/opbest）＋audit_docs 文檔稽核誕生。

#### 肆 驗證體系：電池與運維（r101–r130）

- r101 verify.py 一鍵總閘；r102 bun live parity（live:bun ×2）；r104–r106 總盤點
  （mail 滿盒 P0 修／P2P 健壯性／fuzz-lite）；r109–r113 容量 500 並發／endurance 10min／
  config 矩陣（＋P2P bind fail-fast）／P2P deep；r114–r115 盤點＋~35 處 as-any 歸零；
  r116–r122 OPERATIONS 運維手冊／TCP 速率閘／crash recovery（boot sweep＋SIGKILL）／
  混合負載／bench --check 效能閘；r123–r130 chaos／bun＋busy_timeout／frag 位元組時序
  torture（node+bun 雙變體慣例）／RST 遽拆/churn/輔助通道暴力/長生命週期。

#### 伍 深度強化：房間/比賽/社交通道（r131–r166）

- r131 房間生命週期＋**真 bug #9**（framer ring 讀塊溢位）修復＋D3 blast 釘；r133–r140
  ghost-churn／比賽併發（50 房同時）／auth 握手閘三態／P2P·observer 邊界／social 持久化
  跨重啟／replay e2e 真庫；r142–r150 handler sweep（三層全零歸零）／chat 邊界／tournament
  狀態機 live／offline-only 升二層（91 op 全 ≥2）／舊庫相容自癒閘；r151–r156 bench 2b
  tour/chat RTT／廣播風暴對帳／ready 風暴翻案（6017 kind2）／信箱深挖（6302 owner-scope
  防禦）；r157–r166 盤點系列（98 op ≥2 層程式化背書／公會邊界釘死／9171/9177 比賽內字典
  接線→playing bundle 13 幀＋三形態漣漪同步／clubSearch LIKE ESCAPE／u8 上限防護 6443/
  三入站面例外遏制／出站資源上限（tcpWriteBufferCap＋p2pPeerCap）／sessions cap 500）。

#### 陸 終盤收斂：未知/codec/電池/三運輸面（r167–r173）

- r167 未知面封閉（MD marker 全掃零孤兒）＋`auth._internals` 死代碼移除；r168 codec 帳面
  封案（§3.1 84 列逐列核銷——功能列 22 全數實作、59 常數列 client 內部零角色）；r169
  codec-selftest 入電池（57→58 階段）＋audit 2b 冪等語義修復（mid-round audit 有效）；
  r170 UDP 72 op 對帳（唯一漏網 1300 補列 relay／1245 接線 shotTimer=0／sweep 清理
  peerRooms／oversized 容量閘由構造封閉）；r171 觀戰 observerConnCap 512＋9004 邊界
  精確化；r172 三 listener fail-fast 對齊＋soak-config X4；r173 文檔重組＋可讀性專軸
  （本檔 855→194 行＋root README 138→62 行＋陳舊四處修正；**終審電池**：verify
  **58 階段** ALL GREEN **2272.0s＝37.9min** 零 retries＋e2e 264 checks fresh node ×2 全綠）；
  r174 MD 導航強化（§14 時代索引 rows↔rNN 六段）＋開頭陳舊修＋src 清潔基線保持
  （as any app-side＝0）＋verify 58 ALL GREEN **2346.1s＝39.1min** 零 retries＋e2e 264 ×2；
  r175 命名權威完整性（src 發送 op 全集對帳三真缺口 8497/8498/1039 補名→附錄 C 758 rows
  ＋9999 合成探針註記＋§13.4/13.5 陳舊修）＋verify 58 ALL GREEN **2288.7s＝38.1min**
  零 retries＋e2e 264 ×2；
  r176 schema 真值＋audit 守衛（schema.sql↔store.ts DDL 19 表恒等確證＋文檔三處停格 v4
  修→v6 全版序＋§13.3 補 v5/v6 兩行＋**audit check 9** schema 契約守衛 NEW）＋verify 58
  ALL GREEN **2276.2s＝37.9min** 零 retries（audit 9 檢查）＋e2e 264 ×2；
  r177 握手/加解密專軸：**黃金向量跨語言釘死**（`reference/codec_golden.json` 18 條定序
  wire hex——selftest.ts 與 codec_selftest.py 斷言同一位元組集＝任一實作漂移即電池 FAIL）
  ＋§3.2 doc-formula 獨立再推導錨＋§4 狀態機對帳全綠＋tcpSession SKEY_XOR/CKEY_XOR
  單一來源化＋§13.2「送 11」→1497 訂正＋verify 58 ALL GREEN **2284.3s＝38.1min**
  零 retries＋e2e 264 ×2；
  r178 終盤四維全掃描再認證（零 src 變更——埠矩陣 51 埠零實漂移／未知 marker 零孤兒／
  魔數增量全歸檔／coverage 零單層／TODO·as-any 真零／§15 現況核／計數四方齊）＋
  verify 58 ALL GREEN **2274.9s＝37.9min** 零 retries＋e2e 264 ×2；
  r179 **P2P/內層黃金向量跨語言釘死**（`reference/p2p_golden.json` 9 fixtures——TS
  production 函數 InnerComposer/tagged/innerDecompose 三路 byte-exact＝TCP＋P2P 雙面錨）
  ＋audit **check 10** golden 契約守衛（9→10 檢查）＋§14 時代索引尾段 221–225 補段＋
  verify 58 ALL GREEN **2290.8s＝38.2min** 零 retries（首輪 soak-ghost 重置冷啟暫態，
  重跑即綠）＋e2e 264 ×2；
  r180 **內層 seeded 跨語言模糊恆等錨**（p2p_golden fuzz meta——300 條 LCG 流兩語言同
  sha256 摘要）＋soak-ghost spawn wait 15s→45s 防暫態對齊＋audit check 10 fuzz meta 守衛＋
  verify 58 ALL GREEN **2271.8s＝37.9min** 零 retries＋e2e 264 ×2；
  r181 **fsdissect×黃金向量三角驗證**（RE 解剖器解碼 codec_golden.json——keys/op 序/tag/
  解密 payload 7 斷言全綠＝三方 wire 互證；fsdissect 60 斷言）＋soak-observer spawn 45s
  均勻化＋verify 58 ALL GREEN **2268.9s＝37.8min** 零 retries＋e2e 264 ×2；
  r182 **TCP 加密面 seeded 跨語言模糊恆等錨**（codec_golden fuzz meta——400 步雙向交錯
  LCG 重放流兩語言同 sha256 摘要·ORDER-SENSITIVE 版）＋audit check 10 TCP fuzz 守衛＋
  verify 58 ALL GREEN **2276.8s＝37.9min** 零 retries＋e2e 264 ×2；
  r183 **fsdissect 三角驗證延伸至 P2P 面**（dissect_p2p×p2p_golden 7 斷言全綠＝三方互證
  兩面齊；fsdissect 67 斷言）＋verify 58 ALL GREEN **2372.5s＝39.5min** 零 retries＋
  e2e 264 ×2；
  r184 終盤六批次再認證（零 src 變更——埠/未知/魔數/coverage/TODO/計數四方全綠，
  golden 錨四件核銷：TCP 18＋P2P 9＋seeded 700＋三角 14）＋§14 時代索引八段全；
  **soak-frag 三層防暫態硬化（電池實證）**——login 20s/10s＋free_wait 探測訂正（無
  REUSEADDR 同約束＋75s＝TIME_WAIT 撞窗真機制）＋F2 訂正「恰一 loser」協議不變量
  （r125 嚴格序＝時序巧合）＋verify 58 ALL GREEN **2423.5s＝40.4min** 零 retries＋e2e 264 ×2；
  r185 **free_wait 探測訂正全域統一**——26 支 soak 腳本探測 bind 移除 REUSEADDR（與
  node 真 bind 同約束）＋timeout 75s＝TIME_WAIT 說謊模式全域清零＋mixed Client 連線
  3×0.3s 重試（並行 backlog 瞬滿暫態）＋verify 58 ALL GREEN **2744.3s＝45.7min**
  零 retries＋e2e 264 ×2；
  r186 **命名權威單源修復**（opreg.json 補齊附錄 C 權威 74 op＝CUR⊆opreg 恆等）＋
  **audit check 11** 命名覆蓋契約（10→11 檢查；2b regen 守衛實證作動）＋fsdissect
  seeded P2P 三角延伸（71 斷言）＋verify 58 ALL GREEN **2723.6s＝45.4min**
  零 retries＋e2e 264 ×2；
  r187 **TCP 面 seeded 三角延伸**（RE 解剖器解碼 400 步交錯流 7 斷言全綠＝三角矩陣
  全格收口；fsdissect 78 斷言）＋verify 58 ALL GREEN **2714.7s＝45.2min**
  零 retries＋e2e 264 ×2。

- **剩餘（超出沙盒範圍，見 MD §15/§15.5/§15.6）**：真 client 的 ENet/RakNet shim（ROADMAP
  P3 #17 唯一未收案）、真 db 資料落地（只需換 `store.seedAll()` 來源）、P2P 欄位遊戲語義
  命名與殘餘低信心欄位值（8006 多欄／6740/8072 組隊記錄／6135／9265——均需實機錄包，
  六項劇本見 §15.6）。
