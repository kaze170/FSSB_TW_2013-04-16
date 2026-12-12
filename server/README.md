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
  e2e-live.py               跨語言 live E2E（python 參考 codec，229 checks）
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

npm run verify                   # 一鍵總閘（r152；r169 起 58 階段 ~36 分——bootstrap 自癒＋typecheck＋smoke node/bun＋audit 8 檢查＋bench＋replay node/bun＋fsdissect 53 斷言＋codec-selftest（Python 參照編解碼器自檢，r169 入電池）＋自管 soak x42（observer/ghost/concurrency/memory/fuzz/scale/restart/config/p2p-deep/mixed/chaos/bun/frag/frag:bun/aux/aux:bun/longlife/longlife:bun/room/room:bun/ghostchurn/ghostchurn:bun/match/match:bun/auth/auth:bun/p2pobs/p2pobs:bun/social/social:bun/replay/replay:bun/hsweep/hsweep:bun/chat/chat:bun/tournament/tournament:bun/promote/promote:bun/lobbycast/lobbycast:bun）＋served_block live node/bun x2＋alive/p2p/kick；bun/fuzz/restart/config/chaos/frag/aux/longlife/room/ghostchurn/match/auth/p2pobs/social/replay/hsweep/chat/tournament/promote/lobbycast 段暫態 retries=1）
```

涵蓋：登入→大廳 entry→房間 create/join/switch→聊天→準備/換隊/踢人/邀請→比賽流
6022→6301→9100→8304→8499→8064（含中場 7019 換邊）→問答鏈→信箱→公會→錦標賽族
→觀戰通道（第二 TCP＋9005 鏡像＋9002/9009）→>8KB 幀→第三 client 並發→P2P UDP→踢除/解散/交接（細項見 MD §15.3 #1）。

## 下一步

**`ROADMAP.md`**＝Server 2.0 執行清單（P0 骨架/db 落檔 → P1 遊戲流真狀態 → P2 品質 → P3 實機對接；全部零 wire 變更）。

## 狀態（r172）

- §13.4 items 1–17 全數完成（r36）；r39–r48 四大分派器 payload 級全量＋欄位語義深挖；
  r49 §15 缺口總表；r50 P2P host 忠實化；r51 觀戰通道；r52 錦標賽族（handler 計 89）；
  r53 P2P wire 定案（0xD1 唯一前綴/channel 0）＋邊界/並發測試；r54 ALIVE 契約定案＋整理輪；
  r55 GroupBattle 語義定案＋live 補流；r56 P2P live 全深度（§15.3 #1 收案）＋u32v 定案；
  r57 假資料集中（state/seed.ts）＋ALIVE kick 可測化；r58 schema v2＋終稿校對（TOC 15/15）；
  r59 live 邊界（第二觀戰/9000B/第三 client）；r60 ALIVE soak＋§15.5 實機錄包清單；
  r61 重連族 1004 −18/−19 定案＋同帳二登 kick（§15.3 #3 收案）；r62 ALIVE 真踢除 soak；
  r63 db 整合演練（store.ts，seed 降級為種子載入器）；r64 比賽結束落庫
  （8499 → match_results.replay_blob，FSRE 容器）＋文檔可讀性整理；
  r65 8005 quick wire 訂正（14B）＋6330 15B 對象名傾向；r66 5503 專用 S→C
  反證不存在（五處）＋8304 翻案＝遊戲內事件記錄 push；r67 9500＝23B／
  5314＝94B type 分派公告（Capstone cursor trace）；r68 7019 槽位機制
  驗證（MVP [0][1] 正確）＋6343/6345 kind 消費端雙端驗證；r69 收尾總結＋狀態板；
  r70 全面稽核（handler 計數程式化核實 94＋Server 2.0 路線圖 ROADMAP.md）；
  r71 P0 骨架：DB_PATH 檔案 db（空庫灌種子）＋accounts/characters/sessions 持久化
  （cert 原樣/last_ip/last_alive_at/closed）＋graceful shutdown＋--help config；
  r72 Bun 1.4.5＋TS 7.1.1-rc strict 雙 runtime 落地（零改動全綠）；r73 好友寫操作
  （6335/6347/6349/6385 真 handler＋friend_edges(owner,peer,kind) 落庫＋對端 6340/6336 推送）；
  r74 整理輪：wire 原語集中 codec/wire.ts（9 檔去重）＋log 分級 net/log.ts（P0-5，
  VERBOSE=1 開逐包）＋32118 落盤 err_reports＋測試骨架集中 test-support.ts（5 套去重）；
  r75 信箱寫操作（6316 刪除→6317／6309 領禮→5202／6310 寫信→6314 線上通知；
  mails.recipient/claimed 落庫——r70 規劃的「6307 刪除/6729 領取」經 RE 訂正）；
  r76 公會持久化（6450 建會落庫 clubs+club_members／6452 退會／6440+6456 myClub 視角；
  seed 展示會不可寫——r70 的「6440 建會」經 RE 訂正為清單/翻頁）；
  r77 密語路由（主通道＝C→S 5001：kind3 密語 "//名字 訊息" → onlineByName 精準投遞
  5002 kind3；kind0/2/12 廣播——r26「6330=一般文字」經 RE 訂正為副訊號）；
  r78 opcode 全命名總表（MD 附錄 C：749 op＋34 子 opcode 枚舉族，100% 覆蓋斷言）；
  r79 房間狀態機邊界（6022/6046 空 payload＋6020 ready 可換隊且持續＋目標隊人數閘＋
  觀戰者 sessions-only 隔離——live 216 checks）；
  r80 防作弊落地 P1-11（src/anticheat.ts：packFlags＝sub_5BA950 逐位鏡像＋7072 80B
  驗證鏈 LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN/HASH_MISMATCH strict mirror 重算比對
  〔ANTICHEAT_STRICT=0 放寬〕＋anticheat_reports 落盤 schema v5＋7043 [-3][name] 踢除
  （r80 翻案：byte_11B13CC!=1 即無條件踢除）——live 221 checks）；
  r81 重連完整流 P2-12（TCP close 分流：比賽中斷線＝ghost 席位/ready/loaded 保留比賽繼續不 76＋
  3001/3003 入口同名 rejoin restore bundle（join bundle＋8304/7071 arm＋gamesync unicast）＋
  grace RECONNECT_GRACE_MS 逾時 sweep→原離場語義；−19 觸發點留實機——live 228 checks）；
  r82 整理輪（行為不變）：src/config.ts 集中 env getter（PORT/P2P_PORT/OBSERVER_PORT/DB_PATH/
  VERBOSE/RECONNECT_GRACE_MS/ANTICHEAT_STRICT）＋行為常數命名（kickCloseDelayMs/ringCap/recordCap
  ——auth·anticheat 50ms、ring 100×3、record/observer 1000×2 全收斂）；handlers 拆分 lobby.ts
  690→412 行：roomView.ts（view/bundle 層 241 行：sendGameSync/To·ensureLobbyEntry·join/refresh/
  leave 廣播·8006/7019/6077/5555/6135 builders）＋rejoin.ts（70 行）——單向依賴無循環、
  測試 import 同步；typecheck 0＋smoke 14×2＋live 228×2 冪等＋soak ×2 全綠）；
  r83 P2P host 強化 P2-13（p2p.ts：sweep peer 逾時清理 lastSeen>30s＋每-peer 1s 滑動窗
  rate limit 240/s 超額丟棄＋bindRoom 房間繫結 relay 校驗（sender 繫結→只達同房；未繫結＝
  全域舊行為）——零 wire 變更，test-p2p §8）；
  r84 觀戰上傳落庫 P2-14（ObserverHost.onReplay：session close 且 9004 buffer 非空 →
  match_results（roomKey＝buffer 內首個 8304 內層 [u32 a]；mode/scores 不可得＝0）；
  8499 路徑並存——live 229 checks）。
  r85 replay 回放器 P2-15（net/replay.ts ReplayPlayer：store.matchResult(id) FSRE decode →
  9005 序重播——固定間隔 50ms＋loop 壓測；觸發＝啟動 env REPLAY_ROW/REPLAY_LOOP；
  e2e-replay.py 自管 server 雙 phase：上傳→檔案 db→重啟重播全鏈）。
  r86 錄包分析工具 P3-16（reference/fsdissect.py：pcap→重組→握手金鑰還原→剝殼解流→per-op
  欄位 dump；test_fsdissect 合成 pcap 全鏈）——**ROADMAP 16 項全收案**。
  r87 fsdissect 解碼擴充（§10.2 72-op 表→layout DSL 引擎＋1004/8499/7043 族等專解＋
  stats 逐向直方圖——test 37 斷言 3 連綠）。
  r88 FSRE v2（replay blob 逐幀 time——parseFsre 版本分派向後相容＋ReplayPlayer timed
  排程 clamp ≤2000ms——e2e-replay 節奏實測命中）。
  r89 fsdissect P2P UDP dissect（§10 datagram [0xD1][inner] 解剖＋20005/tag 契約/§10.2
  轉發表 DSL＋CLI --p2p——test 47 斷言 3 連綠）。
  r90 fsre2pcap 閉環（FSRE blob v1/v2 → 合成 pcap——fsdissect 端到端還原同幀；
  --db/--row 直讀 server SQLite——test 53 斷言 3 連綠）。
  r91 文檔總校對（item 11/14/15、§11 cap、§15.1/15.3、README ×2 計數——純文檔）；
  r92 6729 語義訂正（＝CLUBMAIL_ACCEPT 接受回覆，非「刪除」——char16 定寬解碼＋守衛）。
  r93 公會邀請信 6727→6728 下發（seed id=4 kind=2＋club_id 欄遷移＋build6728＋
  6301/6773(1) 排除——live 231 checks）。
  r94 P2P live soak（soak-p2p.py：rate limit flood 239≤240/s＋window 重置＋30s sweep；
  mails kind 2→6 對齊 schema 計畫——r93 誤用 2）。
  r95 observer flood soak（soak-observer.py：9004×1200 上傳→cap 1000 shift→close flush
  →file DB 實證 room_id/count/time——2 連綠）。
  r96 ghost grace soak（soak-ghost.py：短 grace env——grace 內 rejoin restore 17 幀＋
  grace 後 sweep [76,6017,3002]——3 連綠；npm run soak 五段）。
  r97 效能基準 bench（bench.py 自管 server 四段：login x50 p50=48ms 20.8/s／ALIVE RTT
  x500 p50=0.82ms p95=1.28ms echo 1429/s／6310 compose x200（INSERT＋線上 6314 push
  200/200；mails rows 204）132/s／P2P relay fan-out 1022B x500→3 peers 500/500 0% loss；
  2 連綠——bench 客端三修：read_frames want=0 drain 語義〔原 `len(got)<want` 恆假＝
  不讀 socket→push 計 0 假象；server 6314 送達經 raw pump 實證無 bug〕＋6310 char15
  等寬 slice〔原 p[1:4] 變長 43→46〕＋relay 送出節流 200/s＜r83 cap 240/s＋peer
  SO_RCVBUF 4MB〔kernel rcvbuf skb truesize ~768B→~277 個即丟＝先前 45% loss 假象〕）。
  r98 併發正確性 soak（soak-concurrency.py 自管 server：A 16 並發 login+entry；B 環形互寄
  x16——每位收件人**恰收 1 封 6314** 41B＋6307 開信 6306 id+content 全對（cross-talk 隔離）；
  C 4 房×4 人循序 setup——create/join 的 broadcastRoomList 對**所有 _lobbyEntered（終身旗標）
  session 逐房發 3002**（create 束尾＝已建房數×3002、join 束＝4010+6017×N+6030,6199,6110+
  N房×3002、own key＝最後一筆）；D 4 並行比賽——6022→6301 roster（169B、[0]=N=4）→19 帧
  playing bundle→8499→8064×4、per-socket 僅 own-room 8304（isolation）；E match_results rows=4
  room_id 集合==roomKeys＋server 存活＋賽後 fresh login；2 連綠。客端教訓：compose/8499
  payload 又踩短字串進寬 slice 的 bytearray shrink bug（ljust 修）——與 r97 bench p[1:4]
  同類；6301 [0]=N 非 kind）。
  r99 資源 churn soak（soak-memory.py 自管 server：W 60 warmup→baseline RSS；B 300 唯一名
  login+entry+close churn（10.2/s——entry 束讀取須 want=14 基準，0.6s 定長 drain 曾讓 cycle
  700ms）；M 200 offline mail（INSERT only，rows 204）；R 50×create→leave roomKey 單調
  1..50（dissolve 後計數器持存）；E RSS 淨增 **2.3MB**（86.7→89.0，budget 40MB）＋sessions
  362/362 全 state=closed（close hook 收尾實證）＋server 存活＋賽後 fresh login；2 連綠；
  server 衛生代碼走查同輪歸檔——onlineByName 斷線註銷＋空房 rooms.delete＋ghost timer 自刪
  皆已在，churn 為淨效應驗證）。
  r100 總稽核輪（opnames/audit_docs.py NEW 7 程式化檢查：TOC 15 slug 命中／附錄 C 重生成
  冪等——抓到 r93 build6728 漏重生成＝C.3 sent-op 70→71 漂移並訂正／C.2 755 rows 實數
  ／smoke 15 套↔檔／soak 7 段↔磁碟／Live E2E 區塊引用／狀態三頭一致；實跑複核 live
  231 checks 精確命中＋e2e-replay 綠＋test_fsdissect 綠；6340 presence 確認 live 已有
  斷言）。
  r101 一鍵總閘（verify.py NEW＋npm run verify：15 階段 ~6.5 分——typecheck 0.7s／smoke
  node 10.8s＋bun 7.8s 雙運行時／audit 0.2s／bench 10.8s／replay 3.5s／自管 soak 四支
  （observer 2.0s/ghost 11.5s/concurrency 28.3s/memory 48.4s）／外接段由 verify.py
  自起 server（port 佔用 guard）：live x2（29.2s+29.1s）＋soak-alive 40.6s／p2p 33.9s／
  alive-kick 131.3s；逐階段 === banner＋rc＋終表，單階段 FAIL 即中止後續外接段；
  **VERIFY ALL GREEN** 首跑即成）。
  r102 bun live 全鏈（bun 1.4.5 server 首次過 live 電池——r72 僅 offline smoke：PORT=52203
  bun src/index.ts→e2e-live **231 冪等×2 全綠**，TS 零變更；verify.py 重構 served_block
  helper——node 段後加 live:bun ×2（27.1s＋27.2s），bun 缺席＝SKIP 非 FAIL（node 為基準
  運行時）；17 階段總 ~7.4 分 VERIFY ALL GREEN；⚠ sandbox 重置→node_modules/bun 消失
  （快照排除）——npm install＋npm i -g bun 重裝即復原，verify 前提含此兩步）。
  r103 環境自癒＋replay:bun（verify.py 前置 **bootstrap** 階段：node_modules/typescript
  缺→npm install、bun 缺→npm i -g bun、仍壞才 FAIL——模擬重置實測 **0.9s 自癒**；
  e2e-replay.py 加 SERVER_RUNTIME env（node 預設／bun）→**replay:bun 全鏈綠 3.6s**；
  verify 18 階段總 435s VERIFY ALL GREEN）。
  r104 總盤點輪＋P0 修復（程式化交叉確認 9 項全綠——handlers 97/sent 71 產生器自計數、
  C.2 755、MD 路徑 9/9、TOC/smoke/soak/附錄 C 冪等）；**抓到並修復 P0**：insertMail
  MAX+1 回繞 1 撞 PK→UNIQUE 例外沿無守衛 router 直上 uncaughtException——255 滿盒
  6310 實證 server 崩潰；修＝id 取 1..255 最小空位（滿盒 -1 拒收）＋router.dispatch
  try/catch（handler 例外不殺 process）；test-store/test-misc 回歸＋崩潰情境復測存活
  ＋verify 18 階段綠；§14 決策表歷史缺號 row 90/104 標註不重排）。
  r105 邊界強化輪（①P2P host 健壯性：socket 'error' handler 補掛（UDP 錯誤不得成
  uncaughtException）＋onDatagram try/catch 分層（onDatagramInner）——與 TCP router
  r104 守衛同語義；②soak-memory 加 **M2 滿盒回歸段**：255 滿盒→溢位 x3 compose
  server 存活（舊碼在此即崩＝r104 P0 永久釘入）→off001 6316 刪 id=6→mSend 重寄
  **hole reuse id=6** 端到端；2 連綠＋verify 18 階段 VERIFY ALL GREEN）。
  r106 fuzz-lite 邊界輪（soak-fuzz.py NEW：**92 handler ×4 畸形 payload＝368 發**——op 清單
  import 自附錄 C 產生器 `handlers`（97−5 排除：12 handshake ack／1003/1023/1031 auth 自踢族
  ／7072 anticheat 自踢）零漂移；空/1B/8×FF/40B ramp 全數 **server 存活＋ALIVE echo 回應**
  （r104 router 守衛總驗證）；垃圾加密幀（frame-ish sizes＋300B burst）——framer/decode
  防線實證存活＋fresh login 正常；賽後 2 客端全比賽流（create/join/ready/6022→6301
  roster N=2→11 帧 bundle→8499→8064×2）**狀態無損**；2 連綠；verify **19 階段**
  VERIFY ALL GREEN（soak 八段）；test 客端教訓：ALIVE 過濾 read_frames 吃掉 echo
  斷言→read_any 變體；join/ready 殘幀須雙端排乾再 6022）。
  r107 §15.6 實機錄包劇本（純文檔——§15.5 六項細化為逐項可執行：採集總表 S1–S4（四場次
  一天；#1+#3 同 pcap）＋每項「動作→fsdissect 命令→收案判準→回折位置」五段式；鐵律＝
  pcap 自連線建立前開錄（金鑰還原需 S2C 1497 16B，mid-stream 拒絕）；#6 結案判準＝
  fsre2pcap --db --row 落庫重播等價）。
  r108 再盤點輪（root README 測試板計數訂正八支 soak／verify 20 階段；verify 補
  **fsdissect 段**——reference/test_fsdissect.py 53 斷言入總閘（原僅 offline/live/soak，
  參考工具鏈回歸缺席）；疑慮排查四項歸檔：write-after-destroy 已由 sock.on('error')
  吞（非 bug）、SQL 全參數化、observer 兩路徑 try/catch 已護、fuzz 排除集複核合理）。
  r109 容量邊界輪（soak-scale.py NEW：**500 並發持連** login+entry——25 workers 2.8s
  **178 conn/s**〔server 側遠快於串行 round-trip 20.8/s〕；per-conn RSS ~64KB（含 entry
  垃圾）；ALIVE echo **500/500** p50 1.58ms p95 3.79ms；拆線 settle——sessions 500/500
  全 state=closed、RSS 無暴漲、fresh login 健康；2 連綠 8.4s）；verify 教訓收案——
  r109 首跑 **replay:bun 暫態 FAIL**（獨立複跑全綠＝r85 教訓重現）→run_stage 加
  retries 參數（bun 段＝1；重試過＝OK、連二敗才 FAIL）；soak **九段**／verify **21 階段**）。
  r110 耐久輪（soak-endurance.py NEW，ENDURANCE_SECS 預設 600——**時間維度**：A/B 持連同房
  **背靠背比賽**×101＋mail compose/delete pair＋R create→leave roomKey 探針；**cap 逐出
  持續負載實證** match_results 50/101（MATCH_CAP=50 保留最新）／roomKey **2..102 單調**
  （100+ 次 dissolve 無重置）／RSS drift **+1.5MB**（10 分鐘零慢洩漏）／db 148KB 有界
  （FSRE blob 隨列逐出）／sessions 3/3 closed＋fresh login 健康；**不入 verify 標準鏈**
  （10 分鐘過長——`npm run soak:endurance` standalone 閘）；開發教訓：①ready 是 toggle
  且賽後持存（每循環 re-toggle→6047）②R 廣播 3002 打全 _lobbyEntered（含房內者）——
  斷言須 filter 式（want 讀取會被廣播提前滿足）③探針 payload 勿跨用途共用）。
  r111 重啟韌性輪（soak-restart.py NEW＋**src/index.ts shutdown 修復**：原 process.exit(0)
  前未收尾活躍 session——socket close hook 在 exit 下不會跑＝每部屬後 DB 留 stale
  state='online' 行〔r99「全 closed」不變式在優雅關機路徑破功〕；修＝shutdown 內逐
  session closeSession 再 store.close）。3 輪 SIGTERM 實證：exit 0＋**零 stale online**
  （round2 含 held session 跨關機）＋accounts 增量==本輪新使用者（seed 未重灌）＋mail id
  MAX+1 續接三次重啟無 PK 碰撞＋6306 跨重啟開信 content 正確＋FSRE blob 跨重啟持久；
  2 連綠（24 ok）；soak **十段**／verify **22 階段**）。
  r112 config 矩陣煙囪輪（soak-config.py NEW：**13 自管 server 實例**——C1 PORT 預設位移／
  C2 三埠顯式非連續＋P2P UDP 20005 echo〔TCP/UDP 不同命名空間〕／C3 file db 跨重啟 accounts
  穩定／C4 :memory:／C5+C6 VERBOSE **strict parse**（=1 响/junk 靜默——非 truthy）／
  C7 RECONNECT_GRACE_MS=500 實測 ghost sweep 0.60s／**C8 語義釘死：ANTICHEAT_STRICT=0 下
  unsolicited 7072 仍踢**（零誤殺硬不變量不受 strict 閘——strict 僅閘 HASH_MISMATCH，r80）／
  C9 REPLAY_ROW 空庫 no-op／X1-X3 非法值與碰撞 fail fast）。**抓到並修復**：r105 的 p2p
  runtime error handler 會把 **bind 碰撞吞成 TCP-only 半殘靜默運行**——補 bind 專屬 fail-fast
  （once error -> exit(1)，bind 成功即移除，runtime 錯誤仍吞）；test-p2p 回歸綠；soak
  **十一段**／verify **23 階段**）。
  r113 P2P UDP deep soak 輪（soak-p2p-deep.py NEW——與 r94 soak-p2p.py **分立不重疊**：原檔
  已證 rate flood/window reset/30s sweep/re-register，deep 補 relay fan-out **1022×60 依序
  byte-exact**／爆破 400→**精確 240** 滑動窗閘＋peer 存活／**football 6702-6705 live log 契約**
  （possession seq／Goal Blocked（MVP shotTimer=0）／vote 1/2→confirmed／6705 未開賽守門
  ——log 有 !goalConfirmed guard，語序須先 6705 後 6704／6612 空重播＋seq 重置）／
  →NOP＋unhandled 分流／真 30s sweep＋rejoin relay 恢復／SIGTERM exit 0）。**事故記錄**：
  新檔誤命名 soak-p2p.py 覆寫 r94 既有檔——git checkout HEAD 還原＋deep 分立收斂
  （教訓：**新檔命名前必查磁碟/git**）。暫態硬化：soak-config wait_port 10→25s（sandbox
  負載尖峰 node 啟動 >10s 實錄）；npm run soak 前段需 live server 既有行為已註記；
  bindRoom dormancy 順手釘死（p2p.ts 外零呼叫點）。soak **十二段**／verify **24 階段**）。
  r114 盤點輪（用戶指示「仔細再三交叉確認」——缺失/疑慮/硬編碼三類五批掃描＋逐項重現驗證）。
  **P1 重現並修復**：①createClub id 回繞（MAX>=4000 → 固定 43）**PK 碰撞**——43..3999 有活會即
  UNIQUE throw → router catch 吞 → 6450 建會靜默失敗（:memory: 實證 THROW: UNIQUE constraint
  failed）；修＝線性探測最小空位（mail hole-reuse 同型；hole-fill 350／full-fallback 4001／
  <4000 原路徑三向實證）。②shutdown() 無重入守衛（雙 SIGTERM/TERM+INT → 全流程重跑、log 雙印；
  修＝shuttingDown 旗標）。**P2 便宜修**：③埠矩陣衝突（soak-config C9 52580 ≡ deep 52580——deep
  挪 52586＋README 埠分配表）④p2p rate window 1000ms 散落 → config.p2pRateWindowMs⑤--help
  grace 預設雙源 → 讀 config。**測試補口**：soak-config C10 grace=0 next-tick 語義（--help 承諾，
  0.20s sweep 實證）。**硬化**：soak-config spawn 前埠 free 探測（前輪遲釋/TIME_WAIT → node 無
  SO_REUSEADDR EADDRINUSE crash——暫態 FAIL 實錄；X1/X2 非法埠跳過探測）。**記錄不修（收斂候選）**：
  ~35 處 `(s as any)` session 動態欄位型別債（_sessionId/_userName/_ip/_lobbyEntered/destroy——
  建 SessionCtx 介面，觸 8 檔，r115 候選）；TCP 無 per-conn 速率閘（僅 UDP 240/s；LAN MVP 接受）；
  config 段殘餘暫態觀察中（free_wait 後 ~40%→連綠確認中）。**盤點排除**（交叉驗證後無虞）：SQL
  無 user-input 插值（唯一模板 = MATCH_CAP 常數）／observer·INNER_CAPACITY·RING·ALIVE period 皆
  named 常數／seed 集中單模組（r82 目標達成）／SIGINT 已接／guild channel 未實作與 router no-handler
  佔位皆既有文檔化決策。verify **24 階段**綠（530s））。
  r115 型別債收斂輪（r114 首選候選）：**~35 處 `(s as any)` → 0**——app 動態欄位進 TcpSession 顯式欄位
  （`_sessionId?: string`〔`user#ts#rand`〕／`_userName?`／`_ip=''`／`_lobbyEntered=false`／`_playerSeq?`〔盤點掃描
  漏網，收斂時 tsc 抓出〕）；**冗餘 destroy 覆寫刪除**（index/observer 的 `(session as any).destroy = () =>
  sock.destroy()` 與 constructor 注入完全相同＝死碼；alive kick 改公開 `terminate()`）；**AliveManager 泛型化**
  （`AliveManager<S extends {send; lastAliveAt}>`——S 結構推斷，integration fake sessions 仍相容）；13 檔簽名
  `Set<any>`/`s: any` → `TcpSession`（lobby/roomView/rejoin/tournament/router/auth）；殘餘 as any = store.ts
  sqlite row 合法轉型。回歸：tsc 0／smoke 全套件 PASS／soak-restart 綠／verify **24 階段 ALL GREEN**（531s）。
  r116 運維手冊輪（docs 維度收尾）：**`OPERATIONS.md` NEW**（單一來源——env 同步表／行為常數／**埠分配權威表**
  〔r114 內文移併〕／訊號與生命週期＋部署 runbook＋備份／DB 容量政策／觀察性 log 契約＋踢除語義／測試閘門表＋
  暫態對策／疑難排解 8 條）；**audit check 8 機器同步**（OPERATIONS env 表 == config.ts env 9 項，漂移即
  FAIL——C.3 模式延伸到 ops 文檔）；server README 埠表改指回。
  **r116 續（負載暫態硬化收尾）**：verify 實跑中自管段輪替暫態（soak-config 82.2s／soak-restart
  boot 15s 不足——sandbox 負載尖峰實錄）→ soak-config 段 **retries=1**（r109 bun 段慣例延伸，STAGES_SELF
  元組支援第 4 元）＋timeout 300s＋free_wait 30s＋soak-restart boot 15→30→45s（r120 負載尖峰再實錄）；硬化後 verify 全電池多輪綠）。
  r117 TCP 速率閘輪（r114「記錄不修」轉正）：**`config.tcpRateLimitPerSec` = 2000/s/conn**（Router.dispatch
  入口 WeakMap 滑動窗；`rateWindowMs` 1000 TCP/P2P 共用改名）——單 conn 失控灌入在 handler/DB 前擋下，
  **僅丟溢不除名不踢**（UDP p2p 240/s 對稱語義）。soak-fuzz **phase R** NEW（自管第二台 ：memory: server
  52600）：6000 ALIVE/0.08s → echo **1999**（單窗精確閘）＋bulk 服務＋窗後 echo 恢復。回歸：smoke 全
  PASS／bench echo 1215/s 閘下無損／**verify 24 階段 ALL GREEN（541s）**。教訓：①自管第二台須連
  **+1/+2 位移一起避**（52476 ≡ fuzz 主 server observer 52474+2——handshake 通因 observer 同握手、
  1031 不在 observer router）②file db 上 6000 次 ALIVE touch 同步 UPDATE 拖死事件迴圈（rate 探針須
  :memory:）③soak-fuzz read_frames 濾 ALIVE——echo 斷言用 read_any）。
  r118 crash recovery 輪：**Store ctor boot sweep**（檔案庫開機即 `UPDATE sessions SET state='closed'
  WHERE state='online'`——SIGKILL 殘留行勿累積成稽核污染；優雅關機仍由 r111 路徑收尾）；soak-restart
  **crash round** NEW（SIGKILL 於 2 個 live session 下）：殘留 online==2（SIGKILL 必然語義）→ 重啟
  sweep→0＋accounts 穩定＋FSRE blob 持久＋mail id 續接無碰撞；OPERATIONS §5/§9 crash runbook 更新。
  回歸：sweep 直測（crash 殘留庫重開→0）＋soak-restart 2 連綠＋**verify 24 階段 ALL GREEN（614s）**）。
  r119 並行混合負載輪（soak-mixed.py NEW——首個多子系統並行 soak）：**五執行緒同打一台**（churn 15 登入／
  match 全流 ×3〔roomKeys 嚴格遞增無干擾〕／mail compose→delete ×10／observer 200 帧 upload＋flush／
  P2P relay 250 負載下 249 抵達嚴格遞增）22.7s＋**跨域 DB 斷言**（match_results 4 rows room_id 集合
  精確〔3×8499＋1 observer flush〕／observer FSRE 200 帧 負載下無混入／sessions online==0 負載下
  close hooks 全收尾／SIGTERM exit 0＋重啟 fresh login）。**本輪兩次誤判的教訓（empirical probe 定案）**：
  ①6316 wire = `[u8 a][u8 b][u8 sel]×n`——前導 a/b 被 handler 跳過，`subarray(min(len,2))` 是**單參形式
  = begin index 2**（非 subarray(0,2)！）；[7,2,mid] 行為正確非運氣②seeds 1..4 為全域信（recipient
  =NULL、mailsFor(owner) 不及）**不可被 6316 刪**＝終態 rows==4 語義（endurance「rows≤255」斷言從未
  真正驗證刪除——mixed 第一次精確斷言就抓出）③endurance mail pair 的 [7,2,mid] 為正確形狀（無 bug）。
  verify **25 階段** ALL GREEN（562s；soak-fuzz 負載暫態 retries=1 慣例延伸）。soak **十三段**）。
  r120 收官盤點輪（用戶「再三交叉確認完整無誤」——七批掃描＋逐項修復）：root README 陳舊 21 階段→
  r119 25 階段／OPERATIONS §8（十三段＋25 階段＋retries）／§4 埠表**補漏 e2e-replay 52400**（18 檔腳本
  埠全對照）／server README verify 行 r101 期枚舉→正確（25 階段 ~10 分/自管 x10）／p2pRateWindowMs
  零殘留／as any 僅餘 store rows 合法轉型／MD 決策表 69..164 序列無損（缺 {90,104} 既有標註）。
  r121 再盤點輪（用戶重申三類交叉確認——對 r120 後新狀態重掃）：**修 r120 自身盤點誤差**（store.ts
  as any 實為 **6 處** sqlite row 合法轉型非 2 處——過濾器 `.get()` 只匹配空括號之誤）；**兩個真項修復**：
  ①shutdown `store.close()` 失敗原本靜默 noop（DB 關閉失敗 exit 0 偽裝成功）→ **warn log**（exit 0
  契約不變、補可觀測性）②**_playerSeq 零寫入點**（r115 提取的欄位從未被賦值——旁路暫名恆 'player'，
  註解承諾未兌現）→ 補 lobbySeq 計數器（直測 player1/player2 ✓）。**記錄決策**：6077 點數 100000/50000
  ＝view 層 placeholder（OPERATIONS §9）；單進程 per DB 假設（boot sweep 多進程風險，OPERATIONS §6）；
  sessions Set 無上限（規模 soak 500 實證，cap 不設＝決策）。**核對無虞**：RETRY_BUN 兩處一致／alive
  常數 named exports／RING·INNER_CAPACITY named／fuzz 排除集既有文檔／埠表↔腳本全覆蓋維持。
  r122 效能回歸閘輪：bench.py **`--check` 模式**——第 5 段 perf gate（login p50≤200ms／ALIVE p50≤5ms
  且 echo ≥500/s／db ≥50/s；邊界 = r97/r109/r117 歷史實測 ×2.5-4x——**防回歸不追尖峰**的 flaky 取捨，
  負載變動實錄 echo 755-990/s 皆遠高於底線）；verify bench 段改 `--check`；boot 45s 對齊。bench 由
  「資訊報告」轉正為「回歸防線」。×2 連綠＋verify 25 階段 ALL GREEN（616s）。
  r123 chaos 輪（soak-chaos.py NEW——r119 混合負載 × r118 crash 兩維度首次結合）：三執行緒
  負載（churn/mail compose/P2P flood，實跑計數 churn 4／mail 13／p2p 149）3s 後 **SIGKILL**→
  重啟斷言：boot sweep 清殘留／accounts 穩定（7==7）／**mail 落庫面自洽 rows==max（in-flight
  可能失落＝crash 語義——落庫面只須無半寫無洞，不須追平發送計數）**／match_results 無半寫／
  recovery login＋compose id 續接（17==16+1）；**負載下 SIGTERM exit 0**（r111 路徑實負載版）＋
  再啟 mail id 續接（28==27+1）。soak **十四段**／verify **26 階段** ALL GREEN（587s）。
  r124 bun runtime＋SQLITE_BUSY 輪：**抓到真 bug**——比賽結束落庫（recordMatchResult）可撞
  **SQLITE_BUSY 靜默失落**（8064 照發＝用戶看到比賽完成、記錄卻沒了；node/bun **雙運行時皆然**，
  bun 負載 soak 首跑即現形）——修＝Store.open **`PRAGMA busy_timeout = 3000`**（SQLITE_BUSY 標準解：
  外部 reader〔備份/監控〕瞬時競爭時等待而非丟失寫入）；**soak-bun.py NEW**（第二運行時負載 soak
  ——login x20／比賽全流／mail pair／P2P echo／SIGTERM exit 0／boot sweep under bun＋file db
  node:sqlite 路徑；bun 缺失自 SKIP rc0；B4 rows==1 斷言即本 bug 回歸釘）。soak **十五段**／
  verify **27 階段** ALL GREEN。教訓：**新 runtime/新時序的 soak 價值＝挖出既有電池時序下隱藏的
  併發缺陷**（靜態掃描永遠看不到這類 bug）。
  r125 位元組時序輪：**soak-frag.py NEW**——TCP 位元組到達時序 torture（既有 soak 全部整帧
  一次 send()，framer 從未被對抗性考驗）：逐位元組握手＋登入／奇數分塊跨 head-body 邊界／
  同段 coalesced 有序／pipelined 50 帧 tag 嚴格遞增不失落／ALIVE burst 60（touchSession
  file-db 突發寫）／compose 逐位元組恰一枚 6314／dup-login race（近同 tick：TCP 到達序即
  處理序，舊 1004[−18]+EOF）／3 連線輪轉 1B 交錯全 rc0／ring boundary body 40000B→destroy
  ＋存活／半帧 dribble 中 SIGTERM exit 0。伺服器零修改＝行為釘死輪。soak **十六段**／
  verify **28 階段** ALL GREEN。
  r126 frag bun 變體輪：同電池第二運行時釘死＋**dup-login 同 poll 週期派發序定案**——bun 近同 tick
  （<1ms）處理序可反轉（probe 三輪定性：雙 socket 同一 poll 週期 readable 時派發順序為運行時自由度、
  跨 run 非確定；≥2ms 16/16 復原正確序）——**非 server 邏輯 bug**：「恰一 loser [0,-18]+EOF、winner [0]」
  不變量全 run 成立；斷言收斂 node 嚴格釘先送者＝舊被踢／bun 釘協議不變量。soak **十七段**（16 支＋
  frag:bun 變體）／verify **29 階段** ALL GREEN。
  r127 socket 遽拆輪：soak-frag 擴充 **I 階段**——RST（SO_LINGER 0）→`close` 事件照常觸發→
  sessions row 落 closed（probe 先行定案）／mid-plain-frame／hello 後即關（EPIPE 路徑）／
  mid-encrypted-frame（部分帧在 ring 中遇 EOF）／churn ×50／sessions 一致性 open==0——
  `sock.on('error')` 吞＋`close` 清理鏈（sessions.delete＋dropAuthSession＋closeSession＋ghost 分流）
  首次實證；伺服器零修改＝行為釘死輪，bun 變體免費獲得同覆蓋。
  r128 再盤點輪（r121 後第六輪）：九批次掃描——計數鏈三方對帳（鏈 17/verify 29/自管 x14）✓、
  埠表↔腳本雙向 ✓、frag 硬編碼↔src ✓、as any 基線（store 6＋test 7 均合法）✓、MD row 完整 ✓、
  verify 全階段 tmo ✓、stray 零 ✓；**修 OPERATIONS §8 三處陳舊**（soak 十三段→十七段／verify
  25→29 階段／wait_port 25s→15-45s 依段別）＋本 README soak 行括號去重＋frag docstring 標註
  bun 變體 db/port。ROADMAP 零漂移。
  r129 輔助通道暴力輪：**soak-aux.py NEW**——r127 I 階段只覆蓋主 TCP；observer 第二 TCP
  listener 遽拆（mid-handshake／**RST→close→flush 語義實證：row room_id==4321**／mid-frame
  close→buffer 非空 flush row room_id=0＝r84 `roomKey ?? 0` 語義釘）＋P2P UDP 畸形 datagram
  電池（zero/1B/wrong-magic/bad-chk/valid-unknown ×20→存活；peerVal 回聲驗證；churn ×60
  one-shot peers）＋主通道 fresh login＋SIGTERM exit 0。伺服器零修改＝行為釘死輪。
  **沙盒重置實錄**（工作輪中段）：.git/global bun/node_modules 丟失→`git fetch`＋
  `reset --hard origin/<branch>`＋npm install＋重裝 bun——工作樹未 commit 的 soak-aux.py
  倖存，恢復後雙變體全綠。soak **十九段**（17 支＋frag/aux bun 變體）／verify **31 階段**。
  r130 長生命週期輪：**soak-longlife.py NEW**（~135s 真時鐘，PORT 52670/52674）——一條
  時間線覆蓋三軸：①長命流量交錯（B 每 ~11s chat ×12 週期全回聲＋隔週期 mail pair，
  跨多個 ALIVE sweep）②**timeout 前救援釘**（R 靜默 116s 只讀不寫→echo 逃生→t≈150s
  chat 仍通＝116<120 不踢；與 alive-kick 踢除路徑互補）③壽命中途 RST（A @t≈52s）不波及
  ④sessions.last_alive_at 推進（file-db touch 路徑實證）⑤RSS 穩定＋SIGTERM exit 0。
  **首跑三修**（全為斷言側）：救援檢查 11s 週期粒度太粗落 120.4s→0.5s 細粒度輪詢；
  E 斷言抓首枚 5002 誤判——**廣播語義下 buffer 累積他 session chat**（tags=[B11,RAFTER,
  CFINAL] 實證）→掃描全部 tags；G 重讀已被 login() 排水的 entry→改由 helper 回傳帧數。
  bun 變體免費獲得同覆蓋。soak **二十一場次**（18 支＋3 bun 變體）／verify **33 階段**。
  r131 房間生命週期輪：**soak-room.py NEW**（~150s，PORT 52680/52684）——RoomManager 狀態機
  churn 軸：**dissolve churn ×20**（roomKey 嚴格遞增**不重用**＝nextRoomKey 單調 seq 語義釘；
  每次 leave→3003 房列表歸零）／**host 交接**（chief leave→4006＋6017 kind3 送**留房成員**
  ＋房存活→末位 leave 解散）／**5503 kick**（被踢者 kind3＋4014→重 join 成功實證）／
  **list refresh storm**（3 client ×10 3003 各收 10 枚 3002 一致）／**滿員邊界**（mode 4 房
  cap 8：7 joiner 全 4010→第 9 session joinRoom null 靜默——無 4010 不炸）。**首跑三修
  （全斷言側）**：4006 觀察者選錯（A 已離房收不到 room broadcast→改讀 B）；list 計數幀數→
  **唯一 key 集合**（kick 觸發雙 list 廣播＝幀 2 房 1）；F1 重蹈 r130 G 教訓（login 內排水後
  重讀——**第三次**）。soak **二十三場次**（20 支＋4 bun 變體）／verify **35 階段**。
  **r131 續：真 bug #9——framer ring 讀塊溢位**：verify 重載暫態連擊 soak-fuzz（恢復探針
  BrokenPipe、retry 亦敗）→單跑 rc0＝r121 模式，但 probe ×3 硬化後 verify 仍炸且診斷尾直接
  給出 `BrokenPipeError` →法證：R 階段自管第二台 160KB pipeline blast → **ring full destroy**
  （VERBOSE log 實錘；單跑 20000 帧 blast 亦可重現 ConnectionReset）——`TcpFramer.feed`
  對單次 socket 讀取 >ring 32KB 直接拆線，負載下 kernel backlog 讀塊變大自發觸發。
  **修＝feed 切 16KB 塊逐塊 drain**（合法 pipeline 不因讀塊大小被拆；單帧 > ring 仍 destroy
  ＝soak-frag R1 釘保留）；**soak-frag D3 新釘**（160KB blast ×20000 帧 → 存活＋echo＋probe）。
  soak-fuzz 恢復探針 ×3（負載容忍）。r124 方法論再證：新時序 soak（flood blast）挖隱藏缺陷。
  r132 再盤點輪（r128 後三輪）：**十批次**——計數四方對帳 ✓／埠碰撞矩陣（八新埠間隔 ≥6 避派生；
  52470-52479 歷史緊鄰重疊＝串行語義無實害）✓／**frame.ts feed 深查**（ring 零外部 caller、切塊語義
  封閉）✓／as any 基線 14 行不變 ✓／**wire offset 十項對照零 drift** ✓／MD 結構 ✓／stray 零（/tmp
  probe 殘留 1 項已清）✓／verify 註冊全對 ✓／tmo 裕度 ≥1.7x ✓／**時長宣稱漂移修復 ×5 處**（verify
  docstring『~9.2 min』→~23 min 實測 1371s 回填、本檔 soak/verify 行、OPERATIONS §8）。唯一實修＝
  時長漂移；無功能缺失、無型別債新增。
  r133 ghost-churn 輪：**soak-ghostchurn.py NEW**（~78s，PORT 52690/52694；RECONNECT_GRACE_MS=3000）
  ——r96 soak-ghost 只覆蓋單次斷線→rejoin 與單次逾時→sweep；churn 交錯未考驗（ghostTimers
  clearTimeout vs 逾時競爭只有 churn 現形）：**A churn ×3** grace 窗內斷線→同名 relogin→restore ×3
  （H 全程靜默無 76）＋完賽 8499→8064 ×2／**B 雙 ghost 交錯**（H、B 同時 close→各自 relogin
  restore→雙席位恢復完賽）／**C playing 中第三人 join 被拒**（matchState 閘——soak-room E2 只釘
  idle 滿員面；被拒者 lobby chat 健康回聲）／**D grace 逾時 sweep**（H 收 [76, 6017] 強制結束＋
  離場廣播）→**同名 fresh login＝正常 entry 非 restore**（ghost 已清；entry ops 序 [5057,6077,...]
  首次錄得）→房存活 H chief 留房。**首跑兩修（斷言側）**：login 滿窗 read_any(3s) 不早退——
  relogin 3.6s > grace 3s → sweep 先跑 restore 撲空（VERBOSE log 'ghost sweep' 實錘）→want-早退；
  churn 失敗路徑舊 client 未重綁（Bad file descriptor）→B = Bc 防護。伺服器零修改＝行為釘死輪。
  soak **二十五場次**（21 支＋5 bun 變體）／verify **37 階段**。
  r134 比賽併發輪：**soak-match.py NEW**（~118s，PORT 52700/52704）——容量軸：50 房×2P 全流
  **同時推進**（soak-scale 是 lobby-only、soak-concurrency 是 idle 房）：100 login（7.1s）→
  50 create（roomKeys 1..50 嚴格遞增）→50 join→50×(15301→6022)→**各 host 恰一枚 6301
  （跨房無滲漏）**→100×9100→**playing ×50 並行**（26s）→**50 host 連續 8499（無讀間隔＝
  recordMatchResult 真實並發 INSERT——r124 busy_timeout 修復的實戰考題）→8064 ×100 全達
  （無失落）**→DB rows==50（**cap 50 恰滿**）＋room_ids 唯一==keys→3003 房列表 50 房全可見→
  RSS 95→143 MB（node）／39→90.5 MB（bun）→SIGTERM exit 0。**首跑三修（斷言側）**：
  login 滿窗 drain 108.9s（r133 教訓第三度）→want=14 早退；**broadcastRoomList＝全房列表
  廣播**（k 房→k 枚 3002 給全部 lobbyEntered——want=1 抓到舊房／Σj 累積使 want 截斷落舊幀）
  →members 不進 lobby（洪泛控制）＋**讀到排空** recs[-1]＝新房＋切片 read_until／子序列比對；
  6022/15301 競爭→6047 重試。伺服器零修改。
  r135 auth 邊界輪：**soak-auth.py NEW**（~55s，PORT 52710/52714）——認證/握手/同名踢除
  邊界軸（e2e-live 只釘 happy-path＋單發 dup-kick）：**S1 握手閘三態**（PLAIN 收非 10→
  destroy／SENT_HELLO 收非 12→destroy／ENCRYPTED tag 竄改→recv_seq mismatch destroy；
  **plain 幀丟入 ENCRYPTED＝XOR 長度欄重解讀成大幀→懸掛非 destroy**——行為釘死）＋log
  forensics ×3；**S2 payload 邊界 ×6**（100B 截斷→cert 零填充〔1004 93B：i32+name21+
  grade4+cash4+2B+count4+8×2servers+cert37+adult1，cert@55——首跑誤算 85B 已修〕／0B
  空載→空名帳號可服務／15B 滿名回顯／**匿名互踢**（空名 dup-kick 一體適用）／非 UTF8
  垃圾名 decode replace 不炸／cert37 wire 回填逐位元組）；**S3 dup-kick cascade ×5**
  （舊席 ×4 各恰一枚 1004[-18]＋EOF·50ms 延遲關閉；DB accounts upsert==1／sessions==5；
  **room 中舊席被踢**：成員收 teardown 在 grace 逾時 sweep 後才到——首跑讀早 2.5s 落空已修；
  sweep 後 fresh create 無殘留；同連線再 1031＝old===s 不踢重發 1004）；**S4** 3407 未登入
  可問（無閘）／32118 短載忽略／未知 op 1030/1032/1002 無回應／1003/1023/1031 三形等價；
  **S5 50 名 burst login**＋DB 對帳 50/50；S6 RSS＋SIGTERM exit 0（node 72 conns 95.6MB）。
  **bun 首跑 Bulk44 漏派發**（handshake ack 已 log、1031 未 dispatch、無錯跡）＝冷啟暫態
  ——二跑全綠實錘，verify retries=1 吸收。伺服器零修改＝行為釘死輪。
  **收案 verify 首跑 soak-aux EADDRINUSE 52660 ×2**（retry 亦敗）＝**客端 ephemeral 埠隨機
  碰撞**（frag:bun 數十連線之一抽中 52660→60s TIME_WAIT→無 SO_REUSEADDR bind 即炸；
  r114 進程遲釋類的 ephemeral 變體）→**free_wait 慣例統一加固 ×6 自管 soak**
  （aux＋frag/room/ghostchurn/match/auth；spawn 前 SO_REUSEADDR 探測至多 30s）→
  aux/auth 復跑全綠。
  r136 盤點輪：十批次交叉確認（計數四方對帳全一致／埠矩陣零新碰撞·僅 52472-52479 歷史族／
  wire 1004 佈局 §9.1 ↔ r135 實測零 drift／src 零變更·as any 14 不變／決策表 112 條零重複／
  tmo 全 ≥2x／時長四方 ~30·~27min 合·docstring audited 1779s／tmp 41 檔清；smoke test-observer close 清理 30ms 單發→輪詢 2s〔根因＝start_process 平台環境差異、bash 全綠——斷言語義不變〕）——**唯一判定
  反轉＝free_wait 全覆蓋 ×11**（r132「咬到才修」→r135 實證 ephemeral TIME_WAIT 60s ≫ retry
  ~1s＝retries 無法吸收→殘 10 自管＋endurance 探測點 26 處；外接型 5 檔 N/A；抽驗 3 綠）。
  r137 P2P/observer 邊界輪：**soak-p2pobs.py NEW**（~17s，PORT 52720/52724；VERBOSE）——
  auth 邊界模式姐妹篇：**P1 malformed ×6**（0B/5B 短載/0xD2 保留變體/garbage/壞 checksum/
  僅 tag）全忽略且 **peer 不註冊**（innerDecompose 閘在 peers 註冊之前）；**P2 註冊閘**
  （壞 checksum 發送端永不入 relay 名單——A 1242 relay、M 收 0 枚）；**P3 r105 生存性**
  （100 枚確定性壞 checksum 洪→process 存活、ALIVE 重通、handler error 0）；**P4 6704
  同席雙票不去重**（單 peer 兩票即達門檻 2 確認＋relay ×2）；**O1 雙 9000 幂等**（9008
  重發、session 恆 1）；**O2 9004 malformed ×4**（4B/8B/壞 checksum/garbage）；O3 9002/
  9009/未知 op log-only 零回應；**O4 recordCap=1000 shift**（1005 枚→buf 恆 1000、type=7
  記錄）；**O5a >cap 驅逐語義**（8304 首幀被 shift 出→flush roomKey=?→DB room_id==0
  〔roomKey ?? 0 慣例〕）＋**O5b ≤cap 對照**（roomKey=888 → room_id==888）。首跑兩修
  （斷言側）：peer join 計數 ±3；SQL COUNT 混裸欄位＝任意列→ORDER BY id DESC。伺服器
  零修改＝行為釘死輪。**沙盒重置（第三次）**：checkout 回 Initial commit·bun 消失——
  fetch＋reset --hard origin＋npm＋`npm i -g bun` 恢復（untracked 新檔倖存）。
  r139 social 持久化輪：**soak-social.py NEW**（~23s，PORT 52730/52734）——盤點：mailbox
  滿盒/洞重用已 soak-memory 釘、friend/guild live 面 e2e-live r73/r76 段釘——真缺口＝
  **social 表 restart 面**（friend_edges/clubs/club_members 跨重啟零測試）＋在線推送組合。
  S1 6335 offline→6344(2) 18B＋DB kind=1／S2 6347 block→6346(2) 17B＋kind=4 upsert 同行／
  S3 再 add（status==1 才算 dup）→kind 回 1／S4 add 在線 Bob→**B 推 6340**／S5 6310 寫信
  在線 Bob→**B 推 6314**＋DB id／S6 6450 SoakClub→6451+6009＋DB（seed Alice 已在 club 42
  ＝雙行並存）／S7 6349（**須 B→A 反向邊才推 6336**——r73 語義；A buffer 6340 排水）→
  雙向邊全刪／S8 B 開信（**所有權＝收件者**）→6306／S9 SIGTERM→同 DB restart→S10 6385
  6300 records（name@[4:19]）含 friend2 不含 Bob＋DB 對帳／S11 6456→6446 clubId@offset1
  持久／S12 fresh B 開信 content 持久／S13 exit 0。首跑五修（全斷言側）：club_members
  seed 併存查詢／反向邊前置／A 排水／6300 佈局／開信所有權。伺服器零修改。
  r140 replay e2e 輪：**soak-replay.py NEW**（~30s，PORT 52740/52744）——盤點：C9 只釘
  空庫 no-op、test-replay.ts 釘 offline 合成列——真缺口＝**真實持久化 blob 的 server 級
  e2e**（9004→FSRE v2→restart→REPLAY_ROW→9005 序）。R1 造列：O 上傳 20 枚（8-op 週期、
  Δt=80ms、**payload 前 4B＝roomKey 555**〔8304 抽取閘 ≥4B——首跑 3B→roomKey=? 已修〕）→
  close flush→row blob 312B；R1d 無 env 靜默；**R2 loop e2e**：REPLAY_ROW+LOOP=1 重啟→
  O3 隨時連入→收 64 枚、完整週期 ×3、幀序/payload 逐枚對照；**R3 timed 非 loop**：O4
  即連→**suffix 捕捉 15/20（j=5 對齊）**＋log done＋尾端靜默；R4 REPLAY_ROW=999 真庫
  skip＋login 健康；T：四次 SIGTERM 全 exit 0。伺服器零修改。
  r142 handler sweep 輪：**soak-hsweep.py NEW**（~23s，PORT 52750/52754；VERBOSE）——
  op 覆蓋矩陣掃描（91 handler × soak/live/offline 三層）發現 **16 個三層全零 handler**：
  **H1 log-only ×13**（4001/4017/6038/6095/6121/6411/6413/6133/8502/8504/8506/8508/8409）
  逐 op 最小合法 payload → wire 靜默＋**dbg log 逐字 forensics 13/13**；**H2** 4005（session
  內邀請變體）→ B 收 6039 [u32 0] 4B；**H3** 8371（錦標賽大廳變體）→ [8370, 8367]；**H4**
  9102：**≡9100 末位載入變體**——loading 窗內末位成員送 9102＝memberLoaded 全滿→
  loading→playing 轉移＋廣播 PLAYING_BUNDLE；playing 後送＝matchState 閘靜默（首跑兩修：
  playing 後發射落閘→loading 窗改寫；A 先載 B 末位才觸發——memberLoaded 是 9100 本體
  非純查詢）。伺服器零修改。
  r143 chat 邊界輪：**soak-chat.py NEW**（~20s，PORT 52760/52764；VERBOSE）——聊天主通道
  邊界＋負載：**K1 邊界組**（<8B 靜默／kind0 textLen 謊報→**text=""空廣播 25B**〔payload-
  bound 安全語義——無 0x400 cap 但長度閘擋〕／kind3 謊報→B 收空 whisper／kind3 短載
  <19B→target="" drop 靜默）；**K2 未知 kind=99 → fallback kind1 大廳廣播**（else 落點
  語義釘死）；**K3 負載互播**：5 人×10 輪→每人恰 50 枚、(sender,text) 50 組全數正確
  （r130 掃全部；首跑三修：**login() 必 3001 進場**〔_lobbyEntered 閘——r133 教訓第五度〕/
  Ch 進場 broadcastRoomList 3002 排水〔r134〕／want 用全名非單字元）；**K4 whisper ×50**
  B 恰 50 枚 w00..w49 順序正確、A/C 零回音；**K5 房內 kind12 → kind4** 隊伍廣播 both。
  伺服器零修改。soak **三十九場次**（27 支＋12 bun 變體）／verify **51 階段**。
  r144 tournament 輪：**soak-tournament.py NEW**（~10s，PORT 52770/52774；VERBOSE）——
  錦標賽族 25-op **狀態機 live wire**（r142 僅首測 8371＋13 log-only；test-tournament
  離線只釘 builder 長度）：teams/selectedKey 為 tournament.ts **模組級共享狀態**——
  **K1/K2 進場** 8371/8412 → 8370(78B result=0 roomID=1 "Tournament Lobby")＋8367
  (218B N=2 全欄位解析)；**K3 選隊** 8366 sel=1 → 8390 "TeamBravo"＋8392 ""（SK=8）；
  **K4 加入** 8374 → 8394 flag=1 "Alice"；**K5 dedup** 8369 key=7 帶密碼 → 名單已含
  Alice 不重加（**pwd 不驗證**——程式碼僅 log）；**K6/K7 建隊** 8368 "TeamSoak" →
  [8388 空＋8398 41B] key=max+1=9、同名再建**不重建**（**pwd 僅 log 不儲存**——
  註解「更新密碼」與程式碼不符，行為釘死）；**K8 8423 team-detail** → 8367 重發
  N=3（M=2/3/0·298B）；**K9/K10 echo** 8389 改名／8391 改密；**K11 退隊** 8411 →
  8399 "TeamAlpha"（TA −Alice→M1）；**K12 開賽** 8406 → [8400 phase=1 sub=0＋8407 0]；
  **K13 跨 session 共享**：B 8423 → 8367 讀到 A 的加入/退出（M=1/3/0·TA 恰
  ["Bob"]·279B）；**K14 邊界組**：8366 4B sel 預設 0／8369 12B 無密碼 dedup／8389
  20B 短載 name="" 不改名仍 echo 現名／8391 8B echo ""／13 log-only 雙靜默／8368
  41B 短載建隊 key=10／8369 未知 key=999 → fallback teams[0]。伺服器零修改。
  soak **四十一場次**（28 支＋13 bun 變體）／verify **53 階段**。
  r145 盤點輪 IV：r142–r144 三連 soak 輪後的 r121 型交叉確認——**零功能缺失＝宣稱訂正輪**。
  ①**覆蓋矩陣重掃**（91 op×soak/live/offline 三層 regex）：**三層全零＝0**（r142 的
  16 個→r143 5001/5002＋r144 tournament 25 op 後**歸零**；單層覆蓋 31 op＝§15.2
  文檔化合法）。②計數四方（41 段/28 支/53 階段/埠至 52774）＋三頭一致 ✓。③附錄 C
  冪等（755 rows/755 ops/34 families/71 sent-ops）✓。④MD rows 189/190/191 唯一＋
  順序附加（row 116 檔尾＝r68 以來歷史排置·不重排政策）。⑤**鏈實測 1899s＝31.6min
  vs 宣稱 ~29min＝+2.6min 漂移→訂正 ~32min**（r132「時長宣稱是漂移熱點」再現；
  外接 server 52200＋41 段全序零 FAIL 零 SKIP）。⑥verify 宣稱 ~35min→audited
  2042s＝34.0min 訂正 ~34min。⑦新 soak 衛生（無絕對路徑/free_wait/main 清場/
  埠 ≥52770）⑧server/src 零變更自 r136（ed4ba2a）。⑨掃描器教訓 ×2：MD row 掃描
  regex 須劃界 §14（否則吃到全文件 opcode 表列）；verify STAGES regex 59 條目＝把
  served_block 內部字串算入——以實跑 54 OK 行為準。
  r146 offline-only 升級輪：**soak-promote.py NEW**（~12s，PORT 52780 node／52784 bun；VERBOSE）——
  承 r145 盤點 IV 覆蓋矩陣：91 handler 中仍有 **14 op 僅離線覆蓋**（test-misc sendRaw 直測·
  從未過真 wire）：6061/6101/6151（ui 開窗三兄弟）／6073（房內小操作）／6428/6445（club
  翻頁對）／8043（創角 47B）／6221（probe fire-and-forget）／7103（商城 [u8 tab][u8 flag]）／
  8014/8017/8431/8432/8433（GroupBattle 五兄弟）——全為 misc.ts **log-only**（void s 無狀態）。
  **K1** 14 op 逐 op 送 **test-misc 完全同款 payload**（2B/47B/8B/4B 有據可依）→ wire 靜默
  0 幀（r142 同法）；**K2 dbg log forensics 14/14**（7 標籤族 ui/room/club/probe/mall/
  create-char/groupbattle——含 `8433 kind=2 (table+120 = 1)` 條件式輸出逐字）；**K3** 3407
  探針＋SIGTERM exit 0。**收案後 91 op 全數 ≥1 層 wire 實測**（r142 補 13＋r146 補 14＝
  log-only 27 op 全數有 wire 首測；r147 盤點 V 勘誤：原「≥2」過度宣稱——17 op 仍單層
  soak〔3003＋r142 H1 群＋4005/8371/9102〕，31−14=17 數學自洽）。伺服器零修改。
  soak **四十三場次**（29 支＋14 bun 變體）／verify **55 階段**。
  r147 盤點輪 V（用戶指示「仔細再三交叉確認」——缺失／疑慮／硬編碼／未實作四大軸）：
  **①自勘誤**：r146「三層覆蓋全 ≥2」過度宣稱→覆蓋矩陣重掃實為 **17 op 單層 soak**
  （3003／r142 H1 群 4001,4017,6038,6095,6121,6133,6411,6413,8502,8504,8506,8508,8409／
  4005,8371,9102——31−14=17 自洽；91 op 全 ≥1 層結論不變）。**②缺失**：真 client
  ENet/RakNet shim＋真 db 落地＋P2P 欄位語義（§15.5 五項·沙盒外）；5001 guild channel
  未實作（lobby.ts:391）；GroupBattle 玩法未實作（五 log-only·r55 定案）。**③疑慮**：
  8367 f2/f48/f52/f56 低信心（demo 0）；8370 result −31/−4/−1 非零路徑未演練；tournament
  teams 模組級狀態非持久（restart 重置·真伺服器應落 db）；6330/6343/6345 副訊號傾向
  （§15.5 #4）。**④硬編碼**：tournament.ts demo 隊伍/名稱/roomID=1（**未集中 seed.ts**
  ——集中化候選）；seed.ts 98L 假資料集中模組（r57 定案·合法）；config.ts 9 getter
  單一來源 ✓；index.ts --help 文字重複埠號（文檔字串·可接受）。**⑤未實作 stub**：
  log-only 39 op（r142 13＋r146 14＋tournament 13−8409 重疊）＝RE 判定 fire-and-forget
  非缺口；router unknown-op 無回應（已定案）；真實作 52 op 有回應。**⑥程式化對帳**：
  跨檔 op 重複註冊 **0**；覆蓋 91 op 全 ≥1；計數四方（43 段/29 支/55 階段/埠至 52784）
  ✓；附錄 C 冪等 ✓；MD rows 零重複 ✓。
  r148 三項修復輪（r147 盤點建議全做；**r137 以來首次 src 變更**）：**①teams 落 db**——
  schema **v6** `tournament_teams`（schema.sql＋Store.open 補建雙保險；members 落 JSON）＋
  seed.ts 集中化（`MVP_TOURNAMENT_TEAMS`＋`MVP_TOURNAMENT_ROOM`＋TourTeam/TourMember
  界面搬家——r147 硬編碼軸解）；tournament.ts 改 `store.tournamentTeams()` 載入＋
  8368/8369/8374/8389/8411 五 mutation `saveTournamentTeam()` upsert（**8391 密碼仍
  不落盤＝r144 釘死行為不變**）；soak-tournament 新增 **K16 重啟持久段**（同 DB
  restart → 8423 → 8367 N=4 全狀態倖存·node+bun 綠）＋K17。**②17 單層 op 升二層**
  （r147 勘誤清單全收）：test-misc lobby log-only ×11（4001/4017/6038/6095/6121/
  6411/6413/8502/8504/8506/8508/6133 靜默）＋**4005→6039**（B 需 `register: allSessions`
  ——`_userName` 尋址）；test-room **10.7b 9102**（末位載入者送 9102 ≡ 9100 →
  PLAYING_BUNDLE＋playing 後靜默＝r142 H4/H4b offline 對照）＋**10.9c 3003**（新客端
  →房列表 ≥1×3002）；test-tournament **8371 變體**（payload 不敏感）＋**8409 靜默**。
  **③8370 非 0 路徑演練**：builder −31/−4/−1 三形狀 78B u32 roundtrip（MVP handler
  恆送 0＝線上釘死不變）。**收案後 91 op 覆蓋全 ≥2 層（程式化掃描背書——r147 教訓
  實踐）**。首跑一修：in-memory 路徑缺 v6 表→schema.sql 補建（openInMemory 只跑
  schema.sql）；4005 offline 一修（register 選項）；test-misc 覆蓋掃描抓漏 6133 補上。
  soak **四十三場次**／verify **55 階段**。
  r149 舊庫相容輪（r148 後續自勘誤修復）：**r148 潛在 boot 崩潰實證＋三層修復**——
  舊檔案庫（r148 前 v5 建立·有 characters 等資料）無 team 列 → tournament.ts
  module load teams[0].key **TypeError 崩潰**（node -e 實證 reopen teams=0）。修復：
  **①store 自癒閘**——seedTournamentTeams() 抽出（seedAll 尾呼叫）＋open() 加
  teams-empty gate（COUNT==0 → 補種·其他表資料不動）；**②handler 防禦**——
  teams[0]?.key ?? 0（store 閘前最後防線）；**③wire e2e**——soak-tournament
  **K18**：python sqlite3 刪空 team 列 → boot 不炸 → 8423 → 8367 **N=2 自癒**
  （node+bun 綠）。test-store r149 斷言：legacy reopen 自癒 N=2＋friends 不重灌。
  一修：test-store await-import 非 async 範圍不可用→檔頂靜態 import DatabaseSync。
  soak **四十三場次**／verify **55 階段**。
  r150 盤點輪 VI（r148/r149 兩輪 src 變更後回歸總檔·r136/r138/r141/r145/r147 節奏第六度）：
  **零功能缺失輪**——①**覆蓋矩陣重掃**：91 op 全零 ∅＋單層 ∅（**r148「全 ≥2」宣稱首次
  程式化背書成立**）；②計數四方（43 段/29 支/55 階段/埠至 52784）＋三頭 r149 ✓；
  ③附錄 C 冪等（755/755/34/71）✓；④MD rows 1-196 零重複 ✓；⑤**v6 雙保險一致**——
  schema.sql ↔ store.ts tournament_teams 8 欄全同（程式化比對）；⑥硬編碼殘留——demo
  值僅 seed.ts（tournament.ts 集中化無殘留）✓；⑦fresh/in-memory 種子唯一性（2/2·
  open gate 無重複）✓；⑧log-only 分類器樣本差異（54+31≠91——r128「掃描器會騙人」
  再現；權威計數＝91 op 註冊＋覆蓋 ≥2，分類細分勿跨輪比較）；⑨**沙盒重置第五次**
  （.git 歷史歸零再現——r148 程序重放：fetch＋reset --hard origin·r150 零寫入零損失；
  env 重裝 npm+bun 1.4.5）。鏈時長免全鏈重測——增量算術：soak-tournament 11.4→
  13.1s×2＝+3.4s → 估 1903s＝31.7min·宣稱 ~32min 不變（<0.3% 增量）。
  r151 bench 擴充輪：**bench.py 2b 段 NEW**（tournament/chat handler 鏈 RTT）——r150
  候選三案取捨（event.ts＝純 S→C builders 無 C→S handler·Capstone 重探＝沙盒無反編譯
  素材→bench 擴充為唯一可執行案）：**tour 8423(team-detail key=7)→8367 全列表** ×200
  （store 讀路徑——tournamentTeams() 8367 重組 ×200）p50=**0.18ms** p95=0.39ms；
  **chat 5001(kind0)→5002 lobby 廣播 self-echo** ×200（r143 廣播路徑·3001 進場後）
  p50=**0.16ms** p95=0.22ms。**gate 擴充**（section 5）：tour/chat p50≤5ms（同 ALIVE
  閘慣例——實測 0.15-0.18ms＝27× 餘裕）→ PERF GATE 6 閘全綠。completion ≥98% 閘 ×2。
  bench ~10s→~12s。verify 55 階段不變（bench timeout 180s 裕度足）。
  r152 廣播風暴輪：**soak-lobbycast.py NEW**（~40s，PORT 52790/52794；VERBOSE）——
  **事件驅動** 3002 廣播 per-member 完整性（soak-room D＝3003 請求型突發；事件型
  create/join/leave/dissolve 每事件 broadcastRoomList 的**計數對帳**未釘——風暴下
  丟/多幀＝真 client 房列表漂移）。場景：5 觀察者（純大廳）＋10 專任房主 C01-C10
  ＋漫遊者 A。**L1 建房風暴** ×10 → 每觀察者累計 **55 幀**（1+…+10·全 109B·
  roomKey 10 房唯一）；**L2 join/leave ×15＋final join** → 恰 **310 幀**（每事件
  ＝每房一幀·10 房→10 幀/事件）；**L3 chat 交錯**（A 房內）→ 觀察者恰 10× 5002
  （lobby text c0-9）·A 恰 20×＝room r0-9＋lobby c0-9 **疊加**（_lobbyEntered 永不
  清——room 成員收兩通道；真分離＝**room 廣播不漏 lobby-only**·text 集合強斷言）；
  **L4 解散風暴**（A 離場 10＋C10..C01 9+…+0）→ 恰 **55 幀**；L5 3407＋SIGTERM 0。
  **首跑三修**：①3005 **一用戶一房**（A 連建被拒→專任房主架構）②每事件廣播＝
  **每房一幀**（非一幀——算術 40→310）③5001 textLen 必精確（謊報→text=""＝r143
  K1b 語義·VERBOSE 實錄）＋text 取樣於同一計數 pass（二次讀取=空）。伺服器零修改。
  soak **四十五場次**（30 支＋15 bun 變體）／verify **57 階段**。
  r153 endurance 輪檢輪：**soak-endurance 10min standalone gate 實跑**（r110 建立後
  定期輪檢·不入 verify 電池）——**E1-E7 全綠零 FAIL**：101 cycles/600s（0.17/s）·
  **E1** match_results 50==MATCH_CAP（101 場產出·cap 逐出持續運作）·**E2** mails 4
  bounded·**E3** sessions 3/3 closed·**E4** roomKey 單調 2..102 無重置·**E5** RSS
  drift **+0.9MB**（base 93.6→final 94.5·預算 60——r148 v6 後零洩漏證據）·**E6** db
  156KB（FSRE blob 隨列逐出）·**E7** 全程存活＋fresh login 健康。**r148 schema v6
  零干擾**（tournament_teams 2 行不入耐久週期·檔案有界不變）。node-only gate（r110
  即然——bun 變體未設計）。伺服器零修改。
  r154 盤點輪 VII（r151/r152/r153 三輪後·r136 節奏第七度）：**零功能缺失＝est 訂正輪**。
  ①覆蓋矩陣重掃：91 op 單層 ∅ 全零 ∅（**≥2 維持**）。②計數四方（45 段/30 支/57 階段/
  埠至 52794）＋三頭 r153 ✓。③附錄 C 冪等（755/755/34/71）✓。④MD rows 1-200 零重複。
  ⑤v6 雙保險一致（schema.sql↔store.ts 8 欄）✓。⑥**鏈時長算術對帳**：r145 實測
  1899s＋tournament K16-18（+3.5s×2）＋promote（+5.7s×2）＋lobbycast（+71s×2）＝
  **2060s＝34.3min vs 宣稱 ~33min＝+1.3min 漂移→訂正 ~34min**（r132「時長宣稱是
  漂移熱點」第三度再現——增量段未重測基準的教訓；免全鏈重測＝增量算術有據）。
  ⑦verify est 對帳：audited 2206s＝36.8min vs 宣稱 ~37min ✓。⑧server/src 零變更自
  r149（9befcf9——r150-r153 全為工具/文檔輪）。
  r155 房內對帳輪：soak-lobbycast **L2b 段 NEW**（~14s·併入既有檔零新埠）——r152
  lobby 3002 的房內對應面。**反轉發現：15301 ready toggle 非靜默**（lobby.ts:130
  廣播 6017 kind2 房內全員——test-room 僅用於翻態從未斷言此面）→ **L2b-1**：15301
  ×20 → A/C01 各恰 20× 6017 kind2（6017 kind=u32@0:4 判別）·obs 零 6017（房內廣播
  不漏大廳——r152 真分離語義的房內版）。**L2b-2**：join/leave ×3 → C01 恰 6× 6017
  （3 kind3 除名＋3 kind1 加入）＋**60× 3002＝每事件 10 房×1 幀**（首跑實證反轉——
  lobby-entangled session 每事件收全房條目非單房）。**L2b-3**：A join bundle＝
  [4010, 6017×2, 6030, 6199, 6110]＋10× 3002（16 ops）。首跑一修：L2b-2 斷言
  6→60（實證後定值）。**第六次沙盒重置**（.git 歸零——r148/r155 程序重放：L2b
  編輯備份→fetch＋reset --hard origin（HEAD 34561e2）→回填零損失＋env 重裝）。
  node+bun 全綠。verify 57 ALL GREEN 2328s＝38.8min 零 retries（est ~38min ✓；
  lobbycast 實測 84.5s/83.8s＝r154 71s×2＋L2b 增量 26s→鏈算術 2086s＝34.8min
  vs 宣稱 ~34min→訂正 ~35min——r132 熱點第四度）。伺服器零修改。
  r156 信箱族深挖輪：mailbox 全族盤點（6301/6302/6305/6307/6309/6310/6314/6315/6316/
  6317/6727/6728/6773）＋ r75 不變式對帳 → **兩修復＋註解修×3＋6310 四邊界釘死**。
  **修復 1（洩漏防禦）**：friend.ts 6067/6385 的 6302 禮物庫重建用 `store.mails()`＝全域
  ——addressed 禮物信會洩漏給非收件人 → `mailsFor(me)` 對齊 r75 owner 可見不變式
  （現 seed 禮物信皆廣播＝零可觀察差——潛在面防禦）。**修復 2**：6316 flag 實作＝末筆
  vs 註解契約「首筆」矛盾 → 首筆成功刪除信種類（混合批次 offline 釘死）。
  **註解修 ×3**：club mail「kind=2」→ db kind=6（mailbox.ts mailById/store.ts clubMailById/
  seed.ts Mail 介面——seed.ts 三庫頭正確、三處過期複製；零行為變更）。**6310 四邊界**：
  ①u16 len 謊報→text 截斷至 payload 末端（r143/r152 textLen 語義同族）；②short<39B
  ignored；③to=''→廣播信（mailsFor !m.to——寄件者/任何 session 皆可開、零 6314）；
  ④offline 收件人零通知→該收件人日後 3001 進場 entry 6301 補送（持久化鏈 live 實證）。
  e2e-live **243 checks（+12）×2 × node+bun** 全綠；test-mailbox +4 段（短包/謊報/廣播
  可見性矩陣/offline 持久鏈）node+bun 全綠；compose→delete 釋放 id＝雙跑冪等。
  typecheck 0。smoke 15 套 ×2 全綠。verify 57 ALL GREEN audited 2249s＝37.5min 零
  retries（est ~38min ✓；e2e live 31.7s/29.9s＝+12 checks 增量 ~7s→鏈算術 2093s＝
  34.9min 仍在 ~35min 免訂正）。首跑 soak-frag P0 暫態（server up 連線拒絕 60.7s
  rc=1——重跑全綠零重現＝r152/r154 暫態同族）。
  r157 盤點輪 VIII（r136 節奏第八度·九批次）：**零功能缺失＋第七次沙盒重置恢復**。
  ①覆蓋矩陣：98 registered ops（96 literal＋computed 32118＋ALIVE）程式化 ≥2 層全數
  成立。②計數四方＋三頭 r156 ✓（「231」殘留 ×3 皆歷史輪段）。③附錄 C 冪等 ✓。
  ④§14 rows 集合 {1..203}\{90,104} 零重複零缺失（101-106/116 晚補亂序＝歷史布局）。
  ⑤v6 雙保險 8 欄一致 ✓。⑥鏈算術 2086s＝34.8min vs ~35min 免訂正（e2e +7s 屬
  verify 不入 soak 鏈）。⑦verify est：audited 2249s＝37.5min ✓。⑧r156 src 變更面：
  store.mails() 殘餘＝僅 store 內部；唯一 C→S u16-len 讀（6310）clamp ✓；6316 首筆
  flag 現地 ✓。⑨**第七次沙盒重置**（盤點 B6 發現 HEAD＝f599c4d 歸零——程序重放
  fetch＋reset --hard origin（f0e138c）→四 commit 零損失＋npm/bun 重裝＋typecheck 0）。
  verify 57 ALL GREEN audited 2250s＝37.5min 零 retries（est ~38min ✓；與 r156 2249s
  一致——live 31.7/31.6s 確定性增量）。
  r158 公會族深挖輪（r156 模式套用）：guild/club 全族盤點（6440/6441/6443/6444/6446/
  6450/6451/6452/6453/6456/6457/6009）→ **零修復＝邊界釘死輪**（r76 不變式全數成立：
  myClubId 排除 seed 42／id MAX+1 ≥4000 線性探測 r114／唯一成員離開連會刪／cstr clamp
  無 OOB；club mail 6727 全域可見＝seed-only 路徑無 recipient 欄位——無 r156 型洩漏
  可修）。**新釘死 ×5**：①6450 reject 邊界（空名/短<17B 零回幀）②同名雙建
  （clubs.name 無 UNIQUE→id 相鄰 MAX+1 43→44）③多重會籍矩陣（同用戶雙建成立；
  myClubId rowid DESC＝最新會籍勝出；退最新→舊會浮出；逐一退會→各會連刪）
  ④無會籍 6452→removed=false 仍回 6457 kind0 ⑤live 冪等鏈（pre-cleanup 雙退→
  建/雙建/退×2/noop→seed 復原雙跑 id 43/44 確定性）。e2e-live **251 checks（+8）×2 ×
  node+bun** 全綠；test-guild 深挖段 node+bun 全綠；typecheck 0。verify 57 ALL GREEN
  audited 2248s＝37.5min 零 retries（est ~38min ✓；連三輪 37.5min——live 32.5/32.7s
  ＝+8 checks 增量 ~1s）。
  r159 三維盤點輪（用戶指定缺失/疑慮/硬編碼交叉盤點·r136 第九度內容級）：**一修復＋
  文檔對帳 ×4**。**硬編碼維**：r147 軸違反掃描——**MVP_ACCOUNT/MVP_WALLET NEW**
  （auth 1004 內联 100000＋roomView 6077 內联 100000/50000 雙處→seed 集中，值不變
  零行為差；rooms capacity/subMode＝RE 語義、config r82 集中、其餘乾淨）。**疑慮維**：
  src markers 14 處全數 inline 文件化（皆已釘入 §15.1 #5/§15.5 #4）。**缺失維**：
  §13.4「未做」三行過期訂正（item 6 全數已實作 r79/r37/r33；item 7＝76 上線＋
  builder-only 群＋9111/9132 零 builder 真殘餘；item 10＝r73 已實作＋6350 文件化不送）；
  §15.3 #1 live 主鏈 229→**251** 對帳。log-only＝r146 基線 27 op 維持。
  verify 57 ALL GREEN audited 2249s＝37.5min 零 retries（est ~38min ✓；連四輪 37.5min）。
  r160 三軌接線輪（r159 候選全數執行）：**①9171/9177 比賽內字典接線**——三開賽路徑
  （9100/9102 bundle＋rejoin restore）廣播空示範字典（N=0/A=0/B=0＝15014/5555 同族
  零發明；RE：客端收畢置 state+6612=1）→ **playing bundle 11→13 幀**（8304,7071,
  9171,9177,6140…8072；FSRE 記錄 13 幀）；**②5001 深挖**——kind 表 RE 定案 0/2/3/12
  （r159 候選「4/5」不存在據此修正）＋**server 0x400 clamp NEW**（r77 RE 輸入上限
  mirror，kind3/一般雙路徑）＋e2e kind12→kind4 隊伍 pin（客端團隊過濾 RE 背書）＋
  0x400 邊界/超限截斷 ×2 端；**③GameEND 四變體演練**——8064/76 生產已釘；8107/201
  無 server 觸發源 RE→codec 直送演練（test-room：[8064,8107,76,201] 皆空 payload
  wire 實證）；8306/8309 仍 builder-only（觸發源無 RE＝零發明底線）。附帶：e2e 同
  進程雙 run＝P2P UDP peer 表殘留暫態（fresh server ×2 全綠——r152 同族）。typecheck 0
  ／smoke 15 套 ×2／e2e-live **257 checks（+6）** fresh node+bun 全綠／test-room ×2。
  **+2 幀漣漪全板同步（verify 追補）**：第一次 verify 捉 soak 群殘留 11/19 幀期望
  （掃描漏網——期望式三形態：PLAYING_BUNDLE 常數/串接式 [8304,7071]+…*2/*4/直接
  字面）→ **10 soak 檔同步 13 幀**（auth/bun/concurrency 21 幀/config/fuzz/endurance/
  ghost/ghostchurn/hsweep/match/mixed/restart 12 處）＋soak-match S5 比對窗 11→L=len
  修復（首跑 0/50 真因）→ verify 重跑 **57 ALL GREEN 2330.5s＝38.8min 零 retries**
  （soak-match 120.5s／concurrency 28.3s 正常檔位）。教訓：框架插入後期望式掃描
  須覆蓋「常數＋組合式＋訊息字串」三形態，grep 單 pattern 不足。
  r161 第十度盤點＋guild 深挖輪：**①未實作軸**——src 34 builder 逐一 cross-ref send
  站（regex 兩類噪音修正：bundle 陣列派發/註解命中）→ **18 builder-only op** 全分類
  → **9111/9132 builder NEW**（§9.8 逐欄：9111=91+4N CharacterInfo／9132 38B＋37B
  NPCMove）＋**builder-only 18 op wire 演練**（test-room r161 block＋test-guild
  6453/6457 kind0–4——r160 GameEND 慣例；生產時機全留 §15.5 零發明）；
  **②guild 功能修復**——**6444 搜尋過濾 NEW**（store.clubSearch(filter) LIKE 參數化，
  舊全清單回傳＝缺口）＋**6440 加 6443**（r76 RE：清單/翻頁 → ClubList this+58 清單
  唯一重建源；保留 6446+6441）；**③疑慮軸** markers 15 處全既有文件化（零新增）；
  **④硬編碼軸** r161 新碼零魔數；**⑤doc 訂正**——§15.2 #1 商城「空窗」翻案（清單＝
  client 本地 ItemShop.txt/XML；server 無商城清單 S→C RE）＋§15.2 #2 開窗訂正。
  typecheck 0／smoke 15 套／e2e-live **259 checks（+2）**／test-event/test-guild/test-room 全綠。
  verify 57 ALL GREEN **2275.1s＝37.9min** 零 retries（**第 8 次沙盒重置**——r161 commit 期
  偵測 git 歷史歸零 push rejected；r148/r155/r157 程序重放：r161 diff 提取 600 行 patch→
  fetch→reset --hard 3b50d47→apply→npm install＋bun 1.4.5（npm registry）重裝→三套重驗
  →重 commit 5ab70ea 零損失）。
  r162 LIKE 逸出修正＋營運對帳輪：**真 bug 修**——r161 `store.clubSearch(filter)` LIKE
  過濾未逸出 SQL 萬用字元（club 名含 %/_ 搜尋語意錯）→ `ESCAPE '\'`＋filter 逸出
  （原廠 C 端＝字面子串比對 RE 對齊）；test-guild +4 斷言＋e2e +5 probes（'L_b%'
  club／'_' literal／no wildcard match）→ **264 checks（+5）**。**營運對帳**：bench
  重跑 6 閘全過（r160/r161 後複驗）；ROADMAP 守則行訂正（r70 期 14 套/195 殘留）；
  P3 #17 ENet shim＝唯一未勾項（沙盒外維持）；覆蓋矩陣重掃零單層 op。
  verify 57 ALL GREEN **2270.4s＝37.8min** 零 retries。
  r163 第十一度盤點＋u8 上限防護輪：**變長清單 builder 計數欄寬度 vs 資料源無界性系統
  掃描**（新軸）——6300/6773/8322/8367＝u32 安全；**6443＝u8 真溢出面**（clubs 無界：
  6450 每用戶建會、id=MAX+1 非 u8 池）→ **6443/6441/6301/6302 slice(0,255) 防護**
  （mails 結構性 ≤255＝u8 id 池 r104·6443 為真修）；test-mailbox 260 假信斷言＋
  test-guild 260 會實測（n=255·payload 1+255×26+1）。**計數三重核清**：AST 56 列表
  ＋inline replay:bun＝57 階段 ✓（summary 58 線＝+bootstrap）；OPERATIONS §8 retries
  列表補 bench（r122 起即 retries=1 漏列）；opreg 887＝全層註冊表（98 registered 口徑
  audit 背書）。其餘軸乾淨（markers 15 既有／新碼零魔數／ENet shim 唯一未勾項）。
  verify 57 ALL GREEN **2379.6s＝39.7min** 零 retries。
  r164 第十二度盤點＋遏制面稽核輪：**新軸＝handler 異常遏制面**——三入站面逐一實證：
  主 TCP router r104 try/catch＋r117 速率閘／P2P onDatagram r105 try/catch／Observer
  dispatch 各 case 長度守衛＋innerDecompose total（TcpSession.onWire 無 catch＝observer
  自有 dispatch 唯一裸路面——逐 case 全守衛無缺口）。5001 kind12 走共用 textLen 路徑
  ＝0x400 clamp 一處覆蓋三 kind（r160 無漏）。增量掃描（r160b→r163b）零魔數；TODO/
  FIXME 5 命中全為文字 ID/命名/dbg 文案零真 marker；fuzz＝every op 覆蓋 6444 LIKE。
  **第 9 次沙盒重置**零損失恢復（新版程序：工作樹內容標記驗證→fetch→reset --hard
  1f96201→npm/bun 1.4.5 重裝→tc 0＋smoke 15）。
  r165 第十三度盤點＋出站資源上限輪：**新軸＝出站面**（入站遏制 r164 已綠）兩缺口實證
  ＋修復——**①TCP slow-consumer**（write callback 無 writableLength 檢查＝廣播風暴＋
  不讀 client 無界緩衝 OOM）→ `config.tcpWriteBufferCap` 1MB＋TcpSession 第 6 參
  slowCheck（out() 統一出口＋**dead 旗標 send 早退**——首版缺 dead 被自寫測試捉出）
  ＋index/observer 接線；**②P2P peers Map 無界窗**（join 在 rate 閘前＝spoofed
  unique-source flood 30s 窗無界）→ `config.p2pPeerCap` 512＋join 超限丟新 peer。
  test-room slowCheck 單元＋test-p2p 段 9（cap 3：註冊 3/丟 1/既有可通訊）；
  OPERATIONS §3 常數表 +2。
  verify 57 ALL GREEN **2331.7s＝38.9min** 零 retries。
  r166 第十四度盤點＋DB 無界成長面輪：**新軸＝DB 表生命週期**（r164 入站/r165 出站後
  第三資源面）——err/anticheat ring 100 ✓／match_results 50 ✓／mails u8 池 ✓／
  rooms 等零運行時 INSERT ✓／accounts＝upsert keyed by name（accepted growth 文檔化）／
  **sessions＝唯一真無界**（每 login 一列、close 只 UPDATE）→ **`Store.SESSIONS_CAP`
  500**＋insertSession 後 pruneSessions（保最新 500 by rowid；online 列永不淘汰＝
  alive-kick 依賴）；test-store r166 段（520 closed＋1 online→恰 501＋sx-live 存活
  ＋rowid ASC 最早保留 sx20）。**第 10 次沙盒重置**（差異化形態：server 檔＋WIP 倖存、
  MD 回捲、node_modules 殘缺）——reset --hard＋checkout MD＋四處編輯重放零損失。
  verify 57 ALL GREEN **2347.1s＝39.1min** 零 retries。
  r167 第十五度盤點＋未知面＋整理輪：**未知軸 NEW**——MD「未知/未解/未定/未錄」marker
  全掃（21 處）全數歷史 row／§15.1 #5／§15.5 清單內＝零孤兒未知；runtime unknown-op
  面＝no-handler dbg 路徑（r147 行為）＋附錄 B client 發送清單完備＝真 client 零未知
  C→S。**整理軸**：全 src export 掃描（同檔噪音剔除）→ **`auth._internals` 死代碼移除**
  （login builders 住 login.ts、tests 直接 import——re-export 無人消費）；餘 single-file
  exports＝builder drill 慣例保留、LOGIN_RECONNECT_ALT＝文檔化保留（r61）。**終審**：
  MD rows 1..213 完整零重複、coverage 零單層、markers 15 既有、r167 新碼零魔數。
  **終審電池**：verify 57 階段 ALL GREEN **2273.9s＝37.9min** 零 retries（live ×2 node＋
  live:bun ×2 bun server）；e2e 264 checks fresh node ×2 事前再驗全綠。
  r168 第十六度盤點＋codec 帳面封案輪：**硬編碼軸**——src 全量 literal 再掃（31 檔·註解/
  字串剝離）＝**零未歸檔魔數**（row 185 r168 再認證）。**缺失軸**——**§15.1 #8 封案**：
  §3.1 codec struct 84 列 vs coder.ts 逐列核銷——功能列 22 全數對照實作（tag/keys/seqs/
  增量 8·len=0 仍 advance）；常數列 62＝+4/+8 `enabled`＋+24 SetServerKey 副產品未用＋
  59 client 內部零角色（§3.1 尾註落筆）＝沙盒內 codec 面零未實作。
  **終審電池**：verify 57 階段 ALL GREEN **2291.7s＝38.2min** 零 retries＋e2e 264 checks
  fresh node ×2（首次運行 soak-frag 環境暫態 FAIL→standalone 全綠→重跑 ALL GREEN；
  第 12 次沙盒重置＝r168 文檔 patch 收割重放零損失）。
  r169 第十七度盤點＋電池覆蓋完整性輪：**真間隙封閉**——`reference/codec_selftest.py`
  （Python 參照編解碼器自檢＝TS selftest 源頭對照：handshake＋round-trip 6000 包＋tag
  負測試）**不在電池**→接入 verify＝`codec-selftest`（1.0s）→**58 階段**；豁免對帳
  （soak-endurance standalone 文檔化 ✓／curated.py 經 audit 接線 ✓／工具類 ✓）＝
  **零未接線測試資產**；**audit 2b 語義 bug 修復**（git diff→regen 冪等快照比對——
  mid-round 未 commit 編輯不再誤傷，「回填前 1 FAIL 預期」workaround 除名）；
  verify docstring 補全＋audit 檢查數訂正 8。**終審電池**：verify **58 階段** ALL GREEN
  **2271.6s＝37.9min** 零 retries（codec-selftest 0.9s 首跑入電池）＋e2e 264 checks
  fresh node ×2 全綠。
  r170 第十八度盤點＋UDP/P2P 專軸輪：**72 op 對帳唯一漏網 1300（球體陣列）補列 relay**
  （r49 表無 →NOP 標記＝轉發模板；ball sync 不轉發＝真實缺陷）＋**1245 接線 shotTimer=0**
  （RE 直證 this+192=0；sub_A59150 body 未錄＝零發明）＋**sweep 清理 peerRooms**（逾時殘留
  綁定污染面）＋test-p2p §10 四探針（1300／1245／oversized raw 17000B 容量閘／綁定清理）；
  oversized＝decompose 容量閘前置守衛＝EMSGIZE 面由構造封閉；football host lifetime
  deviation（每場 vs 常駐）＋room-binding 生產未接線＝文檔化（§10.2 r170 註記）。
  **終審電池**：verify **58 階段** ALL GREEN **2345.2s＝39.1min** 零 retries＋e2e 264
  checks fresh node ×2 全綠。
  r171 第十九度盤點＋觀戰/回放通道專軸輪（三運輸面收尾——r164 TCP／r170 UDP→本輪觀戰）：
  **observerConnCap=512**（observer 無 ALIVE 驅逐＝開放連接洪泛唯一無界面；r165 同族；
  超限握手前 destroy）＋**9004 邊界精確化**（>=9→>=10 最小合法 inner；行為不變）＋
  test-observer §7 四斷言；對帳全綠（9000/9002/9004/9009 接線、9001 無 server 發送點、
  recordCap shift＝r137 行為、replay Map 零殘留）。
  **終審電池**：verify **58 階段** ALL GREEN **2273.1s＝37.9min** 零 retries＋e2e 264
  checks fresh node ×2 全綠。
  r172 第二十度盤點＋啟動/關閉生命週期面輪：**主 listener＋observer fail-fast 接線**
  （r112 P2P 同語義——EADDRINUSE/無效埠＝exit(1) 可觀測，非 uncaughtException）＝
  **三 listener 行為對齊**；shutdown 補 replayer.stop()；soak-config **X4**（OBSERVER_
  PORT=PORT 碰撞）＋docstring X3 行訂正；X1-X3 相容再認證＋第 14 次沙盒重置零損失
  （WIP 三檔備份重放）。**終審電池**：verify **58 階段** ALL GREEN **2327.0s＝38.8min**
  零 retries＋e2e 264 checks fresh node ×2 全綠。
- **剩餘（超出沙盒範圍，見 §15/§15.5）**：真 client 的 ENet/RakNet shim、真 db 資料落地
  （只需換 store.seedAll() 來源）、P2P 欄位遊戲語義命名與殘餘低信心欄位值
  （8006 多欄／6740/8072 組隊記錄／6135／9265——均需實機錄包，§15.5）。
