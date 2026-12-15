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
npm start                    # Node 22（--experimental-strip-types）：TCP 52200＋P2P UDP 52201＋觀戰 TCP 52202
npm run start:bun            # 或 Bun 1.4.5（同代碼零改動；藍圖 TS 7.1 + Bun 1.4.5 已實證）
npm run smoke                # 15 套 offline suites（selftest/integration/各族 unit tests）
python3 e2e-live.py          # live E2E 264 checks（需 server 已啟動；冪等可重跑）
```

原版 client 連入：host 指向本機 52200 即可走完 entry bundle；P2P/觀戰埠由 server 自動配置（主埠＋1/＋2）。

## 現況（r187）

- **wire 定案**：四大分派器 payload 級全量——遊戲 87 組（A.1.1）、P2P 72 op（A.4，u32v＝u32）、
  房間 ~60（A.2）、大廳 62（A.3 cmp 樹）＋登入層 7；MVP 發送的 35 個 S→C opcode 全數有
  client 分派器綁定（零發明）；C→S 註冊 98 op；殘餘語義僅 §15.1 低信心清單（均已證實無害
  或需實機值）。
- **server**：zero-dependency TypeScript（node:net＋node:sqlite）；db schema v3＋seed 載入器；
  比賽落庫（8499＋觀戰 9004；FSRE v2）；重連族（ghost＋同帶二登 kick −18）；ALIVE 生命週期；
  防作弊鏈（7071→7072→7043）；密語路由；好友/信箱/公會/錦標賽寫操作全持久化；
  三 listener fail-fast；三運輸面遏制閘對齊（ALIVE kick／P2P peerCap 512＋sweep／觀戰
  observerConnCap 512／出站寫緩衝 1MB／TCP 速率 2000/s／DB cap 全數有界）。
- **測試板**：`npm run verify` 一鍵總閘 **58 階段** ALL GREEN 慣例（~38min 零 retries——
  typecheck＋smoke node/bun＋audit 8＋bench 6 閘＋replay＋fsdissect＋codec-selftest＋
  自管 soak ×42＋live ×2 node/bun＋alive/p2p/kick）＋e2e-live 264 checks 冪等 ×2＋
  四十五場次 soak＋endurance 10min standalone＋audit_docs 11 檢查＋TOC 15/15 程式驗證。
- **史略**：r1–r36 wire 逆向＋MVP 骨架；r37–r70 分派器全量＋語義深挖；r71–r100 Server 2.0
  （持久化/寫操作/防作弊/回放器）；r101–r130 驗證電池與運維體系；r131–r166 深度強化＋
  遏制面（含真 bug #9 ring 溢位修復）；r167–r173 未知面/codec 帳面/電池覆蓋/三運輸面收斂
  ——逐輪全錄見 `FREESTYLE_PACKET_PROTOCOL.md` §14 rows 1..220（開頭附時代索引）。
  r174 導航強化／r175 命名權威完整性（8497/8498/1039 補名→附錄 C 758 rows）／
  r176 schema 真值＋audit check 9（schema.sql↔store DDL 19 表契約守衛）／
  r177 握手/加解密專軸（黃金向量跨語言釘死 codec_golden.json＋§3.2 公式三錨）／
  r178 終盤四維全掃描再認證（埠矩陣/未知/魔數/coverage 全綠·零 src 變更）／
  r179 P2P/內層黃金向量跨語言釘死（p2p_golden.json 9 fixtures＋audit check 10）／
  r180 內層 seeded 跨語言模糊恆等錨（300 條 LCG 流同 sha256）＋soak-ghost 45s 防暫態／
  r181 fsdissect×黃金向量三角驗證（RE 解剖器三方 wire 互證·60 斷言）＋observer 45s／
  r182 TCP 加密面 seeded 跨語言模糊恆等錨（400 步交錯流同 sha256）／
  r183 fsdissect 三角驗證延伸至 P2P 面（三方互證兩面齊·67 斷言）／
  r184 終盤六批次再認證（六維全綠·零 src 變更）＋§14 時代索引八段全＋soak-frag 三層
  防暫態硬化（free_wait 探測訂正＋F2「恰一 loser」不變量）／
  r185 free_wait 探測訂正全域統一（26 支 soak 腳本）＋mixed 並行連線重試化／
  r186 命名權威單源修復（opreg 補齊 74 op）＋audit check 11 覆蓋契約／
  r187 TCP 面 seeded 三角延伸（三角矩陣全格收口·78 斷言）。
  verify 58 ALL GREEN
  2714.7s＝45.2min 零 retries（r187 終審電池）＋e2e 264 checks fresh node ×2 全綠。
  verify 58 ALL GREEN 2346.1s＝39.1min 零 retries（r174 終審電池）＋e2e 264 checks
  fresh node ×2 全綠。
- **Server 2.0 進度**：P0 全數收案（r71 骨架＋r74 log 分級）；P1-6～11 全數收案
  （r73 好友/r75 信箱/r76 公會/r77 密語/r79 房間狀態機/r80 防作弊）；P2-12～15 全數收案
  （r81/r83/r84/r85）；P3 工具鏈 #16 收案（r86–r90 fsdissect 閉環）——**#17 ENet shim 為
  唯一未收案**（沙盒外，§15.5）；細節見 `server/ROADMAP.md`。
- **殘餘工作**：全部在 MD **§15.5** 實機錄包作業清單＋**§15.6** 逐項執行劇本（六項：
  P2P 欄位語義、RakNet 0x0A、ENet 週期、低信心欄位群、真 db 值、db 整合檢核）。

## 沙盒邊界

真 client 的 ENet shim、真 db 資料、低信心欄位語義需實機錄包——作業清單見文檔 **§15.5**。
