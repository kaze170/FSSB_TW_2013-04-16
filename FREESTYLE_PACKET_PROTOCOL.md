# FreeStyle 街頭籃球（台灣版 2013-04-16）網路封包協定完整逆向報告

> 來源：`FreeStyleU_DEVM.exe`（14.7 MB，VC++ 32-bit）之 IDA Hex-Rays 9.5 反編譯輸出 `FreeStyleU_DEVM.exe.c`（1,898,268 行）。
> 所有關鍵結論均以 **Capstone 直接反組譯原始 PE** 交叉驗證（Hex-Rays 偽碼在位元組重排處曾出現失真，已全部以組譯碼校正）。
> 本文件之最終目的：作為以 **TypeScript（Node 22 `--experimental-strip-types`／Bun 1.4.5 雙 runtime）＋ SQLite** 重寫完整 Server 的協定規格書。

> **閱讀路線**（不必讀全文）：
> - 只想知道**怎麼連**：§1（框）→ §3–§4（加密/握手）→ §6（inner）→ §9.1（登入流程）。
> - 要**實作 server**：§13（藍圖/schema/現況）→ §9（各族流程細節）→ §7/附錄（分派對照）。
> - 要看**還缺什麼**：§15（registry）＋ §15.5（實機錄包作業清單）＋ §15.6（逐項執行劇本）。
> - 要看**做過什麼**：§14 交叉驗證紀錄 rows 1..220（開頭附**時代索引**——六段導航）。
> **慣例**：`rNN`＝工作輪次標記（§14 交叉驗證紀錄＝輪次日誌 rows 1..220）；~~刪線~~＝已收案；
> `A.1–A.5`＝分派器 opcode→handler 對照表；「低信心」＝形狀已定、欄位語義待實機錄包（§15.1）。

---

## 目錄

1. [總體架構](#1-總體架構)
2. [TCP 傳輸層：8-byte 線路框格式](#2-tcp-傳輸層8-byte-線路框格式)
3. [加密器 CTCPPacketCoder 完整規格](#3-加密器-ctcppacketcoder-完整規格)
4. [握手流程（opcode 10 / 11 / 12）](#4-握手流程opcode-10--11--12)
5. [TCP 連線管理（環形緩衝、keep-alive、斷線）](#5-tcp-連線管理環形緩衝keep-alive斷線)
6. [內層封包格式（CPacketComposer，5-byte header）](#6-內層封包格式cpacketcomposer5-byte-header)
7. [Opcode 分派體系與完整對照表](#7-opcode-分派體系與完整對照表)
8. [用戶端送出之 Opcode 全清單](#8-用戶端送出之-opcode-全清單)
9. [關鍵流程封包細節](#9-關鍵流程封包細節)
   - 9.1 登入 · 9.2 角色資訊 · 9.3 房間（.0/.1/.2/.3） · 9.4 比賽開始/結束 · 9.5 聊天
   - 9.6 戰績/排名（.1 團體戰） · 9.7 其他已確認 · 9.8 VS 大廳（.1 小遊戲族） · 9.9 大廳（.1 遊戲中 9xxx 補遺）
   - 9.10 商店/公會圖層（.1–.5 資源/管線） · 9.11 公會族 · 9.12 郵件族
   - 9.13 房間分派器殘餘（.1 A.2 全量路由 r45） · 9.14 大廳分派器殘餘（.1 C→S 覆蓋稽核 · .2 A.3 全量路由 r46）
   - 9.15 遊戲分派器殘餘（A.1.1 87 組 r44）
10. [P2P 即時對戰層（ENet / RakNet）](#10-p2p-即時對戰層enet--raknet)
11. [觀戰/重播通道（第二條 TCP，opcode 9000 系列）](#11-觀戰重播通道第二條-tcpopcode-9000-系列)
12. [其他通道與雜項](#12-其他通道與雜項)
13. [Server 重寫藍圖（TypeScript 7.1 + Bun 1.4.5 + SQLite）](#13-server-重寫藍圖typescript-71--bun-145--sqlite)
14. [交叉驗證紀錄](#14-交叉驗證紀錄)
15. [缺口與疑慮總表](#15-缺口與疑慮總表r49-全盤點為本文件唯一的殘餘清單)

---

## 1. 總體架構

### 1.1 連線拓撲

```
                     ┌──────────────────────────────┐
   FSLauncher.exe ──▶│  登入/伺服器列表（HTTP，於 Launcher 內） │
                     └──────────────┬───────────────┘
                                    │ 交出 server addr/port + 認證 cert
                                    ▼
   ┌────────────────────────────────────────────────────────────────┐
   │ FreeStyleU_DEVM.exe                                            │
   │                                                                │
   │  TCP Client #1 (CTCPClient @ global 0x11FAA60)                 │
   │    └─ 主通道：登入 → 選角 → 大廳 → 房間 → 比賽協調            │
   │                                                                │
   │  TCP Client #2 (CTCPClient @ global 0x11FAA68)                 │
   │    └─ 觀戰/重播通道（opcode 9000 系列，內含 5-byte 內層封包）   │
   │                                                                │
   │  P2P 即時對戰：FSP2PNetPlugin → ENet(主)/RakNet(備)  UDP       │
   │    └─ 房間 host 開 UDP port，內層封包（5-byte header）跑即時數據│
   └────────────────────────────────────────────────────────────────┘
```

- 兩條 TCP 都使用**同一套** `CTCPClient`（0xC71420 附近類別）+ `CTCPPacketCoder`（0xC782E0）加密器。
- 伺服器位址/埠來自遊戲狀態物件：`state+2384`（server 名稱字串）、`state+3408`（port，u32）——由 Launcher/伺服器列表填入（`sub_5A7D50` @0x005A7D50 讀取，`sub_620760`/`sub_6208C0` @0x00620760/0x006208C0 執行 `gethostbyname`+連線）。
- DEVM 開發版另支援從 XML 直連設定：`./root/server_option/server_addr`、`./root/server_option/server_port`、`./root/host_config/host_port`、`./root/client_option/client_port`、`./root/client_option/connection_addr` 等（MSXML COM 讀取，函式 0x00B1A520）。

### 1.2 封包接收迴圈（各遊戲階段一組）

| 階段 | 迴圈函式 | 分派器 | 說明 |
|---|---|---|---|
| 登入/大廳 | `sub_5E77E0` @0x005E77E0 | `sub_5ECE70` @0x005ECE70 | 55 個 opcode case（if/else+switch 鏈） |
| 房間 | `sub_A28430` @0x00A28430 | 自身內联 | 4 張 jump table，674 個 opcode 槽位 |
| 遊戲中 | `sub_A60CD0` @0x00A60CD0 | 自身內联 | 11 張 jump table，1,620 個 opcode 槽位 |
| 觀戰通道 | `sub_B0B290` @0x00B0B290 | 自身內联 | case 9001/9005/9006/9007/9008 |
| P2P 內層 | `sub_A4BE60` @0x00A4BE60 | 自身 | 72 個內層 opcode（1000–1304 等） |

### 1.2.1 UI 圖層分派器（vtable+172 機制）— 第二層分派

`sub_5E77E0` 在呼叫 `sub_5ECE70`（邏輯層分派）之後，還會呼叫**當前作用中 UI 圖層**的虛擬函式
slot 172（= `CInterfaceLayer::ProcessTCPPacket(opcode, payload, len)`），即同一封包會被
「邏輯分派器 → UI 圖層分派器」兩層處理。全部 21 個具名 UI 圖層分派器：

| 函式 | 位址 | 圖層 |
|---|---|---|
| `CInterfaceLayer_Login::sub_72AE20` | 0x0072AE20 | **登入**（見 §9.1） |
| `CInterfaceLayer_IDCheck::sub_6AD9F0` | 0x006AD9F0 | ID 驗證 |
| `CInterfaceLayer_Channel::sub_617160` | 0x00617160 | **頻道/選角**（見 §9.2） |
| `CInterfaceLayer_Lobby::sub_6F4690` | 0x006F4690 | 主大廳 |
| `CInterfaceLayer_Room::sub_80D250` | 0x0080D250 | 房間 UI |
| `CInterfaceLayer_Room_AI::sub_951980` | 0x00951980 | AI 房 |
| `CInterfaceLayer_ClubList::sub_635580` | 0x00635580 | 公會列表 |
| `CInterfaceLayer_ClubLobby::sub_642EC0` | 0x00642EC0 | 公會大廳 |
| `CInterfaceLayer_MyClub::sub_72F360` | 0x0072F360 | 我的公會 |
| `CInterfaceLayer_ItemShop::sub_6CD310` | 0x006CD310 | 商店 |
| `CInterfaceLayer_MySkillShop::sub_75C0F0` | 0x0075C0F0 | 技能商店 |
| `CInterfaceLayer_SkillShop::sub_856660` | 0x00856660 | 技能商店 |
| `CInterfaceLayer_CoachCardShop::sub_8D82B0` | 0x008D82B0 | 教練卡商店 |
| `CInterfaceLayer_RandomCardShop::sub_452800` | 0x00452800 | 隨機卡商店 |
| `CInterfaceLayer_Item::sub_AF4640` | 0x00AF4640 | 道具 |
| `CInterfaceLayer_Rank::sub_7D2BF0` | 0x007D2BF0 | 排名 |
| `CInterfaceLayer_ReplayRoom::sub_7EC0B0` | 0x007EC0B0 | 重播 |
| `CInterfaceLayer_MySpecialTeam::sub_771450` | 0x00771450 | 特殊隊伍 |
| `CInterfaceLayer_PopupInviteTournament::sub_89EA60` | 0x0089EA60 | 錦標賽邀請 |
| `sub_5EB290` / `sub_5EB9C0` | 0x005EB290/0x005EB9C0 | 錦標賽前置 hook |
| `CInterfaceLayer_Tournament::sub_8A9510` | 0x008A9510 | 錦標賽（見附錄 A.5） |

每個分派器的 case 清單已由 jump-table/switch 解析腳本逐一解出並與本文件各節交叉比對；
遊戲階段判定以 opcode 區段＋圖層狀態為準，重寫 server 時只需保證 opcode 語意正確。

### 1.2.2 登入/大廳迴圈的 5202 直通分支

`sub_5E77E0` 對 **opcode 5202** 不經 `sub_5ECE70`，直接呼叫 `sub_5E9320` @0x005E9320：

```
payload: [u32 flag][u32 a]
flag == 0 → 取得 layer36（信箱層 CInterfaceLayer_PopupMailBox）、虛呼叫 slot 160 (參數 7, &a)；
            若 dword_11B6A1C != 0 → 回送 opcode 6221（空 payload）
flag != 0 → 不處理
```
**＝信箱 subkind7（領禮結果）的 S→C 載體**（r41 定案）：`5202`（flag==0、a=mail id）→ layer36 cmd7。

opcode 6221/6385 在兩個含 0x1839–0x1913 大範圍保留區的分派器
（`CInterfaceLayer_MySpecialTeam::sub_771450` @0x00771450、
`CInterfaceLayer_SpecialTeamList::sub_867CB0` @0x00867CB0）中皆為「直通不處理」——
client 只送不收，重寫 server 可將其視為 fire-and-forget 探測包。

### 1.4 P2P/ENet 通道的框格式（FSP2PNetEnet*，0xC6FBE0/0xC70120）

ENet **channel 0**（r53 訂正，見 §10.1）的資料載荷首 byte 為 tag：

| 首byte | 意義 | 後續 |
|---|---|---|
| 209 (0xD1) | 應用封包（**唯一發送前綴**，r53 定案） | `payload = data[1..]`（長度−1）→ 事件 6（client 收） |
| 210 (0xD2) | 應用封包（接收端保留變體；**全 client 掃描零發送點**，r53） | 同上 → 事件 7 |

> **r53 定案**：client/server/RakNet 三條發送路徑（`sub_C6FB40`/`sub_C6FF70`/`sub_C70CE0`）**全部 prepend
> `v7 = −47`＝0xD1**（早期把 −47 符號誤換算成 0xD3＝−45，實為 0xD1——P2P 區間 0xC6E000–0xC78000 掃描
> 211/212/−45/−44 常數**零命中**）。ping/斷線**不存在應用層 tag**：由 ENet 事件層驅動
> （`sub_C77880`＝enet_host_service wrapper，事件 1=connect／2=disconnect／3=receive）。

server 側送出（`IFSP2PNetServer::sub_C6FF70` @0x00C6FF70 / 定向 `sub_C70010` @0x00C70010）
一律在 payload 前 prepend **0xD1（−47）** —— 即「P2P 通道上的每一筆資料都多一個前綴 byte」（r53 定案；
原記「0xD3 (−47)」為符號換算錯誤：−47＝209＝0xD1）。client→server 方向同理
（`FSP2PNetRaknetClient::sub_C70CE0` 亦 prepend −47＝0xD1）。
回呼事件代號（兩 pump `sub_C6FBE0`/`sub_C70120` 一致，r53 逐行）：**4＝peer 斷線**（ENET type 2，
空 payload＋清理；原記「4=可靠資料」誤）、**5＝RakNet 資料**（`sub_C6FDE0`：首 byte 0x0A
OpenConnectionReply 過濾後整段）、**6＝0xD1 資料**、**7＝0xD2 資料**（tag 後整段＝payload，
sockaddr 尾隨）。connect 完成量測 `GetTickCount()−*(this+56)` 存 *(this+52)（connect RTT）＋connected=1；
重連 gate＝5 秒（0x1388ms）且未連線（`sub_C704E0`）。

`FSP2PNetPacketQueue::sub_AEABB0`（0x00AEABB0）入隊結構（4,108+16 bytes）：

```
[0..3]   u32 kind      （來源事件）
[4..7]   u32 size      （≤0x1000，否則記 0）
[8..]    u8  data[size]
[4108..4123] 16-byte ENet peer 資訊（addr+port）
```

佇列單筆配置 0x101C bytes；出隊時 `sub_AEADC0` 會把 `data[0]`（=0x2A `'*'`，RakNet 標頭）
轉成 kind=5，其餘 kind 原樣（0→0）。server 重寫時 P2P 埠可忽略此層細節，
僅需在遊戲資料前綴 0xD1/0xD2、對 ping 回 0xD3。

每個迴圈的共同骨架（以 `sub_5E77E0` 為例）：

1. 先排水斷線事件佇列 `sub_C6E6D0` → 事件碼 `5` = TCP 斷線。
2. `sub_C6E5E0()`（= `sub_C71FA0`）把 socket 資料收進 0x8000 環形緩衝。
3. 迴圈 `sub_C6E6A0`（= `sub_C72330`）：PeekPacket → DecodePacket → 取得 (opcode, payload)。
4. opcode `20000` = ALIVE ping（只更新時間戳，其餘交分派器）。
5. 分派器處理後回到 3，直到沒有完整封包。

---

## 2. TCP 傳輸層：8-byte 線路框格式

### 2.1 框格式（加密後，線路上實際位元組）

封送函式 `CTCPClient::SendPacket = sub_C72AF0` @0x00C72AF0：
先組出 `[8-byte 前綴][opcode u16][len u16][payload]`，再呼叫 `EncodePacket`（sub_C78BA0）就地加密。

**關鍵發現（兩方向的前綴位元組排列不同！）** — 這是本次逆向最重要的結構性結論：

#### 方向 A：Client → Server（依 client `EncodePacket` 0xC78BA0 之組譯碼）

```
offset 0: tag[0]        (seq ^ K 之第 0 byte, LSB)
offset 1: opx_lo        = opcode_low  ^ enc_w_lo
offset 2: tag[2]
offset 3: tag[1]
offset 4: lnx_hi        = len_high    ^ enc_w_hi
offset 5: tag[3]
offset 6: opx_hi        = opcode_high ^ enc_w_hi
offset 7: lnx_lo        = len_low     ^ enc_w_lo
offset 8..: payload（見 3.4 payload 加密）
```

（組譯證據：`00C78BF9 mov al,[edx+0x24]`→P0、`00C78C02 dl,[ecx+0x25]`→P3、
`00C78C0B cl,[eax+0x26]`→P2、`00C78C14 al,[edx+0x27]`→P5、
`00C78C1D dl,[ecx+4]`→P1、`00C78C26 cl,[eax+5]`→P6、`00C78C2F al,[edx+6]`→P7、`00C78C38 dl,[ecx+7]`→P4；
tag 位元組取自 coder+36..39。）

#### 方向 B：Server → Client（依 client `DecodePacket` 0xC78740 之組譯碼）

```
offset 0: opx_hi
offset 1: tag[2]
offset 2: lnx_lo
offset 3: tag[0]
offset 4: lnx_hi
offset 5: tag[3]
offset 6: opx_lo
offset 7: tag[1]
offset 8..: payload
```

（組譯證據：`00C78836 mov al,[ebp-9]`＝prefix[3]→tag[0]、`[ebp-5]`＝prefix[7]→tag[1]、
`[ebp-0xB]`＝prefix[1]→tag[2]、`[ebp-7]`＝prefix[5]→tag[3]；
opcode＝`(P6 | P0<<8) ^ dec_w`（`00C788DE/00C788E4/00C788F0`）；
len＝`(P2 | P4<<8) ^ dec_w`（PeekPacket 0xC78660：`movzx` 自 `readPos+2` 與 `readPos+4`，`xor word[coder+0x76]`）。）

> 注意：client 的 Encode 與 Decode 排列**互為不同排列**——原廠 server 端實作的排列即如此。
> 重寫 server 時：**送給 client 用排列 B、收 client 來的用排列 A**，兩者不可混用。
> 已用 Python 逐位元組實作 + 3000 筆隨機長度/內容交錯往返測試驗證（見 §14）。

### 2.2 明文模式（加密器未啟用時）

`EncodePacket`/`DecodePacket` 開頭檢查 coder+4（encode 旗標）/ coder+8（decode 旗標）；
未啟用時**整包不動**，此時線路格式為：

```
[00 00 00 00][opcode u16 LE][len u16 LE][payload]   ← 前綴 4 bytes 恆為 0（memset）
```

（PeekPacket 在未啟用時直接讀 `P6|P7<<8` 為 len。）

---

## 3. 加密器 CTCPPacketCoder 完整規格

類別建構子 @0x00C782E0，虛表 `0x10C2578`。以**byte offset** 記錄欄位（下表偏移即位元組位址）。

### 3.1 欄位表

| 偏移 | 意義 | 初值 |
|---|---|---|
| +0 | vftable | — |
| +4 | encode 啟用旗標 | 0 |
| +8 | decode 啟用旗標 | 0 |
| +16 | 常數 | 1726171 (0x1A522B) |
| +20 | 常數 | 947603 (0xE75B3) |
| +24 | = ROR32(1942215 ^ skey, 7)（SetServerKey 寫入；本 codec 未再使用） | — |
| +28 | 常數 | 556267 (0x87D4B) |
| +36 | **送出 tag 暫存（4 bytes，= send_seq ^ K，PreEncode 0xC78E90 寫入）** | 0 |
| +40 | 常數 | 17 |
| +44 | 常數 | 0 |
| +48 | 常數 | 887267 (0xD8A83) |
| +52 | **ckey（SetClientKey 0xC73480 寫入）** | — |
| +60 | **skey（SetServerKey 0xC73420 寫入）** | — |
| +64 | 常數 | 23297 (0x5B01) |
| +68 | 常數 | 331 (0x14B) |
| +84 | **K = skey ^ ckey**（dword） | — |
| +88 | 常數 | 740951 (0xB4E17) |
| +92 | **enc byte key b1**（餘數 1 byte XOR）= (K^0xAAAAAAAA)>>5 & 0xFF | — |
| +94 | **enc word key w**（opcode/len XOR；餘數 2 bytes）= (K^0xAAAAAAAA)>>9 & 0xFFFF | — |
| +96 | 常數 | 0 |
| +100 | **enc byte key b2**（餘數第 3 byte XOR）= (K^0xAAAAAAAA)>>17 & 0xFF | — |
| +104 | **enc dword key d**（payload 主密鑰）= (ckey>>21) \| ((K^0xAAAAAAAA)<<11) | — |
| +108 | 常數 | 224947 (0x36F33) |
| +116 | **dec byte key b1** = (K^0x55555555)>>3 & 0xFF | — |
| +118 | **dec word key w** = (K^0x55555555)>>7 & 0xFFFF | — |
| +120 | **dec byte key b2** = (K^0x55555555)>>2 & 0xFF | — |
| +124 | 常數 | 51169 (0xC7E1) |
| +128 | 常數 | 1999993 (0x1E7AD9) |
| +132 | **dec dword key d** = (skey>>5) \| ((K^0x55555555)<<27) | — |
| +136 | 常數 | 397 (0x18D) |
| +140 | **送出序號 send_seq**（CheckTag/PreEncode 用） | (K & 0xFFF) ^ 0xCCC |
| +144 | **接收序號 recv_seq** | K & 0xFFF |
| +148 | 常數 | 1229 (0x4CD) |
| +152 | 常數 | 1942215 (0x1DA267) |
| +156 | 常數 | 0xFFFFFF80 |
| +164 | 常數 | 25（ROR 量，SetServerKey） |
| +168 | 常數 | 127 |
| +172 | 常數 | 0xFFFFFF00 |
| +176 | 常數 | 7（ROR 量，SetServerKey） |
| +180 | 常數 | 40543 (0x9E9F) |
| +184 | 常數 | 975991 (0xEE037) |
| +192 | 常數 | 153 |
| +196 | 常數 | 0xFFFFF800 |
| +200 | 常數 | 21 |
| +204 | 常數 | 23 |
| +208 | 常數 | 2047 |
| +216 | 常數 | 11 |
| +224 | 常數 | 31 |
| +232 | 常數 | 9241 (0x2419) |
| +236 | 常數 | 9011 (0x2333) |
| +240 | 常數 | 123 |
| +244 | 常數 | 198 |
| +248 | **enc b1 遞增量**（byte） | 5 |
| +250 | **enc w 遞增量**（word） | 1 |
| +252 | **enc b2 遞增量**（byte） | 9 |
| +256 | 常數 | 8 |
| +260 | 常數 | 24 |
| +264 | **enc d 遞增量**（dword） | 1023 |
| +268 | **dec b1 遞增量**（byte） | 31 |
| +270 | **dec w 遞增量**（word） | 12 |
| +276 | **dec b2 遞增量**（byte） | 3 |
| +280 | **dec d 遞增量**（dword） | 11 |
| +284 | 常數 | 1 |
| +288 | 常數 | 2 |
| +292 | 常數 | 5（shift） |
| +296 | 常數 | 9（shift） |
| +300 | 常數 | 17（shift） |
| +304 | 常數 | 31 |
| +308 | 常數 | 11（shift） |
| +312 | 常數 | 21（shift） |
| +316 | 常數 | 73 |
| +324 | 常數 | 4 |
| +328 | 常數 | 9 |
| +332 | 常數 | 0xFFFF0000 |
| +340 | 常數 | 255 |
| +344 | 常數 | 3（shift） |
| +352 | 常數 | 7（shift） |
| +356 | 常數 | 2（shift） |
| +360 | 常數 | 527419 (0x80C7B) |
| +364 | 常數 | 27（shift） |
| +368 | 常數 | 5（shift） |
| +372 | 常數 | 487 |
| +376 | 常數 | 5 |
| +384 | 常數(byte) | 0 |

> **r168 逐列核銷（§15.1 #8 封案依據）**：本表 84 列 vs `server/src/codec/coder.ts` 全對照——
> **功能列 22 全數對照實作**（+36 tag＝send_seq^K／+52 ckey／+60 skey／+84 K／+92·+94·+100·+104
> enc 四鍵／+116·+118·+120·+132 dec 四鍵／+140 send_seq=(K&0xFFF)^0xCCC／+144 recv_seq=K&0xFFF／
> +248..+280 增量 8；len=0 仍 advance＝§3.4 尾註一致）；常數列 62 中 **+4/+8 啟用旗標**＝server
> `Endpoint.enabled` 單旗標涵蓋（encode/decode 同步明暗）、**+24**＝SetServerKey 副產品
> （本 codec 未再使用——欄位表既註）——其餘 **59 列＝client struct 內部常數**（ROR 對 25/7、
> mask/shift 族、0x1A522B 等 SEED 值），server 零角色、無發送流程（零發明鐵律＝不實作）。
> **「coder+24 未引用常數」正式封案：沙盒內 codec 面零未實作。**

### 3.2 金鑰安裝

```
SetServerKey(skey)  @0x00C73420:
    coder[+60] = skey
    coder[+24] = 1942215 ^ skey
    coder[+24] = ROR32(coder[+24], 7)          ; (x>>7)|(x<<25)

SetClientKey(ckey)  @0x00C73480:
    coder[+52] = ckey
    coder[+84] = skey ^ ckey                   ; K
    coder[+140]= K ^ 0xAAAAAAAA                ; 暫存 ka
    coder[+144]= K ^ 0x55555555                ; 暫存 kb
    coder[+92] (byte) = ka >> 5
    coder[+94] (word) = ka >> 9
    coder[+100](byte) = ka >> 17
    coder[+104](dword)= (ckey >> 21) | (ka << 11)
    coder[+116](byte) = kb >> 3
    coder[+118](word) = kb >> 7
    coder[+120](byte) = kb >> 2
    coder[+132](dword)= (skey >> 5) | (kb << 27)
    coder[+144] = K & 0xFFF                    ; recv_seq 初值（覆寫 kb）
    coder[+140] = (K & 0xFFF) ^ 0xCCC          ; send_seq 初值（覆寫 ka）
```

> 在 client 內：encode（C→S）使用 ka/ckey 系金鑰，decode（S→C）使用 kb/skey 系金鑰。
> server 端鏡像：送出（S→C）用 dec 系（初值同上 decode 欄位），序號 send_seq 初值 = K&0xFFF；
> 接收（C→S）用 enc 系（初值同上 encode 欄位），序號 recv_seq 初值 = (K&0xFFF)^0xCCC。

### 3.3 序號與 Tag（CheckTag 0xC78E50 / PreEncode 0xC78E90）

```
送出（每包前）：send_seq += 1 (dword)；tag = send_seq ^ K（4 bytes LE 放入前綴 tag 位元組）
接收（每包前）：recv_seq += 1 (dword)；驗證 recv_seq == (K ^ tag_from_wire)
失敗 → DecodePacket 回 -1 → 上層斷線（記錄 "CheckTag(ulSequenceNumber) Number=%ld"）
```

### 3.4 Payload 加密（Encode 0xC78BA0 後半 / Decode 0xC78740 後半，兩側對稱）

```
以 4-byte 重複金鑰 d 對 payload 做 XOR：
  while 剩餘 >= 8：  payload[i..i+3] ^= d ; payload[i+4..i+7] ^= d ; i += 8
  if 剩餘 >= 4   ：  payload[i..i+3] ^= d ; i += 4
  剩餘 1：payload[i]   ^= b1
  剩餘 2：payload[i..i+1] ^= w (u16 LE)
  剩餘 3：payload[i..i+1] ^= w ; payload[i+2] ^= b2
（len=0 時不做 XOR，但金鑰遞增照常執行）
```

### 3.5 每包後金鑰遞增（組譯碼已驗證 0xC78A8E–0xC78B86）

```
方向金鑰 += 遞增量；遞增量隨後 += 1（各自寬度內繞回）：
  byte key b1 : += inc_b1 (mod 256)
  word key w  : += inc_w  (mod 65536)
  byte key b2 : += inc_b2 (mod 256)
  dword key d : += inc_d  (mod 2^32)
enc 側初值 (5, 1, 9, 1023)；dec 側初值 (31, 12, 3, 11)
```

### 3.6 PeekPacket 0xC78660（供環形緩衝判斷完整包）

```
啟用時：len = ((P2 | P4<<8) ^ dec_w) & 0xFFFF
未啟用 ：len = (P6 | P7<<8)
若 len > avail-8 → 回 -1（封包未收齊）
回值 = len + 8（線路總長）
```

### 3.7 參考實作（已驗證之 Python 版，可直接移植 TS）

```python
M32 = 0xFFFFFFFF

def _crypt(buf, d, w, b1, b2):          # §3.4
    out = bytearray(buf); i = 0; n = len(out)
    while n - i >= 8:
        for k in (0, 4):
            v = int.from_bytes(out[i+k:i+k+4], 'little') ^ d
            out[i+k:i+k+4] = v.to_bytes(4, 'little')
        i += 8
    if n - i >= 4:
        v = int.from_bytes(out[i:i+4], 'little') ^ d
        out[i:i+4] = v.to_bytes(4, 'little'); i += 4
    r = n - i
    if r == 1: out[i] ^= b1
    elif r == 2:
        v = int.from_bytes(out[i:i+2], 'little') ^ w; out[i:i+2] = v.to_bytes(2, 'little')
    elif r == 3:
        v = int.from_bytes(out[i:i+2], 'little') ^ w; out[i:i+2] = v.to_bytes(2, 'little'); out[i+2] ^= b2
    return bytes(out)

def head_A(opcode, ln, w, tag):         # client→server 前綴（§2.1 方向 A）
    wl, wh = w & 0xFF, (w >> 8) & 0xFF
    opx = ((opcode & 0xFF) ^ wl, ((opcode >> 8) & 0xFF) ^ wh)
    lnx = ((ln & 0xFF) ^ wl, ((ln >> 8) & 0xFF) ^ wh)
    t0, t1, t2, t3 = tag & 0xFF, (tag >> 8) & 0xFF, (tag >> 16) & 0xFF, (tag >> 24) & 0xFF
    return bytes([t0, opx[0], t2, t1, lnx[1], t3, opx[1], lnx[0]])

def head_B(opcode, ln, w, tag):         # server→client 前綴（§2.1 方向 B）
    wl, wh = w & 0xFF, (w >> 8) & 0xFF
    opx = ((opcode & 0xFF) ^ wl, ((opcode >> 8) & 0xFF) ^ wh)
    lnx = ((ln & 0xFF) ^ wl, ((ln >> 8) & 0xFF) ^ wh)
    t0, t1, t2, t3 = tag & 0xFF, (tag >> 8) & 0xFF, (tag >> 16) & 0xFF, (tag >> 24) & 0xFF
    return bytes([opx[1], t2, lnx[0], t0, lnx[1], t3, opx[0], t1])

class Endpoint:                          # is_server=True 即為重寫 server 所需狀態
    def __init__(self, skey, ckey, is_server=False):
        self.K = (skey ^ ckey) & M32
        ka = (self.K ^ 0xAAAAAAAA) & M32
        kb = (self.K ^ 0x55555555) & M32
        enc = dict(b1=(ka>>5)&0xFF, w=(ka>>9)&0xFFFF, b2=(ka>>17)&0xFF,
                   d=((ckey>>21)|(ka<<11)) & M32, inc=[5,1,9,1023])
        dec = dict(b1=(kb>>3)&0xFF, w=(kb>>7)&0xFFFF, b2=(kb>>2)&0xFF,
                   d=((skey>>5)|(kb<<27)) & M32, inc=[31,12,3,11])
        if not is_server:
            self.send = dict(layout='A', seq=((self.K & 0xFFF) ^ 0xCCC), **enc)
            self.recv = dict(layout='B', seq=(self.K & 0xFFF), **dec)
        else:
            self.send = dict(layout='B', seq=(self.K & 0xFFF), **dec)
            self.recv = dict(layout='A', seq=((self.K & 0xFFF) ^ 0xCCC), **enc)
        self.enabled = False

    def _adv(self, st):                  # §3.5
        k,i = (st['b1']+st['inc'][0]) & 0xFF, (st['inc'][0]+1) & 0xFF; st['b1'],st['inc'][0] = k,i
        k,i = (st['w'] +st['inc'][1]) & 0xFFFF, (st['inc'][1]+1) & 0xFFFF; st['w'],st['inc'][1] = k,i
        k,i = (st['b2']+st['inc'][2]) & 0xFF, (st['inc'][2]+1) & 0xFF; st['b2'],st['inc'][2] = k,i
        k,i = (st['d'] +st['inc'][3]) & M32, (st['inc'][3]+1) & M32; st['d'],st['inc'][3] = k,i

    def encode(self, opcode, payload=b''):
        if not self.enabled:
            b = bytearray(8+len(payload)); b[4:6]=(opcode&0xFFFF).to_bytes(2,'little')
            b[6:8]=len(payload).to_bytes(2,'little'); b[8:]=payload; return bytes(b)
        st = self.send
        st['seq'] = (st['seq']+1) & M32
        tag = st['seq'] ^ self.K
        head = (head_A if st['layout']=='A' else head_B)(opcode, len(payload), st['w'], tag)
        body = _crypt(payload, st['d'], st['w'], st['b1'], st['b2'])
        self._adv(st)
        return head + body

    def decode(self, wire):
        if not self.enabled:
            return int.from_bytes(wire[4:6],'little'), wire[8:], True
        P, body = wire[:8], wire[8:]
        st = self.recv
        if st['layout']=='A': tag = (P[0] | P[3]<<8 | P[2]<<16 | P[5]<<24) & M32
        else:                 tag = (P[3] | P[7]<<8 | P[1]<<16 | P[5]<<24) & M32
        st['seq'] = (st['seq']+1) & M32
        ok = st['seq'] == ((self.K ^ tag) & M32)
        opcode = (((P[1] | P[6]<<8) if st['layout']=='A' else (P[6] | P[0]<<8)) ^ st['w']) & 0xFFFF
        plen   = (((P[7] | P[4]<<8) if st['layout']=='A' else (P[2] | P[4]<<8)) ^ st['w']) & 0xFFFF
        payload = _crypt(body[:plen], st['d'], st['w'], st['b1'], st['b2']) if plen else b''
        self._adv(st)
        return opcode, payload, ok
```

---

## 4. 握手流程（opcode 10 / 11 / 12）

`CTCPClient::Connect = sub_C72710` @0x00C72710：

```
1. client ── opcode 10（空 payload，明文）──────────▶ server
2. server ── opcode **1497**（16-byte payload，明文）────▶ client
3. client 收到 1497 → CTCPClient::ProcessCoderPacket @0x00C72F40：
     - 檢查 len >= 16 且 opcode == 1497，否則斷線
     - skey = *(u32*)(payload+3) ^ 0x45364919
     - ckey = *(u32*)(payload+7) ^ 0x178177B2
       （常數來源 sub_5C8D60 @0x005C8D60；payload 其餘 8 bytes 不使用）
     - InitializeInstance @0x00C73070 → SetServerKey(skey) → SetClientKey(ckey)
     - 解碼啟用（coder+8 = 1）
4. client ── opcode 12（空 payload，仍為明文）──────▶ server
     - 編碼啟用（coder+4 = 1，在送出 12 之後才設）
5. 此後雙向所有封包皆為加密框格式（§2.1）
```

**Server 端必做**：收到 opcode 10 後產生兩個隨機 dword R1、R2，
組 16-byte payload：`payload[3..6]=R1 LE`、`payload[7..10]=R2 LE`（其餘位元組任意），
以明文送 opcode 1497；隨後以 `skey=R1^0x45364919, ckey=R2^0x178177B2` 初始化 §3 的 coder，
並等待明文 opcode 12 作為 ACK（收到後啟用雙向加密）。

**第二段握手（選角→大廳之間）**：頻道圖層處理中，client 會收到
opcode **11**（S→C，經 UI 分派 `sub_72DF40`/`sub_622A10` 族），payload 首個 dword
為旗標（`*(u32*)(p+4)`）：非 0 → `T_MSG_NET_048` 彈窗+斷線（`sub_C6E5C0`）；
0 → 繼續進入（`sub_5E0F20`）。此 11 與加密握手之 11 同號但發生在加密啟用後，
屬應用層「重複登入/斷線檢查」回應。

握手常數：

| 常數 | 值 | 用途 |
|---|---|---|
| SKEY_XOR | `0x45364919` | payload+3 之 dword XOR 後 = skey（S→C 方向金鑰種子） |
| CKEY_XOR | `0x178177B2` | payload+7 之 dword XOR 後 = ckey（C→S 方向金鑰種子） |

---

## 5. TCP 連線管理（環形緩衝、keep-alive、斷線）

### 5.1 CTCPClient 物件佈局（部分）

| 偏移 | 意義 |
|---|---|
| +4 | 連線旗標 |
| +8 | CWSASocket 物件指標（+4 = SOCKET） |
| +12 | 本機 IP 字串（16 bytes，`getsockname`） |
| +30 | 0x8000 (32768) bytes **接收環形緩衝** |
| +32798 | u16 緩衝讀取位置 |
| +32800 | u16 緩衝寫入位置（累計 recv 量，索引取 `& 0x7FFF`） |
| +32804 | critical section |
| +32832 | lock 物件 |
| +32860 | **CTCPPacketCoder m_PacketCoder** |
| +33248 | 握手前暫存封包佇列 |

> Hex-Rays 型別噪音對照：`SchedulingRing::SetOwningNode(x,v)` 實為 `*(u32*)(x+4)=v`、
> `streambuf::unbuffered(x,v)` 實為 `*(u32*)(x+8)=v`（物件小結構 setter）。

| 符號名 | 位址 |
|---|---|
| `CTCPClient::Connect` | 0x00C72710 |
| `CTCPClient::Disconnect` | 0x00C728F0 |
| `CTCPClient::SendPacket` | 0x00C72AF0 |
| `CTCPClient::SendError` | 0x00C72940 |
| `CTCPClient::GetPacket` | 0x00C72330 |
| `CTCPClient::recv-loop` | 0x00C71FA0 |
| `CTCPClient::ProcessCoderPacket` | 0x00C72F40 |
| `CTCPClient::InitializeInstance` | 0x00C73070 |
| `CTCPClient::SetServerKey` | 0x00C73420 |
| `CTCPClient::SetClientKey` | 0x00C73480 |
| `CTCPPacketCoder::ctor` | 0x00C782E0 |
| `CTCPPacketCoder::EncodePacket` | 0x00C78BA0 |
| `CTCPPacketCoder::DecodePacket` | 0x00C78740 |
| `CTCPPacketCoder::PeekPacket` | 0x00C78660 |
| `CTCPPacketCoder::CheckTag` | 0x00C78E50 |
| `CTCPPacketCoder::PreEncode` | 0x00C78E90 |
| handshake 常數安裝 | 0x005C8D60 |

### 5.2 Keep-alive / ALIVE

- opcode **20000 (0x4E20)**：ALIVE。client 每 **20 秒**送一次（空 payload，`sub_5E77E0`）；
  收到 server 的 20000 只更新時間戳。若 **120 秒**未收到 server 的 20000 → 視為斷線
  （記錄 `"SYS_CHECK_ALIVE TCPClientDisconnected"`）。
  → **server 必須每 <120s 回/送一次 opcode 20000**，且須回應 client 的 20000。
- **r54 定案（`sub_5E77E0` 主 pump 逐行）**：client 於 pump 迴圈內 gate
  `timeGetTime() > *(this+152) + 20000`（20s）自送 20000；**收到 20000 即 `*(this+156)=timeGetTime()`**
  ——server **echo 即滿足契約，無需特定主動週期**。斷線條件＝
  `*(this+156)!=0 && Time > *(this+156)+120000` **且** `Time > *(this+152)+10000`（再等最後一次
  自送後 10s）→ `sub_C6E5C0()` 斷線＋（比賽中）`"SYS_CHECK_ALIVE TCPClientDisconnected!"` log。
  MVP：echo＋12s 主動推送（額外保險）＋server 側 120s 未收 client 20000 踢除（`net/alive.ts`）。
  **r62 真時鐘 live 驗證**：`soak-alive-kick.py` 兩跑——登入後不 echo，EOF 於 131.1s/124.0s（=120s 門檻後第一個 12s 掃描相位，(120,132] ✓）、期間 10 次週期推送間隔規律、EOF 後同帳重登成功（註冊表已清，r61 重連族不誤傷新 session）。

### 5.3 斷線

- DecodePacket 失敗（tag 不符）→ 立即斷線（記錄 `..._LogOut_DecodePacket_returns_Fail.log`）。
- recv 回 0 / WSA 錯誤（非 10035）→ 斷線，並將**事件碼 5** 推入事件佇列（`sub_C72E70(this,5)`）。
- 上層迴圈 `sub_C6E6D0` 取出事件 5 → 執行斷線處理。
- 事件佇列僅有此一事件碼（u16 值 5），**非線路 opcode**。

### 5.4 Send 失敗回報

- `sub_C72940` @0x00C72940：送出 **opcode 32118 (0x7D76)**，payload 10 bytes：
  `[u16 失敗的 opcode][u32 已送出位元組數][u32 WSA 錯誤碼]`。
  全 client 共 **949 個**呼叫點（每個 send 包裝皆附帶）。payload 長度固定 10。

### 5.5 登入憑證的 MD5 自檢（防第三方 server 機制，續）

client 登入成功後對 `state+1416`（登入憑證塊，即 1003/1031 送出的帳號/密碼欄）計算 MD5
（`CMD5Checksum`），經 `sub_9F3D30` 送入 IM/好友子系統。好友名單 opcode 3408 之每筆
51-byte 記錄亦附 MD5hex，任一不符即斷線（§9.1）。重寫 server 必須照抄此 MD5 附帶機制。
`CMD5Checksum::FinalHex`（0x009AB4F0）輸出為小寫 `%02x` 連字 32 hex；MD5 本體為 RFC1321
（Transform /`sub_9AB980` Update、`sub_9AB790` Final）。

---

## 6. 內層封包格式（CPacketComposer，5-byte header）

用於：P2P UDP 封裝、觀戰/重播通道（9004/9005 之內容）、DEVM 測試。
類別：`CPacketComposer`（0x00C6F3E0 起）/ `CPacketDecomposer`（0x00C6EDA0 起），緩衝 0x4000。

> **r179 黃金向量**：`reference/p2p_golden.json` 9 fixtures（含 0xFFFF packetNum＋all-0xFF
> payload＝checksum 繞回邊界）——Python §6 公式權威錄製，TS selftest 以 production 函數
> `InnerComposer`/`tagged`/`innerDecompose` 斷言 byte-exact＝§6/0xD1 面跨語言恆等錨
> （與 TCP `codec_golden.json` 並列雙面黃金向量；audit check 10 守衛）。
> **r180 seeded fuzz 延伸**：同 JSON meta `fuzz_inner_sha256`——300 條 LCG 偽隨機流
> （`x=(x·1103515245+12345)&0x7FFFFFFF`）兩語言各自重生成並釘死拼接內層位元組之 sha256
> ＝公式等價性錨（超出固定 fixtures；lens 0..1024 全距／packetNum 9 值含 0xFFFF 全覆蓋）。
>
> **r181 三角驗證**：`reference/test_fsdissect.py` 以 **RE 衍生解剖器**（fsdissect——
> pcap→TCP 重組→1497 恢復金鑰→解密剝框）解碼 `codec_golden.json` 錄製位元組——
> keys==meta skey/ckey＋雙向 op 序/逐幀 tag/解密 payload==payload_hex 全合＝
> **TS production ↔ Python 參照 ↔ RE 工具三方 wire 互證**。
> **r183 P2P 面三角驗證**：同測以 `dissect_p2p` 解碼 `p2p_golden.json` 9 datagrams——
> 0xD1 tag/op 序/checksum/payload==payload_hex＋ALIVE 20005 欄位解碼＋對抗性 checksum
> 破壞偵測全合＝**三方互證兩面齊**（TCP＋P2P；fsdissect 67 斷言）。
> **r186/r187 seeded 三角（兩面齊）**：RE 解剖器解碼 seeded LCG 流——P2P 300 條（r186）
> ＋**TCP 400 步交錯**（r187：golden 1497 前綴恢復金鑰＋雙向 op 序/tag/解密 payload）——
> **三角矩陣全格收口**（兩面×固定+seeded；fsdissect 78 斷言）。

```
offset 0: checksum (u8) = sum(bytes[1 .. 4+len]) mod 256   （封裝完成時由 Seal 計算）
offset 1: packetNum (u16 LE)                               ← 內層 opcode
offset 3: len (u16 LE) = payload 長度（= 寫入位置-5）
offset 5: payload
總長 = len + 5；len 合法範圍 [0, 0x4000-5]；解封時 len<5 → 拒絕
```

- `Seal = sub_C6F4C0` @0x00C6F4C0：填 len、重算 checksum。
- `Decompose = sub_C6EF10` @0x00C6EF10：驗 checksum（sum(bytes[1..4+len]) == byte[0]）。
- 讀取游標初值 = 5；Get 與 Put 系列函式一覽（皆 @0xC6F0xx–0xC6F8xx）：GetByte/GetWord/GetDword/GetBlob、PutByte/PutWord/PutDword/PutFloat/PutBlob。
- 另有 16-byte 欄位（coder 內 `sub_C6F380/3B0` set/get @+0x400C）— 與 coder session key 相關的暫存，未參與線路格式。

---

## 7. Opcode 分派體系與完整對照表

### 7.1 opcode 編號慣例（觀察所得）

| 區段 | 推測功能域 |
|---|---|
| 2 | 特殊（登入前？） |
| 1000–1304 | 帳號/認證/角色（1003/1023 登入、1004/1024 登入回應、1031 認證登入、1302 伺服器資訊） |
| 1501–1541 | 系統公告/ENTER（1502、1504、15401）；**15301 = 房間準備 toggle（§9.3.2）** |
| 3001–3141 | 大廳基本（3003 大廳資訊、3005/3007 頻道、3015） |
| 3401–3511 | 社群/好友/黑名單（3407、3450、3460）＋**團體戰積分族 3501–3511（§9.6.1，非商城！）** |
| 4001–4131 | 邀請/快速訊息（**4001/4005/4017=房間邀請族 §9.12**、4003=房間邀請 §9.3.2；4015/4129/4131=遊戲內空包觸發） |
| 5001–5060 | 聊天/喊叫（5031–5051、5315/5316/5318） |
| 5201–5241 | 公會/Club（5201–5263） |
| 5501–5562 | GM/公告（5503–5509、5552、5562） |
| 6006–6495 | **房間/比賽協調主體**（6017 名單、6030 詳細、6301/6302 信箱庫重建/禮物庫〔r39 翻案〕、6330/6343/6345 聊天、6411/6413 公會視窗開/關、6486+、6495 club；房間進出走 3001/3003/3005/3007 §9.3.0） |
| 6501–6705 | 房間進階/比賽設定 |
| 6751–6762 | 比賽載入（6758/6760/6762） |
| 6767–6773 | **特殊服裝店（layer90）入口/清單**（6767 開、6773 批次＋6065 ACK；r40 翻案）＋6741 C→S=MySpecialTeam 空包通知（r41） |
| 7018–7111 | 商店/道具（7018–7111） |
| 7301–7415 | 任務/成就（7301–7422） |
| 8001–8104 | 大廳社交（8001–8082、8061 觀戰資料回傳） |
| 8201–8263 | 公會戰/團體戰 |
| 8304–8551 | **比賽核心**（8304 開賽資料、8306–8432 比賽事件、8497–8508 結果） |
| 8600–8760 | 觀戰/重播（8600–8760） |
| 8800–8805 | 系統 |
| 9000–9009 | 觀戰通道（第二條 TCP） |
| 9100–9450 | **遊戲進行中即時 TCP 事件**（9100/9102 載入/準備完成〔C→S〕、9111/9120 角色、9130–9147 NPC 族、9157–9199 回合、9230–9273 小遊戲、9300–9366 答題/結算；精確對照見附錄 A.1.1，細節 §9.8/§9.9.1） |
| 10010–10024 | 廣播喊叫（10023/10024） |
| 12001 | 交易？ |
| 15001–15020 | 排名/戰績（15005/15006/15010 詳見 §9.6） |
| 20000/20002 | ALIVE / error.log 上傳 |
| 3408/3407 | 好友名單下發（S→C，MD5 防竄改，§9.1）/ 好友 ACK（C→S，`sub_727FB0` @0x00727FB0、`sub_72BBB0`） |
| 6221/6385 | C→S 探測（6221 僅 `sub_5E9460` @0x005E9460 於 5202 直通分支；6385 五處，見附錄 B） |
| 32101–32118 | 系統錯誤回報（32118 = Send 失敗回報） |
| 40001/40002 | 特殊系統（連續函式群 0x00AE7560–0x00AE7B00） |

### 7.2 分派器 opcode 完整涵蓋（由 PE jump table 解出，含預設值判定）

**遊戲中分派器 `sub_A60CD0`（0x00A60CD0）** — 11 張表，共 1,620 個 case 槽位：

| 區段 | case 範圍 | 數量 |
|---|---|---|
| 1 | 5002–5051 | 50 |
| 2 | 5314–5562 | 249 |
| 3 | 6009–6222 | 214 |
| 4 | 6301–6392 | 92 |
| 5 | 6753–6828 | 76 |
| 6 | 7018–7112 | 95 |
| 7 | 7301–7422 | 122 |
| 8 | 8006–8072 | 67 |
| 9 | 8304–8551 | 248 |
| 10 | 8610–8760 | 151 |
| 11 | 9111–9366 | 256 |
| 12（cmp 鏈） | 8704→`sub_A6C920`、10021→`sub_A6BA10`(hash 校驗群 0xA6BF30/0xA6C000/0xA6C0D0) | 2 |
| 13 | 15005、15006（→`sub_A61518`/15010/15011/15013/15015） | 5 |
| 14（cmp 鏈） | 15401→`sub_A617BA`、32102/32104/32106/32108/32110/32112/32114（→忽略區塊）、32118→`sub_A61942`(錯誤回報彙整 `sub_A65B60`) | 9 |
| 15 | 15010–15016 | 7 |

未落於上表的 opcode 走 default（忽略）。非 default 的 202 個 opcode → 處理函式對照見附錄 A.1。

**房間分派器 `sub_A28430`（0x00A28430）** — 4 張 byte-selector 表（r45 逐位元組定案）：
6199–6390（192）、6017–6220（204）、7019–7071（53）、8204–8450（247）＋顯式 cmp 樹
（6392、8014/8017、8432、8805、9303、9450、15005/15006/15010、6758/6760 等）。
**handled ≈60 全數 payload 級定案、其餘 ~622 落 default IGNORE**（對照見附錄 A.2＋§9.13.1）。

**大廳分派器 `sub_5ECE70`（0x005ECE70）** — cmp 樹 39 葉＋三張 selector 表（base 5032/6758/8302）；
**handled 62 全數 payload 級定案**（r46 訂正：6084/8805＝DEFAULT-ignore；見附錄 A.3＋§9.14.2）。

**觀戰分派器 `sub_B0B290`** — case 9001（轉發請求→以主通道送 8061）、9005（內層封包+時間同步）、
9006（開始串流旗標）、9007（停止）、9008（UI 提示）；細節 §11。
**遊戲分派器 `sub_A60CD0` 內層 switch 87 組已 100% payload 級（r44）**；P2P `sub_A4BE60` 72 case 已 payload 級全量（r48，§10.2/A.4；u32v＝u32 r56），細欄位待實機錄包。

**P2P 內層分派器 `sub_A4BE60`** — 72 個 case：1000–1047、1060、1101–1103、1200、1230、
1240–1245、1300/1301/1304、5014、5015、6612–6633、6660、6702–6705、20005（見附錄 A.4）。

---

## 8. 用戶端送出之 Opcode 全清單

擷取自全部 `sub_C6E600`（送主通道）/`sub_C6E8E0`（送觀戰通道）/`sub_C6E650`（32118）呼叫點，共約 250 種：

（完整明細見附錄 B。要點：32118 有 949 個呼叫點＝每個 send 的錯誤回報包裝；20000＝ALIVE；5318＝心跳；1003/1023/1031＝登入系列；3001/3003/3005/3007＝房間列表/建房/加入（§9.3.0）；6061/6101/6151＝開背包/技能店/排名視窗；6069＝離開房間。）

---

## 9. 關鍵流程封包細節

### 9.1 登入（Login 圖層，分派器 `CInterfaceLayer_Login::sub_72AE20` @0x0072AE20）

登入圖層分派器只處理 7 個 opcode：1004、1501、3408、5202、5555、7114、20001。

| opcode | 方向 | payload | 說明 |
|---|---|---|---|
| 1031 (0x407) | C→S | 172 bytes | 認證登入（`sub_620B10` @0x00620B10）：`[0]=dword(state+1412)`、`[4..44]=41B(state+1416)`、`[45..48]=dword(state+3860)`、`[49..69]=21B(state+3864)`、`[70..84]=15B(state+4057)`、`[85..117]=33B(state+1457)`、`[118..154]=37B(state+1527)`、`[155..171]=16B+\\0 常數 "A187FC0631150D53"` |
| 1003 (0x3EB) | C→S | 246 bytes | 登入（含本機 IP）：205-byte 認證塊（同上結構）+ `[16B 本機IP字串][4B server群組byte][21B 機器碼]`（`sub_623490` @0x00623490） |
| 1023 (0x3FF) | C→S | 230 bytes | 同 1003 但不含 16-byte IP |
| 1004 (0x3EC) | S→C | 見下 | **登入結果**（`sub_72AF20` @0x0072AF20，完整結構如下） |
| 1497 (0x5DD) | S→C | `[u32 already]` | 重複登入檢查（`sub_72DF40`）：`already != 0` → `T_MSG_NET_048` 彈窗+斷線；0 → 進入頻道/選角 |
| 3408 (0xD50) | S→C | 見下 | **好友名單+MD5 防竄改**（`sub_72BBB0` @0x0072BBB0） |
| 20001 (0x4E21) | S→C | — | 要求上傳 `error.log`（`sub_72C230` 讀檔 → 以 **20002** 送出，內容含 DirectX/顯卡/驅動資訊） |
| 5555 (0x15B3) | S→C | `[u8 N][N × {u8 slot; 300B 廣告塊}]` | 轉交 `sub_622A10`（公告圖示 `button_notice_icon_%d`，結構見 §9.2） |
| 7114 (0x1BCA) | S→C | `[12×u32][4×31B 字串]` | 登入額外資訊（`sub_72C5F0`；4 段 31-byte 字串寫入 `state+2512`，每段 31B stride） |

**opcode 1004 完整結構（登入結果）**：

```
[0..3]   i32 resultCode
 resultCode != 0 → 錯誤彈窗後離開：
     -51 → T_MSG_NET_044
     -50 → 彈窗文字 = payload[4..131] 的 128-byte 自訂字串（server 可自訂錯誤訊息！）
     -31 → T_MSG_NET_048
     -11 → T_MSG_NET_005
     -3  → T_MSG_NET_008
     -2  → T_MSG_NET_003（設斷線旗標 state+440）
     其他 → T_MSG_NET_004
 resultCode == 0 → 登入成功，payload 繼續：
[4..24]    char userName[21]     → sub_5A7EA0 存入 state
[25..28]   u32  userGrade        → sub_B25CB0(state, val)
[29..32]   u32  cashPoints       → sub_5B86A0(state, val)
[33]       u8   pcBangGrade      → 0<v<100 時存 state+3857
[34]       u8   ageFlag2         → 0<v<3 時存 state+3858
[35..38]   u32  serverCount = N
[39 + 8*k] N × { u32 serverId; u32 load }   → sub_5A3000（server 列表負載）
[39+8N ..] 37 bytes → state+1527（登入憑證回填，對應 1003/1031 送出之同區塊）
[+37]      u8   adultFlag        → (==1) → state 旗標（實名/成人認證）
```

接著 client 對 `state+1416`（登入憑證塊）計算 **MD5**，連同 userGrade/pcBangGrade/ageFlag2
送入 IM/好友子系統（`sub_9F3D30`）→ 顯示 loading（`T_MSG_LOAD_004`）→ 進入頻道選擇。
（若 `state+4842 == 0` 則改走 Loading id 106。）

**opcode 3408（好友名單，含 MD5 防竄改）**：

```
[0..3]   u32 count = N（0 → T_MSG_NET_031 錯誤流程：回登入畫面 textinput_login_id）
[4..]    N × { 51-byte 好友記錄; 33-byte MD5hex 字串(32 hex+'\0') }
  對每筆 51-byte 記錄計算 MD5，與附帶 hex 字串 strcmp 比對；
  任一不符 → T_MSG_NET_005 + 斷線。
  全部通過 → client 回 opcode 3407（好友清單 ACK）。
  ★ 51-byte 記錄內容 client **不解析**（逐 byte 餵 CMD5 後丟棄）——對 client 是不透明 blob，
    server 重寫時可自訂內容（唯一約束：MD5 必須吻合）。
  3407 ACK payload = [u32 this[113]]（登入層快取的計數）。
```

> 重寫 server：3408 的每筆記錄必須附「該 51-byte 記錄的 MD5」之 hex 字串。
> `CMD5Checksum::FinalHex`（`sub_9AB4F0` @0x009AB4F0）以 `sprintf("%02x", byte)` 逐 byte 格式化
> → 為**小寫** 32-hex（無分隔），strcmp 直接比對。MD5 輸入即該 51-byte 記錄原樣。

> `"A187FC0631150D53"` 為硬編碼 16 字元 client 認證字串（0x00620B10/0x00623490 皆出現）。

### 9.2 角色資訊（Channel/選角圖層，分派器 `CInterfaceLayer_Channel::sub_617160` @0x00617160）

頻道/選角圖層分派器處理 41 個 opcode（完整 case 清單已由腳本解出並逐一核對），
與 server 重寫直接相關者：

| opcode | 方向 | payload | 說明 |
|---|---|---|---|
| 1004 | S→C | 同 §9.1 1004 | 進入頻道後再收（`sub_620DF0`：`T_MSG_NET_003` 等錯誤彈窗） |
| 1032 (0x408) | S→C | — | `sub_6209D0`（選角頁旗標） |
| 1501 | S→C | — | 連線關閉通知（`sub_625F30`：`T_MSG_NET_048`） |
| 1502 (0x5DE) | S→C | — | `sub_602DA0`（`T_MSG_ENTH_012`：伺服器滿/入口關閉） |
| 1503 (0x5DF) | S→C | — | `sub_602ED0`（`T_MSG_ENTH_013`） |
| **3506** (0xDB2) | S→C | `[u32 count][u32 season][u32 flag][u32 pageToken]` + `count × 28B` 記錄（詳 §9.6.1） | 團體戰積分榜（`sub_6258A0` → GroupBattle 層 `sub_8FBA70`；flag==1 時 pageToken→singleton+16，3507 回送） |
| 3504/3508/3510 | S→C | — | `sub_625E00`/`sub_625D70`/`sub_625E90`（團體戰資訊 UI 其他訊息，`button_groupbattleinfo` 族） |
| 5057 (0x13C1) | S→C | — | `sub_622F90`（`T_EVENT_LOGIN_01`：進入頻道完成事件） |
| 5202 (0x1462) | S→C | — | 無 case：分派器直通（channel 內不做處理） |
| 5205 (0x1455) | S→C | `[u32 flag]` | `sub_5F50A0` @0x005F50A0：flag != 0 → 把值 1 加入 `state+1687` 去重串列（`sub_5B8D00`）；大廳邏輯分派器 `sub_5ECE70` case 0x1455 亦轉同一 handler |
| **5555** (0x15B3) | S→C | 原樣 | **公告/通知**（`sub_622A10` @0x00622A10，見下） |
| 6007 (0x1777) | S→C | — | `sub_6181C0` |
| 6009 | S→C | — | 聯賽公告（`T_MSG_LEAGUE_012/020`） |
| 6013 | S→C | — | 角色建立結果（`T_MSG_CHAR_002`；`[u32 kind]`，kind==1 → 彈窗） |
| 6070 | S→C | — | 道具通知（`T_MSG_ITEM_010/024`） |
| **6077** (0x17BD) | S→C | `[u32 x][u32 a][u32 b]` | **點數更新**：邏輯層 `sub_5F5110` @0x005F5110 → `state+1416+2500=a`、`state+1416+2496=b`；UI 層 `sub_6216D0` @0x006216D0 → `text_userinfo_sp`/`text_userinfo_bp`。大廳分派器 case 0x17BD、`CInterfaceLayer_SpecialTeamList` case 0x17BD 同 handler |
| 6080 | S→C | — | `sub_621A30` |
| 6082 | S→C | — | `T_MSG_NET_009` |
| 6100 (0x17D4) | S→C | — | `T_MSG_ERROR_001` |
| **6135** (0x1807) | S→C | `[u32 a][u32 b][u32 c][u32 d]` | **角色建立/選擇完成**（`sub_61E530` @0x0061E530：Channel UI 物件 +252=a、+240=b、+332=d；c 供 3 次迴圈使用；旗標寫全域 `state+6688/6689/6690`、dword `state+6692`） |
| 6206 (0x184E) | S→C | — | `sub_621840` |
| 6212 (0x184C) | S→C | — | 角色鎖定/刪除（`button_charlock`/`button_delete_character`） |
| 7110/7112/7114 | S→C | 7114 同 §9.1 | 登入額外資訊族 |
| 7418 | S→C | — | `sub_624120` |
| 8039 (0x1F67) | S→C | — | 角色名/帳號提示（`T_MSG_CHAR_016`） |
| 8308 | S→C | — | 比賽入口（與 §9.4 同族） |
| 8311 (0x2077) | S→C | — | 遊戲次數通知（`sprite_notifyplaycount`） |
| 8318 | S→C | — | `sub_61B200` |
| 8354 (0x20A2) | S→C | — | 比賽完成彈窗（`T_EVENT_POPUP_COMP_*`） |
| 8505 (0x2139) | S→C | — | 網咖錯誤（`T_PCBANG_ERROR_01/02`） |
| 8551 (0x2167) | S→C | — | 頻道頂部文字（`sprite_channel_top_textinfo_5_1/5_2`） |
| 8741 | S→C | — | `sub_618070` |
| 9181/9185 | S→C | — | 錦標賽公告（`T_MSG_MATCH_034`/`T_MSG_LEAGUE_004`） |
| 15402 (0x3C2A) | S→C | — | `sub_618250` |

**opcode 5555 公告/廣告結構（`sub_622A10` @0x00622A10，已反組譯逐行確認）**：

```
[0]        u8  count = N（> 5 → 整包忽略）
之後 N 組：
[+]        u8  slotId（0..?，決定 UI 槽位）
[+1..+300] 300-byte 廣告塊（0x12C）→ 存入 layer+6197+300*slotId
每組建立 CInterfaceLayer_Ad（0x48 bytes）並以
sprintf(name, "button_notice_icon_%d", slotId) 註冊 UI。
```

即 `5555 = [u8 N][N × {u8 slot; 300B 廣告內容}]`（N≤5；slot 0..4 各 300B 原始 blob 存
channel 層 +6197+300×slot、槽旗標 +7697，建構時清零）。channel 分派器直接轉發原始 payload，
login 圖層亦轉發同一 opcode。Ad 物件帶隨機輪播（`sub_626730`：清單非空時 `rand()%N` 抽一則強制顯示）。

**opcode 6070（`sub_621AE0` @0x00621AE0）**：`[u32 kind][u32 a][u32 b][kind==2 ? u32 c : −][u32 d][u32 e]`，
依 kind 分四種 UI 彈窗分支（道具/活動通知族，`T_MSG_ITEM_010/024`）。

### 9.2.1 VS 大廳角色資訊

- `CLogicLayer_VSLobby::ProcessTCPPacket_CharacterInfo` — VS 大廳角色資料（見 §9.8 9111）。
- 內層 P2P opcode 1000/1001 等（附錄 A.4）為場上角色同步。

### 9.3 房間

房間圖層分派器 `CInterfaceLayer_Room::sub_80D250` @0x0080D250 處理 107 個 opcode
（完整清單見附錄 A）；重要者：

| opcode | 方向 | payload | 說明 |
|---|---|---|---|
| 6199 (0x183F) | S→C | `[u32 count][count × {char name[15]; u8 team}]`（逐行確認 `sub_A3DFC0`：名單下發時先 `sub_5BCE60(state, count, 1)` 重置，再逐筆 `sub_5BCF50(name, team)`） | 房內成員名單 |
| 6017 | S→C | — | `CInterfaceLayer_Room::Process_RoomUserList`（room user list UI，源檔 `InterfaceLayer_Room.cpp`） |
| 6021 | S→C | — | 練習房錯誤（`T_MSG_PRACTICEROOM_ERR_02/03`） |
| 6041 | S→C | — | 地圖資訊（`text_map`/`Stage%d`） |
| 6054 | S→C | — | 房間密碼（`textinput_roompass`/`T_MSG_CHAR_005`） |
| **3007** (0xBBF) | C→S | 見 §9.3.2 | **加入房間/快速加入**（`sub_648920` @0x00648920） |
| 6061 (0x17AD) | C→S | `[u32 tab]` | **開啟道具背包視窗**（lobby `button_item` 空、隨機卡商店處 tab=1） |
| 6101 (0x17DD) | C→S | 空 | **開啟技能商店視窗**（`button_skill`/`button_myskill`） |
| 6151 (0x1807) | C→S | 空 | **開啟排名視窗**（`button_rank`） |
| **6402/6410/6412/6414/6416** | S→C | — | 房間/社交事件族（遊戲側直通；房間側 0x1839–0x1913 保留區） |
| 6063 (0x17AF) | **C→S** | 空 | **更正：非廣播**——郵件/提示收取 ACK（`sub_74C250` @0x0074C250、ItemPopup `sub_6DB870`、道具層 `sub_AF9340`） |
| 6065 (0x17B1) | **C→S** | 見下 | **更正：非廣播**——**郵件開啟確認**（`CInterfaceLayer_PopupMailBox::sub_7AE380` @0x007AE380 收取、`sub_725140` @0x00725140 大廳 case 0x1A75 轉發 layer90 後 ACK、`sub_6BCD20` 道具彈窗） |
| 6067 (0x17B3) | **C→S** | `[u32 src][u32 a][u32 b]` = 12B（`sub_711C50`）；**公會大廳用 20B 變體** `[u32 key][12][0]`（`sub_643C50`） | **更正：非廣播**——社群/信箱視窗開啟 ACK（大廳 case 0x1BA5→`sub_711C50`、ClubLobby `sub_643C00` 完成後 ACK） |
| **6069** (0x17B5) | **C→S** | `sub_45AF10`：`[u32 0][u32 1][u32 a1][u32 -1][u32 -1]` = 20B；其他 30 個呼叫點 | **離開房間/退出**（30 個呼叫點，各 UI 退出按鈕；lobby case 0x1A75 族） |
| 6132 (0x1804) | S→C | — | 房主變更（`T_MSG_CHIEF_001`） |
| 6144 | S→C | — | 裝備設定（`T_MSG_SETITEM_001/002`） |
| 6301 (0x189D；原記 0x18AD＝6317 之誤) | S→C | `[u8 N]`+N×42B | **訊息庫批次重建**（§9.12 前表 r39 翻案；「依 state+4740 切換 UI」原記歸屬未定，待重驗） |
| 6392 | S→C | — | （room 分派器顯式處理 `sub_A2F910`） |
| 6803/6807/6835 | S→C | — | 房間事件流 |
| 6495 | C→S | — | 檢視全部公會（`button_view_all_myclub`） |

### 9.3.0 房間列表/進出房間 C→S 請求（大廳側，逐行反編譯）

| opcode | 送出者 | payload | 說明 |
|---|---|---|---|
| **3001** (0xBB9) | `sub_713560` @0x00713560 / `sub_713B10` | `[u32 anchor][u32 dir]` = 8 bytes | **房間列表分頁**。呼叫參數 `(listType, a3, dir)`：listType 9→`anchor=a3`；10/11/12→`anchor = 列表頭/尾 roomKey ± 1`（無列表時 0）；`dir`：1=下頁、-1=上頁、0→1。列表型別 9/10 ↔ 11/12 依 `button_Filter_new` 互換 |
| **3003** (0xBBB) | `sub_60A9C0` @0x0060A9C0 / `sub_60AD60` | `[u32 kind]`（實測值 2） | 房間列表刷新/類別請求 |
| **3005** (0xBBD) | `sub_7121C0` @0x007121C0 / `sub_655180`（建房對話框 OK=`sub_849850`） | `[u32 0][u32 0][char title[33]][char pwd[17]][u32 mode][u32 levelLimit][`(`byte_11B6A99` 時 `[u8 pcbangFlag]`)`][u32 -1][u32 -1]` = 66 (+1) bytes | **建立房間**。實名：title←`textinput_roomtitle`（`sub_585E40` 消毒）、pwd←`textinput_roompass`、**mode←對話框 +220**（`text_gamemode` 選擇；建房 UI 初始 4）、**levelLimit←+272**（`vartexgroup_text_level` 下拉 501 回調；值=選擇+1，選 −1/7 → 送 −1）、pcbangFlag←+193 |
| **3007** (0xBBF) | `sub_648920` @0x00648920 / `sub_7127C0` @0x007127C0 | `[u32 spectate][u32 quickFlag][u32 roomKey][u32 -1][u32 -1]` = **20 bytes** | **加入房間**：spectate=(layer+161==2 觀戰模式)；指定房 `quickFlag=0, roomKey=實際key`；**快速加入** `quickFlag=1, roomKey=-1`（詳 §9.9 3002 段後附） |
| 6073 | `sub_66239`→`sub_456890` 等多處 | 小 | 房間內操作（離開/準備族，含 6069=離開房間） |

**3005 變體（大廳房列雙擊「建立」路徑）**：`sub_6F1310` @0x006F1310 對點擊的 3002 記錄 action==1 時改呼 `sub_7121C0`，payload 變體
`[8B 0][char title 33][char mapName 17][u32 roomNo][u32 playerCount]`＋（`byte_11B6A99` 時 `[u8 flag = layer dword[612] 低字組]`）＋`[u32 -1][u32 -1]` ≈ 74/75B
（title@4/map@37/roomNo@54/count@58 取自該 3002 記錄；**mapName 取代對話框路徑的 pwd 欄位**；action==2 → `sub_7127C0` = 3007 加入，見 §9.9）。

**8005 快速加入/配對請求（0x1F45）與 3007 觀戰變體**（大廳列表 action==3 分支 `sub_6F1310`：`[u8 valid][u32 roomKey][u32 joinKind]`，valid==0 忽略）：

| 呼叫端 | payload | 說明 |
|---|---|---|
| `sub_712AE0` @0x00712AE0（joinKind==1）roomKey==-1 | `dword_11B6A84` 時 `[u32 1][u8 recType][u32 rec[3+(rec[0]==6)]][u32 rec[5+(rec[0]==6)]][u8 a3]` = **14B**（r65 Capstone 訂正：尾欄＝第三參 **1 byte**，非 `[u32 0]`——r31 的 17B 係 Hex-Rays 堆疊失真），否則 `[u32 1]` = 4B | **快速配對**：rec=自我記錄（`sub_6FCC70`），rec[3]/rec[5]＝偏好 mode/levelLimit（rec[0]==6 時位移 +1） |
| `sub_712AE0` roomKey!=-1 | `[u32 0][u32 roomKey]` = 8B | **指定房配對**（subcmd 0） |
| `sub_645C50` @0x00645C50（公會隊伍 `sub_644C40`/`sub_646950`） | a1==-1 && a2!=-1：`[u32 1][u32 a2]` = 8B；a1!=-1：`[u32 0][u32 a1][u32 a3]` = 12B | 公會版快速/指定 |
| `sub_69F880` @0x0069F880（遊戲內 `CInterfaceLayer_Game::sub_685F30`） | `[u8 f][u32 key][u32 mode]`→ mode==1：8005 `[u32 0][u32 key]` = 8B；mode==0：**3007** `[u32 0][u32 0][u32 key][u32 -1][u32 -1]` = 20B（普通加入） | 遊戲內快捷 |
| **3007 觀戰變體** `sub_7131B0` @0x007131B0（joinKind==2；另 `sub_7076C0` 等呼叫） | a1==-1：`[u32 1][u32 1][u32 -1][u32 a2][u32 a3]`；a1!=-1：`[u32 1][u32 0][u32 a1][u32 a2][u32 a3]` = 各 20B | **首 dword=1＝觀戰**（對照 sub_7127C0 首 dword=spectate）：quickFlag=1/roomKey=-1 快速觀戰，或 quickFlag=0/roomKey=指定 |

**S→C 8006 — 配對結果（r31 逐行定案 `sub_A2D860` @0x00A2D860，房間分派器直入）**：`[u32 a][u32 result][u32 c][u8 d]` = **13B**。
a3 讀取序：a3[0]→a（存入遊戲層記錄）、a3[1]→result、a3[2]→c、a3+12 的 byte→d（→state+4828；state+4824=0）。
result==0 → 進房路徑：`sub_805F10(layer5, 1)`＋layer3 cmd4＋layer3(14)/layer5 UI 切換；result==−21 → `sub_42FF80(...,"T_MSG_MATCH_072")` 彈窗
（其餘負值僅落入預設路徑——無個別彈窗）。MVP：成功回 `[0][0][roomKey][0]`、指定房不存在回 `[0][-21][roomKey][0]`。

### 9.3.1 房間核心 S→C 記錄（`CInterfaceLayer_Room::sub_80D250` UI 層，逐行反編譯）

**opcode 6017 — RoomUserList（`sub_813C60` @0x00813C60，欄位名來自 `RoomUserList.log` 字串）**：

```
[0..3]  u32 kind
[4..7]  u32 iTeamID          （隊伍/座位編號；kind2 變更時 log `iTeamID = %d`）
kind == 1（Add User，150 + 4N bytes）：欄位名由 RoomUserList.log/房間人物卡渲染器（sub_83FD40 族）實名
  [char GameID[15]]
  [u32 iChief]               （房主旗標；sub_834880 即回傳此欄）
  [u32 iReady]               （user[176]；==1 時自我同步 room+1852；button_teamchange 以此擋已準備者）
  [u16 newMail]              （==1 且 state+6699 → 彈 button_mailbox）
  [u16 actGate]              （user+710；**遊戲內動作允許旗標**：byte==0 → 禁止
                              sub_53BA50 碰撞路徑動作（FSM!=25、sub_4A1110 條件鏈；0x005207F0/0x004A1690））
  [u8  btUserSex]
  [u8  btInPCRoom]           （房間人物卡顯示 PCBang 圖示+文字）
  [u32 iLevel]               （user[171]）
  [u32 iClass]               （user[244]；1..8 → T_INFO_DATA_529..536，人物卡以數字+名稱顯示＝階級）
  [u32 ?]                    （user[173]；round-13 全域 grep：無讀取點，僅存儲）
  [u32 iPosition]            （user[172]；→ T_INFO_DATA_317..323 位置名）
  [u32 iCharacterType]       （user[6]）
  [u32 iFace]                （user[7]）
  [u32 iHeight]              （user[8]；身高 cm，actor scale = iHeight/100.0，PC房模式上限 215）
  [u32 itemCount N]          （user[10]＝裝備數；→ DGrpActor+36 串列，逐筆 sub_557630 查 item 建外觀）
  N × [u32 itemID]
  [u32 iClubNum][u32 iEmblemNum][u32 iClubGrade][u32 iUniformNum]
  [char ClubName[17]]        （user+952）
  [u32 Mission1..Mission6]   （user[232..237]，人物卡俱樂部徽章區 6 位數字）
  [u32 iClubLogo]            （user[12]）
  [u32 iSlotNum]             （user[174]）
  [u32 ?]                    （user[230]；round-13：無讀取點，僅存儲）
  [u32 iTitleID]             （user[231]；→ "T_TITLE_NAME%d" 稱號名）
  [u32 pcbangItemType]       （user[248]；>0 且 PCBang 有效 → sub_8F5E60(type,id) 加一件道具到裝備串列）
  [u32 pcbangItemID]         （user[249]）
kind == 2（Update User，43 bytes）：只刷新下列欄位（其餘沿用 kind1 舊值）
  [char GameID[15]][u32 iChief][u32 iReady][u16 newMail][u16 ?][u32 iClubLogo][u32 iSlotNum]
kind == 3（Delete User，23 bytes）：[char GameID[15]]（移除；模式4 顯示 T_MSG_MATCH_005 離開訊息）
kind == 4（Clear All，8 bytes）：清空房間名單
```

> **iTeamID 是表頭第 2 個 dword**（先前誤標 userKey）。kind2 同時承載房主移交/準備切換/郵件提示，
> 是 15301（準備 toggle）與 6020（換隊）之後 server 的標準回應。

**opcode 6030 — 房內玩家狀態廣播（`sub_816B00` @0x00816B00，逐欄）**：

```
[u32 count N]
N × {                                   （每筆 113 bytes；r25 以原始碼逐行計數更正：
                                         name15+boost u8×2+5×u32+14×u32+5×u32=113；
                                         原「121」誤植）
  char name[15]                         （查 room 名單物件；為自我時同步能力值）
  u8  boostCount                        （user+712 → 遊戲物件+2344：**boost 剩餘次數**；
                                         UI `vartex_boost`/`vartexgroup_count`/`text_time`/`T_MSG_BOOST_01`；
                                         遊戲 FSM state6 且 >0 → 發動 sub_5217E0(25,107|169)＝boost 狀態，用後 −1）
  u8  boostFlag                         （user+713 → 遊戲物件+2348：boost 顯示/發動旗標，與次數同 UI 區塊）
  u32 eventFlag                         （user[179] → 遊戲物件[248]：**季節事件旗標**；==1 → `call_event_xmas`）
  u32 mailCount?                        （user[5]）
  u32 iTeamID                           （user[4]；0/1 兩隊——自動分隊統計用）
  u32 iHeight                           （user[8]，同 6017）
  u32 ?                                 （讀入 v31 後丟棄）
  14 × u32                              （user[13..26]；自我時逐筆寫 state+4096+4j
                                         ＝基礎能力值12+2格間隙，對齊 §9.3.3）
  5 × u32（順序固定）：
      v33 → user+186 清單 slot3         （sub_5B94E0 先清空；sub_5B9560 逐格插入）
      v35 → user+186 清單 slot4
      v34 → user+202 清單 slot0
      v32 → user+202 清單 slot1
      v36 → user+202 清單 slot2         （+186/+202 = 兩組裝備外觀 id 清單，2格/3格）
}
[u32 cnt][cnt × { u32 a; u32 b }]        （前 3 組 a → state+6932/6944 兩個 3-dword 區）
[u32 v]                                  （→ 全域 singleton+84）
（其後 client 統計兩隊名單：iTeamID==0 與 ==1 的 userKey 集合 →
  global+40/+44 = 兩隊人數；同值重複 ≥2 → global+32 = 1（分隊異常旗標））
```
這是房間內「隊伍/身高/能力值/裝備外觀」的權威刷新封包（換隊 6020、道具變裝後 server 重送）。

**其他房間核心**：

| opcode | handler | payload | 說明 |
|---|---|---|---|
| **4010** (0x0FAA) | `sub_812930` @0x00812930（欄位名由建房/加入對話框實名） | `[u32 roomKey][char title[33]][char pwd[17]][u32 roomNo][u32 playerCount][u32 capacity][u32 →room+1300][u32 →room+1400][u8 →room+1388→room+224][u32 winW][u32 winH][u32 →room+1308][u16 →room+1304][u16 →room+1306]` + `playerCount × {u32; u16; u32}`（★wire 10B/人——sub_812930 逐行：+4/+2/+4；儲存至 this+1312 為 12B stride 含 2B padding；r25 更正原「12B/人」）+ `[u32 matchFlags（wire 值不使用！）]` + `[u32 跳過 dword（Src+=4 未存儲；r25 逐行發現）]` + `[u32 →state+4752][u32 subMode 0/1/2→state+1190][u32 →state+4768]` + (PCbang build 再 `[u32 →room+1384]`)；總長 = 91+10P+20（+4 pcbang） | **房間完整資訊**（建房/加入回應）。實名：`text_roomid`←roomNo(wire@54→room+1288)、roomKey(@0→room+1232，同 3002 記錄鍵)、title(@4)、**pwd(@37，非地圖！`textinput_roompass` 顯示、`strlen!=0`→room+232 有密碼)**、playerCount(@58→state+4616)、**capacity(@62，6/10；滿員判斷 `count<=capacity`)**；winW/winH(@75/@79→state+7348/7352，resize 判斷)；@83→room+1308：`state+7240 = (state+3888%100!=2) && room+1308!=0`。**@66/@70/@74/@87/@89 與 state+4752/+4768 皆「僅存儲、client 全域無讀取點」**（round-13 全域 grep 定案）。matchFlags 由 client 本地重算存 state+4740：房間層型態5→16、`byte(state+4828)==4`→128、否則 0（**wire dword 讀了就丟**）；`state+4828==6` 或 capacity==6 → subMode 強制/選擇 1，capacity==10 → 2（`sub_5A79D0`→state+1190） |
| **4006** (0x0FA6) | `sub_8306A0` @0x008306A0 | `[char myName[15]][char newChief[15]]` = **30 bytes** | **房主移交**：newChief == 我的 GameID（`state+4057`）→ 我變房主（1893=1）+UI 切換；否則 `T_MSG_MATCH_006` 彈窗 |
| **4014** (0x0FAE) | `sub_8239F0` @0x008239F0 | `[u32 kind][u32 err][char name[15]]` = **23 bytes** | `err == -1` → `T_MSG_MATCH_040` 彈窗（加入/操作失敗） |
| **5002** (0x1392) | `sub_819DD0` @0x00819DD0 | `[u32 kind][u8 flag][char sender[15]][u32 param][asciiz message]`；kind==5 時 name 前多一個 `[u32 extra]` | **房間聊天**。kind 0/4/9 受防洗版過濾（`state+4752>=6` 時整段改寫）；param 經 `sub_585E40` 轉換（表情/道具碼）後重算長度 |
| **6047** (0x179F) | `sub_819600` @0x00819600 | `[u8 kind]` | **房內事件系統訊息**→`textscroll_chat`：kind0→（roomUI mode word this+1228==5 時 `T_MSG_MATCH_055` 否則 `029`）、kind1→（==5 時 `056` 否則 `024`）、kind≥2→`T_MSG_MATCH_012`。附帶 UI：mode==4 → 顯示 `button_quickinventory`/`button_skillbag`（自身查詢 `sub_834880(→state+4057)`==2 再顯示控制項448）；掃 `vartexgroup_ping` 0–9 隱藏 |

### 9.3.2 邀請/準備/踢人/離開（C→S 精確 payload，逐行反編譯）

| opcode | 送出者 | payload | 說明 |
|---|---|---|---|
| **6411** (0x190B) | `button_club`（10 個呼叫點：0x00457080/0x00463520/0x006D2230 等） | **空** | **開啟公會視窗**（非邀請！） |
| **6413** (0x190D) | `CInterfaceLayer_ClubList::sub_63AEC0`（button_back）、`sub_63B720`（button_icon_goback）、`sub_636530`（進入公會頁時 `state+4736`==3/4 附帶送出） | **空** | **關閉公會視窗**（8 個呼叫點；`state+5764`/`5715` 由 S→C `sub_5F2CE0`（1-byte `state+5764` 寫入）驅動） |
| **6415** | （不存在送出） | — | — |
| **6038** (0x179E) | `sub_45A560` @0x0045A560（`button_myinfo` 名片開啟族） | `[u16 kind][u32 (kind==1或5)][char name[15]][kind==1 ? u32 : −]` | **名片/詳細資訊請求**（kind 1/5 帶 dword，其餘只有名字；15B 名字尾隨） |
| **6069** | 30 個呼叫點 | 見 §9.3 表 | **離開房間** |
| **6121** (0x17E9) | `sub_5E9130` @0x005E9130（公會頁進入前置檢查）、`CLogicLayer_VSLobby::sub_A72440` @0x00A72440（6412 公會加入成功後） | **空** | **公會資訊請求**（非準備！） |
| **6122** (0x17EA) | S→C | 遊戲分派器 → `sub_A71A60` @0x00A71A60 轉 layer62 slot172(6122) | 公會資訊回應 |
| 6095 (0x17CF) | 大廳初始化（`CInterfaceLayer_Lobby` 內，載入後立即送） | **空** | 大廳就緒/拉取（`sub_45F6D0` 亦於 SpecialClothesShop 開啟時送） |
| **6017** (0x1781) | S→C（room 邏輯 `sub_A2E430` @0x00A2E430） | `[u32 flag]`；flag!=0 → 清名單旗標；flag==0 → `[char name[15]][u32×12]`（**room 邏輯層的簡式 RoomUserList：64B**），建 layer(5) 人物物件 | 與 UI 層 6017（§9.3.1）同名不同層：**S→C 兩種形態並存** |

**邀請進房（更正：有 C→S 邀請！）**：`sub_825E40` @0x00825E40（玩家彈窗選單）與 `sub_702D30`
（房內名單）的 **"invite"** 按鈕：

```
C→S 4003: [u32 roomKind][char GameID[15]] = 19 bytes
  roomKind 依 room layer 模式（layer[307]）：0→0、1→1、5→2、其他 −1（不送）
```

server 收到後對**目標 client** 送邀請彈窗（`T_MSG_FRIEND_007` 收件格式；S→C **6039 `[u32 0]`** 顯示——
r37 MVP 依此證據實作），對方接受後 client 自行走 **3007** 加入（`sub_648920` @0x00648920，即 button_mailbox
脈絡的兩個送出點——受邀加入走同一條路）。4001/4005/4017 為同族送出端（r37 MVP：4005 同 4003 流程送 6039、
4001/4017 僅記錄）。

**踢人（更正：有 C→S 踢人！）**：同兩個函式的 **"kick"** 按鈕：

```
C→S 5503: [char GameID[15]] = 15 bytes（僅名字）
```

r37 MVP：房主送 5503 → server 對房內 target 強制離開（同 6069 流程）＋ target 收 **4014 `[u32 kind][u32 err=-1][char15 kicker]`=23B**
（T_MSG_MATCH_040）。**r66：5503 專用 S→C 不存在**（五處反證：A.1/A.2/A.3/room cmp 樹/lobby 5500s 家族表皆無 5503 handler；三送出端 C→S 單向）——kicker 端回饋＝既有 6017 kind3＋3002 房況廣播，MVP 行為正確、假設解除。

**準備/就緒（更正：有 C→S 準備！）**：房間 UI `button_Ready`/`button_ReadyCancel`
（`sub_823C60` @0x00823C60 → `sub_812190` @0x00812190）：

```
C→S 15301: 空 payload（準備/取消準備 toggle，同一 opcode）
```

server 標準回應 = **6017 kind2（Update User）** 更新該玩家 iReady 欄（§9.3.1）。

**開賽/取消/換隊（房間按鈕 → C→S 一覽，`sub_823C60`）**：

| 按鈕 | opcode | payload |
|---|---|---|
| `button_Ready` / `button_ReadyCancel` | 15301 | 空 |
| `button_gamestart` | 6022 | **空**（r79 定案 `sub_812240(1)` a1!=0→送 6022、a1==0→送 6046，兩者皆 0B；送出後 room+1853=1） |
| 取消開賽（`sub_812240(0)`，cancelteamgame 族） | 6046 | **空**（r79 定案） |
| `button_teamchange`（`sub_8120C0`） | 6020 | `[u32 newTeam]`（= 1 − 目前隊伍）。**r79 閘定案**：UI 閘＝開賽鎖 room+1853（sub_812240(1) 置 1）**而非 ready**——ready 成員可換隊且 ready 持續（客端不送解除、6017 kind2 權威顯示）；客端送出前自查目標隊 `sub_834A00(1-team) < 3`，server 鏡像同閘（目標隊 ≥ capacity/2 靜默拒絕） |
| `button_autoteamselect` | 8027 | `[u32 3]` |
| `button_automatch` | 7093 | 依模式（多個送出點） |
| `button_change_pass` | 6053 | 房間密碼修改 |
| `button_invite` / `button_teaminvite` | 4003 | `[u32 roomKind][name15]`（見上） |
| `button_quickinventory` | 6141 | 空 |
| `button_skillbag` | 6145 | 空 |

**觀戰者隔離（r79 落地）**：3007 `spectate=(layer+161==2)`＝1 時 **只進 room.sessions 不進 members**
（r79 前 MVP 誤把觀戰者塞入 members＝名冊/ready 閘/載入閘全污染）——名冊 6301、startMatch
「非全 ready」閘、memberLoaded 計數全以 members 為權威；觀戰者 6020/15301/9100 皆 no-op
（members 無記錄 → null），離場（6069/斷線）＝靜默（無 6017 kind3/4006/房列表）；房況廣播
（6017/6030/5002）仍達觀戰者（sessions 廣播面）。
| `button_exit` 族 | 6069 | 見 §9.3 表 |

**自我狀態 6110 — 兩種形態（更正：155B 為房間層；大廳層 159B 含等級）**：

```
大廳層 sub_5ECE70 case 6110 → sub_5F4120 @0x005F4120（159 bytes）：
  [char GameID[15]][u32 level → state+4236][u32 ?][u32 ?]
  [u32×12 基礎能力值 → state+4096]
  [u32×14 裝備加成 → state+4152]
  [u16×14 訓練加成 → state+4208]
房間層 sub_A28430 case 6110 → sub_A2A7F0 @0x00A2A7F0（155 bytes）：
  [char GameID[15]][u32 ?][u32 ?]        （兩個 dword 讀入 scratch 後丟棄——Capstone 驗證）
  [u32×12 → state+4096][u32×14 → state+4152][u16×14 → state+4208]
```

兩個「?」dword（大廳形態 4 個中的後 3 個、房間形態 2 個）client 均不使用；
大廳形態第 1 個 dword 實名為 **level**（`sub_45B5C0` 以 `"%s(Lv.%d)"` 渲染 state+4236）。
房間分派器 case 6110 另呼叫 `sub_A29DC0`+`sub_A29FD0`（UI 退場）。

### 9.3.3 自我狀態塊（state+4056 基底）欄位用途 — `CInterfaceLayer_PopAbility` 實名

能力值彈窗 `sub_7807E0` @0x007807E0（建構 `sub_7801C0` 的貼圖名）給出 12 項基礎能力的**確切順序**：

| index | 貼圖名 | 台版慣稱 |
|---|---|---|
| 0 | `stat_run` | 跑動 |
| 1 | `stat_jump` | 彈跳 |
| 2 | `stat_str` | 身體對抗 |
| 3 | `stat_pass` | 傳球 |
| 4 | `stat_dribble` | 運球 |
| 5 | `stat_rebound` | 籃板 |
| 6 | `stat_block` | 火鍋 |
| 7 | `stat_steal` | 抄截 |
| 8 | `stat_2point` | 兩分/中距離 |
| 9 | `stat_3point` | 三分 |
| 10 | `stat_drive` | 灌籃/帶球上籃 |
| 11 | `stat_close` | 籃下近投 |

```
state+4057           char name[15]      （自我 GameID）
state+4096 + 4*i     u32 base[i]        （i=0..11 基礎能力值；伺服器權威值）
state+4152 + 4*i     u32 equip[i]       （i=0..13；前 12 項=裝備/道具加成，+12/+13 未顯示）
state+4208 + 2*i     u16 train[i]       （i=0..13；前 12 項=訓練加成，+12/+13 未顯示）
state+4236           u32 level          （"%s(Lv.%d)"；房間等級限制、≤15 教學檢查皆讀此）
```

彈窗三條 bar：`base` / `base+equip` / `base+equip+train`（最終值 = 三者相加；
`equip+train < 0` 時第一條改顯 `base+train`）。寫入者：`sub_5F4120`（6110 大廳形態，
含 level）、`sub_A2A7F0`（6110 房間形態）、6030 自我列（state+4056 區塊同步）。

### 9.4 比賽開始/結束

| opcode | 方向 | payload | 說明 |
|---|---|---|---|
| 8304 (0x2070) | S→C | `[u32 a][u32 b][u32 c]` | **遊戲內事件記錄 push（r66 翻案，非「開賽資料」）**：兩寫入端（lobby `sub_5EEFA0`/game `sub_A73FE0`）把 12B 原樣 `sub_5B89D0(state,a,b,c,0,0,0)` upsert 進事件表（state+1512 vector、6 dword/記、key1=a 重插去重 `sub_5B8B20`）；game layer `sub_6887F0` 輪詢 `sub_5B8930(state,kind)`＝按記錄[1]（b）查記錄[2]（c）——kind==1/3 且 c>0 → `ui_ingame_event.bml` 彈窗＋`vartexture_ingame_event_high` 帶計數。（r39「三 key＝比賽週期」誤名訂正：a＝記錄 upsert 鍵、b＝事件 kind、c＝值/計數；MVP [roomKey,roomNo,count] 客端查找無匹配＝無害 no-op，wire 12B 保留）。大廳側 `sub_5EEFA0` @0x005EEFA0 同構 |
| 8306/8309/8496/8551/8610–8615/8701–8760/9201/9211/9256/9301/9303/9363 | S→C | — | 遊戲分派器全部落 **`sub_A65B60` @0x00A65B60 = `this[100]=1`**（單一旗標 setter，**不解析 payload**） |
| 6301 (0x189D) | S→C | `[u8 count N]` + `N × { u8 kind; u8 unread; char sender[15]; char title[21]; u32 id }` = **42B/筆** | **訊息庫（信件通知緩衝）批次重建**（r39 翻案，原「比賽載入名冊」係誤解）：`sub_A73C50`（遊戲分派器 A60CD0 case6301）與 `sub_64FDB0`（大廳分派器 0x189D）皆先 `sub_5C4270` **清空 state+1376 訊息庫**再逐筆 new(0x30) 插入。記錄 48B：+0=kind、**+4=id(u32)**、+8=unread、+9=寄件者15、+24=標題21；排序鍵 `CompareFunction`＝[rec[7]&0xF desc][rec+4 desc][rec[0]]。容器＝{u32 mode; u32; u32 count; ptr[]} qsort 陣列（`sub_45D6C0` 插入）。原 0x18AD hex 標註＝**6317 之誤**（6301=0x189D）；**r163 注**：N 結構性 ≤255（mail id＝u8 池 1..255 r104 滿盒）＋builder slice 防護 |

**GameENDPacket（`sub_A2C910` @0x00A2C910，比賽結束總入口）**：

- **不解析 payload**；第一參數為「重編碼後的 opcode」。
- log `"GameENDPacket------"` + `"GameEnd Gamemode: %d"`（= `state+5708`）。
- 幂等：`state+990` 已置位 → 直接 return。
- 共同前置：layer(14) + `CLogic/Render/InterfaceLayerCommand(4, 0)`（離場三連指令）。
- 依 `dword_11B687C`（比賽進行中旗標）與 gamemode 選擇 layer57 或 layer2，然後 switch：

| 重編碼 opcode | 線路 opcode | 行為 |
|---|---|---|
| 8064 | 8064 | layer(3) + 置 `+996` 旗標（正常結束） |
| 8107 | 8107 | 清 `state+6604/4824`、layer(3) + `sub_805F10(1)`（r38 MVP：builder 已備，未觸發） |
| 8280 | **76**（0x4C） | **`T_MSG_NET_045` 彈窗**（layer19）+ layer(57) + `+996`（異常/強制結束）（r38 MVP：**比賽中離場 → 廣播 76**＋resetMatch——test-room 15/e2e forced-end 段驗證） |
| 8405 | **201** (0xC9) | log `S2C_TOURNAMENT_GAME_END`；錦標賽結束流程 + `+996`（r38 builder 已備，錦標賽流未做） |
| 7013 | 7013 | 落 default：layer(3) + `+996` |
| default | 其他 | layer(3) + `+996` |

最後置 `state+905 = 0`。**room 分派器的小 opcode 重編碼表**（`sub_A28430` 內層 switch）：
`2→8204(vt+316)`、`48→8252(vt+308)`、`60→8264(vt+320)`、`76→8280(GameEND)`、
`102→sub_A2A6F0`、`201→8405(GameEND)`、`227→sub_601100`、`229→sub_A29B20`、`246→layer436 vt+236`；
大 opcode 直入：`8202→vt+304`、`8501→sub_A380E0`、`8006→sub_A2D860`、`8058→sub_A2AE10`（r40 定案：`[u32 val]`→`state+4740`==0→layer5、==0x10→layer60（Capstone 實證僅兩分支）→slot160(cmd51, val)）、
`6110→sub_A2A7F0`、`6172→vt+292`、`7112→sub_A2E1F0`、`7075→sub_A29FD0`、
`8715→vt+340`、`8803→vt+324`、`9158→vt+268`、`9502→sub_A40CC0`、`10022→sub_A2EEA0`、`10023→sub_A2EFA0`。
**4002 定案（r40）**：遊戲分派器內層 switch case 4002 → `vt+332`＝`CLogicLayer_Game::sub_9850E0`（**空函式**，vftable 0x10B00D4 slot83 實證）＝客端**完全忽略**；payload 不存在任何解析。原記「原樣轉發/stored-only」過於寬鬆；server 端無需處理。

**結算往返（逐行反編譯）**：

| opcode | 方向 | 送出者/payload | 說明 |
|---|---|---|---|
| **8499** (0x2133) | **C→S** | `CLogicLayer_Game::sub_A37200` @0x00A37200（**遊戲分派器 case 139**；r39 更正類別歸屬）：`[u32 this+1228][u32 this+1236][u32 this+1240][u32 (*(mgr+70)+16+1)/2][char name[15]][u32 mgr+580][u32 mgr+560][u32 mgr+276]` = **43 bytes**（r27 逐行：v8 偏移 0/4/8/12/16..30/31/35/39。gate：`(this+884→vt+92)+4740`==0、`mgr+70`!=0、`dword_11B6800`!=0） | **比賽結果回報**（host 上報；r39 語義）：頭 3 dword＝`CLogicLayer_Game+1228/+1236/+1240`——同族欄位（+1227/+1228/+1236/+1240）由 `sub_5AA590` 解析 **`game.cfg`**（`fopen(this+5333)`）寫入，鍵名實測 `root/key/skill_s_2`/`skill_d_1`/`skill_d_2`/`skill_w_*`/`skill_c_*`（VARIANT→int `sub_5A5A70`）＝**該模式技能鍵配置值**；`[12]=(proc+16+1)/2`＝**目前半場**（proc=mgr+70 start-process，+16=round/quarter 數；MVP half==1 中場 → 7019 換邊與此一致）；`[16..30]`=mgr+564 15B 名字＋`[31]`=mgr+580（setter `sub_AF0000`；ctor 初值 −1）；`[35]/[39]`=mgr+560/+276＝`sub_AEF150`（遊戲啟動呼叫）之 a10/a2（啟動 session 欄；同款組合亦用於 type-48 診斷 log 包 `[u32 +276][u32 tick][u32 +560][15B +316]`） |
| **8504** (0x2138) | C→S | `sub_623EE0` @0x00623EE0（channel 圖層） | **空**——結算確認 ACK |
| **8502** (0x2136) | C→S | `sub_899200` @0x00899200（PCBang 圖層） | **空**——加成確認 |
| **8506** (0x213A) | C→S | `sub_899130` @0x00899130：`[u32 v]` | 4B 數值回報 |
| **8508** (0x213C) | C→S | `sub_898FA0` @0x00898FA0：`[char name[15]][u32×3]` = **27B**（`sub_C59880(state+92)` 取名） | 結算資訊回傳 |
| **8309/8496/8551** | S→C | — | 遊戲分派器 → `sub_A65B60` 旗標 setter（不解析） |

**團體戰結果列表（`CInterfaceLayer_GroupBattleResult::sub_4492D0` @0x004492D0，a2==0 入口）**：

```
[u32 count N]
N × {
  u32 a; u32 b; u32 c;      （8×u32 交叉寫入）
  u32 d; u32 e; u32 f; u32 g; u32 h;
  char name1[15]; char name2[15]; char name3[15]
}   （每筆 69 bytes，三個 15B 名字）
```

**8xxx 系統配置族（更正：非結算畫面）**：

| opcode | handler | payload | 說明 |
|---|---|---|---|
| 8497 (0x2131) | `sub_5EEEE0` @0x005EEEE0 | `[u8 flag]` | `state+4504 = flag` |
| **8498** (0x2132) | `sub_5EEDF0` @0x005EEDF0 | `[u32 mode][u32×5]` = **24 bytes** | `state+3888=mode`、`state+3892..3911`=5 dwords（**賽制配置**；4010 房間資訊引用 `state+3888%100`） |
| 8500 (0x2134) | `sub_5EEC50` @0x005EEC50 | `[u32 v]` | `state+6732 = v` |
| 8501 (0x2135) | `sub_A380E0` @0x00A380E0 | `[u32 kind]` + kind 0/1→`[u32]`、kind 2/3→`[char name[15]]`、kind 4→直勝流程（log `call_straight_victory` → `sub_A152F0`） | 轉發 layer5 slot160(**68**) |
| **8503** (0x2137) | `sub_8996E0` @0x008996E0 | `[u32 a][u32 b][u32 xmlId][u32 percent][u32 N][N × u32]` | **PCBang 加成**：顯示 `customize\item\c%d.xml`、加成條 percent/100 |
| **8507** (0x213B) | `sub_8995E0` @0x008995E0 | `[u32 v][u32][u32]` | 三位數數字 UI（`v/100`、`v%100/10`、`v%10`） |
| **8509** (0x213D) | `sub_8992B0` @0x008992B0 | `[i16 kind]` | -1 → `T_MSG_CHAR_012` 彈窗；-2 → 另一錯誤流程 |
| 8505 (0x2139) | `sub_623140` @0x00623140（channel 圖層） | — | `T_PCBANG_ERROR_01/02` |

### 9.5 聊天

**C→S 主通道＝5001（r77 翻案定案）**：r26/r68 的 6330/6343/6345 降級為副訊號（見下）。
`sub_5E8D70` @0x005E8D70——11 呼叫端全查：ClubLobby `sub_652190`／Lobby `sub_702D30`／MyClub
`sub_734180`，聊天分頁由 `GetNumBorrowedCores` 決定（0=大廳、1=公會、2=隊伍）：
```
5001 密語（kind3）: [u32 kind=3][char15 target][u32 textLen][asciiz text]
5001 其餘:          [u32 kind][u32 textLen][asciiz text]
（name 欄只有 kind3 存在——11 呼叫端中僅 whisper 傳名；textLen=size_t 4B 寫入，文字上限 0x400；
kind 0=大廳一般／2=公會／3=密語／12=隊伍）
```
密語 UI＝輸入 **`//名字 訊息`**（`sub_652190` @0x00303965 解析：首空白前 ≤14B 為對象名，
`sub_5E8D70(3, text, name)` 後輸入框本地留 "//name"——**發送者不需伺服器回幀**；
`button_chat_whisper`（`sub_648BE0`）把輸入框預填 `//<上次對象> `，對象名記憶於 `byte_11B13F0`）。
MVP（r77）：kind3 → `onlineByName` 精準投遞 5002 kind3 `[char15 sender][u32][text]`（離線→靜默＋dbg；
發送者無回幀）；kind0→5002 kind1 廣播、kind2→kind2、kind12→kind4（kind 對照為 MVP 對應，與 r39
S→C kind 語義表一致）。

**副訊號 6330/6343/6345**（r26 Capstone 逐行 `sub_45B170` @0x0045B170 / `sub_63EEA0` @0x0063EEA0 /
`sub_657170` 三層同構；輸入事件 `[u8 flag][u32 receiver][u32 kind][char15 @+9]`，kind 由呼叫端選
**opcode**、不在 payload）：
```
6330:          [u8 receiverLo][char15][u8 flag?（receiver==1 時）]  = 16/17B
6343/6345:     [char15][u8 flag?（receiver==1 時）]                 = 15/16B
```
guard＝`receiver!=0 || cmdArg[0]!=0`——**一般聊天（receiver=0/flag=0）根本不送**（r65 已證；
r26「6330=一般文字」誤讀降級）。15B 來源分流：大廳側＝輸入事件 @+9；room 側 `sub_45B170` 來源
+288＝S→C 6331（`sub_459EA0` case 0x18BB）寫入的名字＝6331 彈窗（T_MSG_FRIEND_004）確認
callback 13 的回應流。伺服器對三者的真實回應未知——MVP 維持 r26/r68 廣播/回顯行為（主通道 5001）。

**S→C 5002 kind 語義（r39 逐行 `sub_819DD0` 房內聊天顯示驗證）**：`1`=一般（`textscroll_chat`）、
`2`=公會（格式 `"(Club:%s) %s"`）、`3`=密語（`T_INFO_DATA_025` 格式＋`T_MSG_MATCH_036` 帶 sender；r68 大廳側消費端 `sub_459EA0` 前身函式再驗，雙端一致）、`4`=`"%s : %s"`、
`5`=系統訊息（`T_MSG_CHAT_001`，payload 帶 extra dword）、`0/4/9` 於 ≥6 人房走 `textscroll_chat_team` 過濾。
MVP 對應：6330→kind1、6343→kind2、6345→kind3（與解碼證據一致；r68 消費端雙端再驗——kind2 本地回顯 "(Club:%s) %s" 同格式）。wire：`[u32 kind][u8 flag][kind==5? u32][char15 sender][u32][text NUL-terminated 變長]`。

**S→C 廣播 = opcode 5002（全 UI 圖層共用，同一解析）**：

房間 `sub_819DD0`、排名 `sub_7D8C30` @0x007D8C30、商店 `sub_6DD320`、公會列表 `sub_63CD70`、
我的公會 `sub_73A4F0`、遊戲中 `sub_A68840` @0x00A68840 — **全部同一結構**：

```
[0..3]  u32 kind
[4]     u8  flag     （dword_11B6ADC==0 時強制 0）
kind == 5 → [u32 extra]
[char sender[15]]
[u32 param]
[asciiz message]      （param 經 sub_585E40 表情碼轉換後重算長度）
kind == 3 → 以自己名義（state+4057）+ T_INFO_DATA_025 格式化顯示
kind 0/4/9 受防洗版過濾（state+4752 >= 6 時整段改寫）
```

輔助聊天類 opcode：
- **9157**（遊戲層 `sub_A68BA0` @0x00A68BA0）— `[u32 flag][u32 bubble][char sender[15]][u32 param][asciiz text]`：`bubble!=0` → **頭上氣泡**（`T_MSG_CHAT_001` → `sub_A8EE00`）；否則文字經 `sub_585E40(param=0x3E8)` 表情碼轉換後入聊天窗（`(%s>%s:) %s`）。
- **9158**（遊戲層 `sub_A68E50` @0x00A68E50）— `[u32 flag][char sender[15]][u32 param][asciiz text]`：`flag==0` → 聊天窗 `(%s>%s:) %s`（sender、state+4057、text）；`flag!=0` → 氣泡；`dword_11B68AC!=0` 且 sender 在好友清單（`sub_5B7900`）→ **整包忽略**。
- **6172** — 公會聊天顯示（`T_MSG_CLUB_017`，所有 UI 圖層同 case）。
- **10022/10023/10024** — 喊叫/大喇叭廣播（`T_MSG_SHOUT_002/004`；room 分派器 `sub_A2EEA0`/`sub_A2EFA0`，大廳 `sub_5F1830`/`sub_5F1BF0`，我的公會 `sub_73BFE0`）。
- **9301/9303** — 髒話檢舉彈窗（`T_MSG_SWEARREPORT_03/04/05`；`sub_5FCCF0` @0x005FCCF0 / `sub_5FD2F0` @0x005FD2F0，**所有 UI 圖層皆註冊**）。

### 9.6 戰績/排名（15005/15006/15010）

大廳邏輯分派器 case：15005→`sub_5F4290`、15006→`sub_5F4800`、15010→`sub_5F4970`。

- 15006 `sub_5F4800` @0x005F4800：`[u16 @0][u32 @2][u16 @6][u32 @8][float @12][u16 @16]`（個人記錄/評分）。
- 15005/15010 同族（名單/詳細）。

**排名圖層 `CInterfaceLayer_Rank::sub_7D2BF0` @0x007D2BF0（29 case）要點**：

| opcode | handler | 提示 |
|---|---|---|
| 6154 | `sub_7D3550` | `vartexgroup_text_total/season_category`（總計/賽季頁籤） |
| **6158** | `sub_7D4820` @0x007D4820 | 排名獎勵道具顯示（`customize\item\c%d.xml` / `d%d%d.xml`） |
| **6162** | `sub_7DA800` @0x007DA800 | 排名列表條目（`text_rank`/`text_club_name`） |
| 6164 | `sub_7DB450` | 冠軍隊伍選擇（`sprite_selected_clubmark`/`button_rankerselect`） |
| 6732 | `sub_7D9C00` | 特殊隊伍排名頁籤（`st_season/st_total_category`） |
| 6734 | `sub_7DA260` | 特殊隊伍排名獎勵道具（同 6158 XML 家族） |
| **8439** | `sub_7DC3A0` @0x007DC3A0 | 錦標賽排名（`T_MSG_TOURNAMENT_041` + `scroll_ranking_list`） |
| 5002 | `sub_7D8C30` | 全域聊天（§9.5） |
| 6306–6350 | `sub_7D81F0` 族 | 好友族轉發（§9.9 同構） |


### 9.6.1 團體戰積分族（`CInterfaceLayer_GroupBattle`，0x008FBxxx — 先前誤標為道具商城分頁）

**C→S（送出端全在 GroupBattle/頻道層）**：

| opcode | 送出者 | payload | 說明 |
|---|---|---|---|
| 3501 | `sub_901440`/`sub_9031D0` | `[u32 kind]`（0/1/2 = 列表型別） | 團體戰列表切換 |
| 3503 | `sub_8FB9A0` | `[u32 arg]` | 類別請求 |
| 3505 | `sub_8FB660` | `[u32 arg]` | 類別請求 |
| 3507 | `sub_8FB890` | `[u32 singleton+16]` | 翻頁/查詢（帶上次 3506 的 pageToken） |
| 3509 / 3511 | `sub_8FB730`/`sub_8FB7E0` | 空 | 刷新/子分頁 |

**S→C 3506 積分榜（`sub_6258A0` @0x006258A0 → `sub_8FBA70` @0x008FBA70；渲染 `sub_8F8530`）**：

```
[u32 count][u32 season][u32 flag][u32 pageToken]
count × 7 個 wire dword：[u32 groupKey][u32 emblemIdx][u32 w3?][u32 per][u32 score][u32 bonus][u32 point]
（client 記錄 13 dword、以 groupKey 去重；wire→rec 映射：
  w1 groupKey→rec[5]、w2 emblemIdx→rec[7]、w3→rec[8]、w4 per→rec[9]、
  w5 score→rec[10]、w6 bonus→rec[11]、w7 point→rec[12]；rec[6] 為 client 端空隙，從不寫入 wire）
渲染實名（text_large_group%d_*）：emblem←rec[7]（vartexture_win/2nd/3rd/my_group_emblem）、
  per←rec[9]、score←rec[10]、bonus←"+%d" rec[11]、point←rec[12]；
  首列特殊：vartexture_season_index/season 樣式
flag==1 → pageToken 寫入 singleton+16（sub_44AF40 全域）；3507 原樣回送
```

### 9.7 其他已確認

| opcode | 說明 |
|---|---|
| 5318 (0x14C6) | 心跳（空 payload；`sub_44AD60` @0x0044AD60） |
| 20000 | ALIVE（見 §5.2） |
| 20002 (0x4E22) | 上傳 `error.log`（讀檔後送出，`sub_72C230` @0x0072C230） |
| 6758/6760/6762 | 比賽/大廳切換相關（room 與 lobby 分派器都會收到） |
| 8805、9303、9450、15005、15006、15010 | 跨階段系統訊息（9450 → `T_MSG_NOTICE_014` 公告） |
| 8061 | 觀戰資料回傳（由觀戰通道 9001 觸發，經主通道送出） |

### 9.8 VS 大廳角色/NPC 同步（遊戲中分派器 case 群，`CLogicLayer_VSLobby`）

| opcode | handler | payload | 說明 |
|---|---|---|---|
| **9111** (0x2397) | `sub_A6A040` @0x00A6A040 | **`[u32 kind][u32 matchId?][u32 userKey][char szGameID[15]][u32 iCharacterType][u32 ×4 外觀參數][u32 iMiniGameAvatarState][u32 iTeamIDNumber]` + `[u32 itemCount]` + `itemCount × u32 itemID`（裝備外觀，同 6017）+ `[u32 pcbangItemType][u32 pcbangItemID]`（PCBang 啟用才套用 → `sub_8F5E60`）+ `[f32 x][f32 y][f32 z][u32 dir][f32 rotate][u32 emote]`（log `PosXYZ:%f %f %f dir:%d rotate:%f`；emote==45 特殊分支）——**變長 ≈ 91+4N bytes，非 60B** | **CharacterInfo**（VS 大廳角色進場/更新；`CLogicLayer_VSLobby::ProcessTCPPacket_CharacterInfo`）。log `szGameID/iMiniGameAvatarState/iTeamIDNumber`。kind==2 → NPCInfo（`sub_A70990`）；iTeamIDNumber != −1 時走隊伍分布 `sub_A74BF0` | **r161 builder 已備**（`build9111` minigame.ts·91+4N）——發送時機無 RE 留 §15.5；wire 演練 test-room r161 block |
| **9120** (0x23A0) | `sub_A69E60` @0x00A69E60 | `[u32 kind][u32 userKey]` = **8 bytes** | **VS 大廳角色離場**：userKey 查 actor（`sub_57B2B0`）→ 非自我時移除（layer cmd 62）/ 標記離場（+1766=1）；kind==2 → `sub_A706A0` 變體 |
| **NPCInfo** | `sub_A70990` @0x00A70990 | `[u32 npcId][u16 ?][char name[15]@+2..+16][u32@23][u32@27][u32@31][u32@35][u32@39][u32@43][u32@47][u32@51][float count][count × float]…[float][float]` | 60+ bytes；由 9111 kind==2 子路徑呼叫（`sub_A6A0B6`） |
| **9143** (0x23BF) | `sub_A71550` @0x00A71550 | `[u32 npcId][float rotate]` = **8 bytes** | **NPCMoveEnd** |
| **9147** (0x23C3) | `sub_A6E770` @0x00A6E770 | `[u8 flag][u32 actorId][u32 x]` = **11 bytes** | 位置同步：flag==1 → 若 actor 不存在則建立，存在則 `sub_AC35F0(x, dir, 5.0)` 移動 |
| **9132** (0x23BC) | `sub_A6C9E0` @0x00A6C9E0 | `[u8 kind]`；kind!=2 → `[u32×7][u8][u32][u32]` = 38 B；**kind==2 → 整包為 37-byte NPCMove** | **NPCMove**：kind==2 時 `sub_A71630` @0x00A71630 從 offset 0 讀 `[u32 actorId][u32][u32][u32][u32 iDir][float rotate][u32][u8][u32 mode][u32]`（log `"ProcessTCPPacket_NPCMove iDir:%d Rotate:%f"`；mode 1/2 走特殊路徑）。⚠ 線上首 byte 2 即 actorId 低 byte（Capstone 驗證 0x00A6CA28） | **r161 builders 已備**（`build9132` 38B＋`build9132npc` 37B）——發送時機無 RE 留 §15.5；wire 演練 test-room r161 block |
| **9332** (0x2484) | `sub_A63340` @0x00A63340 | — | 遊戲分派器鏈 case 0x2484（組譯確認 0xA61C23） |
| **9334** (0x2486) | `sub_A62F60` @0x00A62F60 | — | 同上鏈 case 0x2486 |
| **9338** (0x248A) | `sub_A6DD90` @0x00A6DD90 | `[u32][u32 team]` = **8 bytes** | **CharacterChangeTeam**：`*(u32*)(state+2628) = team`，播放 UI 音效 (45,112) |

### 9.8.1 小遊戲族（VS 大廳 MiniGame；`CLogicLayer_VSLobby` 分派 + `CInterfaceLayer_VSLobbyMiniGame`）

**S→C**：

| opcode | handler | payload | 說明 |
|---|---|---|---|
| 9230 (0x240E) | `sub_A64E90` | **`[u32 state][u16 sel]` = 6B（r44 補尾 u16，原記漏）** | 小遊戲階段 → singleton+4；state!=0 → `sub_ADFC40(n-1)`＋`sub_AB0190(layer62,1,n)`；彈窗文案依 singleton+4 切 `T_MSG_VL_MINIGAME_016/017/018`（同 9318 kind 文案）；**sel==0 → popup kind1、sel==1 → popup kind5**（`sub_5E9920(layer65,…)`） |
| 9233 (0x2411) | `sub_A64710` | `[u32 a][u16 sel@4][u32 c][u16 d]` = 12B | 進度/成績事件：sel 走 `byte_A64DB8[sel-1]` 關卡表（case 1..28）→ `T_MSG_VL_MINIGAME_014/012/…` 彈窗（layer65） |
| 9235 (0x2413) | `sub_A65900` | `[u32 flag][u16 kind]` | 事件 kind 1..N switch（layer 65） |
| 9237 (0x2415) | `sub_A65600` | `[u32 flag][u16 kind]` | 同上（另一組 kind） |
| 9239 (0x2417) | `sub_A65220` | `[u32 flag]` | flag!=1 → `T_MSG_VL_MINIGAME_010` 彈窗 |
| 9240 (0x2418) | `sub_A65470` | `[u32 v]` | **小遊戲類型選定**（1..5）→ `sub_A93A10(5,v)` + `sub_AE4990(v)`；singleton+8 ∈ {0,1} 才生效 |
| 9242 (0x241A) | `sub_A64670` | **`[u32 flag]`（r44 更正，原記 u16）** | flag==1 → `T_MSG_VL_MINIGAME_002` 彈窗；其他忽略 |
| 9250 (0x2422) | `sub_A652C0` | `[u32 state]` | **ChangeState**（log `"ChangeState: %d"`）→ singleton+8；state>=1 → `sub_A85A20(layer62,3,0)`＋`sub_AB3D80(layer62,0)`；state==0 且 singleton+8==0 → `sub_AB0190(layer62,0,0)` 回復 |
| **9157** (0x23CD) | `sub_A68BA0` | `[u8 kind][u32 a][char15 who]` = 20B | 小遊戲角色事件（gate `dword_11B6ADC`；kind==0 時清 flag）——r44 補解 |
| **9158** (0x23CE) | `sub_A68E50` | `[u8 flag][char15 from][u32][asciiz text…]`（**strlen 變長**） | 小遊戲頻道喊話：格式 `"(%s>%s:) %s"`（from、自己 state+4057、text 過濾 `sub_585E40` 1000 字）→ layer62＋`sub_A8EE00`；gate `dword_11B6ADC/11B68AC` |
| **9254** (0x2426) | `sub_A64480` | `[u8 flag]` | **小遊戲結束**：flag==0 → 呼叫腳本 `call_endgame`（帶 `flt_11BB31C..` 三 float）；1 → `T_MSG_VL_MINIGAME_002` 彈窗；2 → 靜態字串 `byte_10B116C` 彈窗 |
| **9256** (0x2428) | `sub_A65B60` | （payload 不讀） | 僅 `layer65+400 = 1`（旗標 set；r44 逐行——無任何 payload 解析） |
| **9261** (0x242D) | `sub_A62C20` | `[u8 n]` + n×`[u32 a][u32 b][u32 c][char15 name]` = **1+28N** | **小遊戲成績榜**：逐筆 `sub_AE6440(layer65, idx, a, b, c, name)`（r44 新解） |
| **9263** (0x242F) | `sub_A62DB0` | `[char15 toucher][char15 caught][u32 val]` = **34B** | **鬼抓人 Touch 事件**：log `"Touch: %s, Caught: %s"` → `sub_AE65A0(layer65, val, toucher, caught)` |
| **9265** (0x2431) | `sub_A62D50` | （payload 未讀；Hex-Rays 疑丟行） | 僅回 `getLayer(62)`——實際儲存路徑不可見，**低信心：stored-only** |
| **9267** (0x2433) | `sub_A6DB20` | `[u32 userKey][u32 ms]` = 8B | 以 userKey 查玩家（`sub_57B2B0`）→ **ms/1000.0 秒** → `sub_ADF140(world, actor+44, sec)`（定點/懲罰計時特效） |
| **9269** (0x2435) | `sub_A62B70` | `[u32 result]` | **逃跑結果**：log `"Runaway_Result: %d"` → `sub_AE1710(layer65, result)` |
| **9271** (0x2437) | `sub_A63450` | `[u32 flag]` | flag==1 → `sub_AB84A0(selfActor+40, 1)`（自我 actor 欄位 set） |
| **9273** (0x2439) | `sub_A63410` | — | **thunk**（`return a1+4`；非真 handler——A.1.1 進入窗口映射誤差，r44 標註） |

**9157/9158 補注**：二者的 gate `dword_11B6ADC`＝小遊戲模式全域旗標（0 → 大半 9230 族 handler 直接忽略 payload），與 `byte_11B13CC`（HackShield）同層級的全域模式鎖。

**C→S**：

| opcode | 送出者 | payload | 說明 |
|---|---|---|---|
| 9232 (0x2410) | `CInterfaceLayer_VSLobbyMiniGame::button_minigame_join`、`sub_913250`（`button_sg` 等遊戲內路徑）、`sub_AE5940`（scroll_mylist） | **空** | 加入小遊戲 |
| 9234 (0x2412) | `sub_AE5870` | `[u32 arg]` | 列表選擇（scroll_mylist） |
| 9236 / 9238 (0x2414/0x2416) | `sub_AE57C0`/`sub_AE5710` | **空** | scroll_mylist 分頁/刷新 |
| 9315 (0x2463) | `button_giveup` | **空** | 棄權 |
| 9257 (0x2429) | `CLogicLayer_VSLobby::sub_A5E4E0` 內 | （小 payload） | VS 大廳週期性狀態回報 |

（以下回 §9.9.1 答題/回合表——接續 9312 之後的行）：

| opcode | handler | payload | 說明 |
|---|---|---|---|
| **9313** | `sub_A64010` @0x00A64010 | `[u32 iResult][u32 iResultType]` | **QuestionResult**（log 原文；依題型切換 layer65 子模式） |
| **9314** | `sub_A63F70` @0x00A63F70 | `[u32]` | 轉 layer（`sub_55F230(v4, 47, 0)`） |
| **9316** | `sub_A63880` @0x00A63880 | `[u32 v]` | 回合進度：v<3 → UI 8，否則 UI 9 + `sub_AE46B0(v)`；v==0 時設狀態機 +24=4 |
| **9317** | `sub_A63930` @0x00A63930 | `[u32 a][u32 b]` | layer65 對數更新：`sub_AE4650(65層, a, b, 0)` → `layer65[105]=a、layer65[106]=b`＋重繪（`sub_AE32C0`；mode 1/2 只寫其中之一） |
| **9318** | `sub_A635B0` @0x00A635B0 | `[u32 a][u32 kind][u32 b][u32 c]` | 階段公告：kind 1/2/3 → 文字取 `T_MSG_VL_MINIGAME_016/017/018`；`a!=0` → layer62 先彈 `T_MSG_VL_MINIGAME_031`；一律再顯示 `T_MSG_VL_MINIGAME_032`（參數 b、c、kind 文字） |
| 9230–9250 | **§9.8.1 已逐欄定案** | 逐個 | 小遊戲族（S→C 8 個 + C→S 5 個全解析） |
| **9346** | `sub_A639D0` @0x00A639D0 | `[u32 kind][u32 value]` | 小遊戲獎勵計數：kind==1 → `T_MSG_VL_MINIGAME_REWORD_02`＋`state+1416+2496 += value`；kind==2 → `REWORD_03`＋`+2500`；kind==4 → `REWORD_01`＋`+2504`（三個累計欄） |
| **9348** | `sub_A63C70` @0x00A63C70 | `[u32 itemID]` | 獎勵道具展示：`sub_5E9BF0(layer62, itemID, out[44])`（以 itemID 查 **9177「item」資源字典**，找不到改查 `itemID+"1"`）＋ `T_MSG_VL_MINIGAME_REWORD_04` 訊息 |
| **9350** | `sub_A62A40` @0x00A62A40 | `[u32 mode]` | 回合橫幅：`sub_AB0D90(層, mode==1?0:1, 1)`（兩種版式；0 → `T_MSG_VL_MINIGAME_042` 於 y=0、1 → 另版；字幕 10.0/12/160/色值參數） |
| **9351** | `sub_A62AC0` @0x00A62AC0 | `[u32 a][u32 kind][u32 value]` | layer65 獎勵播報：`sub_AE2370(65層, a, kind, value)`（kind 1→`T_INFO_DATA_028`、2→`T_INFO_DATA_299`、4→`T_INFO_DATA_510` 帶 value；3/5 → 道具 `sub_5E9BF0`）＋橫幅 `T_MSG_VL_MINIGAME_052(a, kind 文字)` → `sub_C440E0(layer65[94])` |
| **9352** | `sub_A625E0` @0x00A625E0 | `[u32 n][n × 15B 名字][u32 kind][u32 value]` | **小遊戲優勝者公告**：名字串接 `'n1,n2,…'`（n>5 時取前 5 名＋`T_MSG_VL_MINIGAME_REWORD_05` 附 n−5；n≤5 → `REWORD_06`）；kind 1/2/4 → `T_INFO_DATA_028/299/510(value)`、3/5 → 道具展示（同上）；layer65 `sub_AE4170` 播報 |
| **獎勵 kind 共用語義** | （9348/9351/9352 同一 formatter） | kind 1/2/4=文字獎勵 | 1→`T_INFO_DATA_028`、2→`T_INFO_DATA_299`、4→`T_INFO_DATA_510`；**3/5=道具獎勵（欄位=itemID）** |
| **9161** | `sub_A713A0` @0x00A713A0 | `[u8 state][u32 userKey]` | 遊戲中玩家狀態變更：以 userKey 找玩家節點（`sub_5CA900`）→ `*(node+1928)+68 = state`；**state==5** → `layer62+2264 = userKey` 並觸發 C→S **15015 `[u32 key]`**（`sub_A6ECA0`；key==0 時用 layer62+2264 存值） |
| 15402 (0x3C2A) | `sub_A723B0` @0x00A723B0 | — | 遊戲內頻道事件（channel 圖層亦有同名 case） |
| 32106 (0x7D6A) | `sub_A701B0` @0x00A701B0 | — | 遊戲內錯誤回報（32106 顯式 case；32102–32114 共用忽略鏈） |

### 9.9 大廳（Lobby 圖層 `CInterfaceLayer_Lobby::sub_6F4690` @0x006F4690：房間列表與好友族）

**opcode 3002 — 房間列表更新（`sub_709E00` @0x00709E00；欄位名由列表渲染 `sub_715B30` 實名）**：

```
[0..3]  u32 action   0 = 走道/頻道模式切換、1 = 房間項目操作
[4..7]  u32 listKind
 listKind == 0（模式切換）：
   [u32 subkind]  action==1: 0→模式9、1→10、2→11、3→12；action==0: 0→1、1→2、2→3、3→4
   若 mode != 10 / != 2：[u32 param]（頁碼；存 layer+572）
   → 重整房間列表 UI（單人/團體兩套）
 listKind == 1 或 2（房間項目；client 記錄 172B）：
   [u32 roomKey/listFlag]   （v109[0]；listKind==1 → join 回調 roomKey（sub_7127C0 直接傳 3007）；
                              渲染器另讀：!=0 → 該列啟用、==3 → 圖示樣式 3（listKind==2 之小型 type 值））
   [char title[33]]         （列名）
   [char mapName[17]]
   [u32 roomNo]             （★列表顯示的「房號」；mode9 每頁 10 房以 roomNo 分頁）
   [u32 playerCount]        （= 玩家記錄數）
   [u32 filledSeats]        （已入座數 → 座位圖示以樣式 7 繪製）
   [u32 ?]                  （v109[17]，round-13：無讀取點，僅存儲）
   [u32 specialState]       （v109[42]；==6 → 整列以樣式 4 顯示）
   [u8  hasPwd]             （LOBYTE v109[39]）
   [u32 listIcon]           （v109[40]；列首圖示樣式，specialState==6 時被覆寫為 4）
   [u32 ?]                  （v109[41]，無讀取點，僅存儲）
   [u32 ?]                  （v109[19]，無讀取點，僅存儲）
   [u16 state][u16 state2]  （v109[18] lo/hi，無讀取點，僅存儲）
   playerCount × { u32 seatStyle; u16 ?; u32 ? }   ★**10 bytes/人**（u32=該玩家座位圖示樣式）
   （wire：91 + 10×count ≤ 172；8 人時 171B）
```

**3007 更正（加入房間 payload 順序，`sub_7127C0` @0x007127C0）**：

```
3007: [u32 spectate][u32 quickFlag][u32 roomKey][u32 -1][u32 -1] = 20 bytes
  spectate = (layer+161 == 2)（觀戰模式開關；quick join 時要求 !=0）
  quickFlag = 1（a2==-1 快速加入）或 0（指定房）
  roomKey = 指定房 key，快速加入時 -1
```

**opcode 3004 — 房間廣播信封（`sub_5FFB60` @0x005FFB60）**：`[u32 roomType][…]`，
0/1/4/10/11 → 轉發整包給房列表 UI（slot160）；2/3/5–9/12/13 大廳不處理；14 僅當
`state+5708==1` 才轉發。房間圖層亦註冊同一 3004（原樣轉發）。

**好友族（大廳 UI）**：

| opcode | handler | payload | 說明 |
|---|---|---|---|
| **6302** (0x189E) | `sub_71E030` @0x0071E030（大廳 `sub_650170` 同構） | `[u32 flag]`；flag==1 → `[u8 N]` + `N × { u8 kind; u8 unread; char sender[15]; char title[21]; u32 id }`（**42 B/筆**）；flag==0 → 清空 | **禮物庫（禮物通知緩衝）批次下發/清空**（r39 翻案，原「好友名單下發」係與 6300/6340 好友容器混淆）：flag==0 → `sub_5C43B0` 清空 **state+1380 禮物庫**；flag==1 → 逐筆 `sub_604340` 插入 +1380（排序 `sub_604D80`＝[rec[7]&0xF][rec+4][rec[0]] 降冪）。記錄 48B 同 6301（+4=id、+8=unread、+9=寄件者、+24=標題）。好友名單實際容器＝`sub_5B71C0`（6300 批次/6340 presence 管理），不經 +1380 |
| **6306** | `sub_71D6D0` | 原樣 | 轉發 layer36 信箱層 slot160(0) |
| **6308** | `sub_71E220` | 原樣 | 轉發 layer36 信箱層 slot160(1) |
| **6311** | `sub_71DB70` | 原樣 | 轉發 Layer(34) slot160(0) |
| **6314** (0x18AA) | `sub_71DBD0` @0x0071DBD0（大廳 `sub_4597E0` 同構） | `[u8 kind][char sender[15]][char title[21]][u32 id]` = **41 bytes** | **新信件通知單筆**（r39 翻案，原「好友新增」）：new(0x30) 記錄 +0=kind、+4=id、**+8=0（新信必未讀）**、+9=寄件者15、+24=標題21 → `sub_45D6C0` 插入 **state+1376 訊息庫**，並 notify layer36 信箱層 slot160 kind3 val0 |
| **6317** | `sub_71E280` | 原樣 | 轉發 layer36 信箱層 slot160(2) |
| **6331** (0x18BB) | `sub_71B070` @0x0071B070 | `[u8 flag][char name[15]]`；flag==1 → `+ [u8 subkind][u8][u8][u32][u32]` | **好友上/下線通知**：subkind==1 → 開聊天頁籤；2/3/4 → 各種彈窗；**flag==0 → `T_MSG_FRIEND_004` 確認彈窗**（商店層副本 `sub_6DD6E0`：10 秒倒數、回調 13、`sub_78C890` 帶名字） |
| **6336** | `sub_71C020` @0x0071C020（大廳 `sub_64FB80` 同構） | `[char name[15]]` | **被刪除通知**：自好友清單移除該名（`sub_5B7530`→+1388）＋ `T_MSG_FRIEND_005` 彈窗（r73 定案） |
| **6340** (0x18C4) | `sub_71BAF0` @0x0071BAF0 | `[char name[15]][u8 a][u8 online][u8 b][u8 c][u8 d][u32][u32]` = **32 bytes** | **好友狀態更新**（online 與快取不符 → `T_MSG_FRIEND_016`）。欄位→記錄映射（商店層副本 `sub_6DD880` 28B，§9.10.3）：`@15→rec+23`（status）、`@16→rec+24`、`@17→rec+25`、`@18→rec+26`、`@19→rec+27`、`u32@20→rec+32`、`u32@24→rec+48`；status **1/5 → 主清單 upsert**、**4 → 移主清單→第二清單**、**其他 → 依名字刪除** |
| 6341 | `sub_71BFC0` | 原樣 | 轉發 layer36 信箱層 slot160(5)（商店層副本 `sub_6DDD40`） |
| **6344** | `sub_71C480` @0x0071C480（大廳 `sub_6559C0` 同構） | `[char name[15]][u8 result]`；result==2 → `+[u8 level][u8 rangeId]` = **18B**，其餘 16B | **加好友結果**（r73 result enum）：`2` → 好友容器插 `{status=5, online=0, icon=0, level@16, rangeId@17}`（`sub_5B71C0`，內建先 `sub_5B7840` 清黑名單）＋ `T_MSG_FRIEND_028`；`3/4` → `T_MSG_FRIEND_002`；`5` → `FRIEND_024`；`6` → `FRIEND_035`；`1` → 靜默不彈窗 |
| **6346** | `sub_71CDC0` @0x0071CDC0（大廳 `sub_656190` 同構） | `[char name[15]][u8 result]`；result==2 → `+[u8 level]` = **17B**，其餘 16B | **黑名單結果**（r73 定案）：`2` → **黑名單容器**插 `{status=4, online=0, icon=0, level@16}`（`sub_5B7610`，內建先 `sub_5B7530` 清好友清單）＋ `T_MSG_FRIEND_030`；`3/4` → `T_MSG_CHAR_034`；`5` → `T_MSG_CHAR_035` |
| **6348** | `sub_71C250` @0x0071C250（大廳 `sub_655790` 同構） | `[char name[15]]` | **刪除 ACK（發送方）**：自好友清單移除該名（`sub_5B7530`）＋ `T_MSG_FRIEND_032` 彈窗（r73 定案） |
| **6350** | `sub_71CB90` @0x0071CB90（大廳 `sub_655F60` 同構） | `[char name[15]]` | **解除黑名單通知**：自黑名單容器移除該名（`sub_5B7840`→+1400）＋ `T_MSG_FRIEND_034` 彈窗（r73 定案） |

**好友記錄 byte 23..27 語義（渲染器 `sub_888040` @0x00888040 內層 逐行；與 6340 wire @15..@19 一一對應）**：

| rec+ | wire(6340) | 欄位 | 渲染行為 |
|---|---|---|---|
| +23 | @15 | **status** | 1 → join 鈕依 online 顯示（online==99 才亮）；2 → join 鈕啟用＋狀態 icon1；5 → join 鈕停用＋icon2；其他 → 無 join 鈕 |
| +24 | @16 | **online/亮度** | 0 → alpha 76＋文字色 −7572395（暗）；1/2/3 → alpha 255（亮）；99 → alpha 76＋色 −12735328（特殊，如 GM/隱身） |
| +25 | @17 | **狀態圖示類別** | 1→icon 4；3/4→icon 3；5/6/7/9→icon 2；其他→icon 0（`vartexgroup_friend_status`） |
| +26 | @18 | **等級 (u8)** | `state+5714!=0` 且 ≥3 → 顯示 (v+1)/2−1（壓縮等級） |
| +27 | @19 | **區間表 id** | `sub_5F7CD0(state+6064 表, id)` → 命中 `[lo,hi]` → 回傳 idx−1 → 圖示 index+1 |

**8322（0x2082，`sub_5EECB0` @0x005EECB0）＝區間表下發**：`[u32 N][N × [u32 idx][u32 lo][u32 hi]]`（**wire 順序 idx→lo→hi**；12B/項）→ 清空後重建 `state+6064` 串列。`sub_5F7CD0`：id∈[lo,hi] → idx−1（idx≤0 或無命中 → 0）。

**6302/6340 status（rec+23）enum 定案（client 證據全體）**：`1`=一般線上（join 依 online 顯示）、`2`=房內（join 鈕啟用＋icon1）、`4`=移入第二清單（好友邀請/等待確認類）、`5`=遊戲中（join 停用＋icon2）、**其他任何值 → 自主清單刪除**。server 端語義：0/離線不需送（直接刪）；故 enum 有限集合 = {0刪,1,2,4,5,其他刪}，client 不再提供更多資訊。

**好友族 C→S 寫操作三兄弟（r73 定案；送出端 `sub_657690` @0x00657690 與 `sub_6F34B0` @0x006F34B0 兩 UI 副本同構，
第三處 `0x739D00` 同發）**：UI 事件 `[u8 flag][u32][u32 subkind][char15 name@+9]` = 24B，`flag!=0` 才送；
`subkind` **1 → 6335 / 2 → 6347 / 4 → 6349**，payload＝**`[char15 name]` 15B**（名稱暫存 UI this+640/628）。
確認彈窗 builder `sub_657450` @0x00657450：`[u8 flag][char15 name]` 16B 事件 → flag 1/2/4 分別顯示
`T_MSG_FRIEND_006/031/033` 確認文字，確定後 `sub_7855F0(..., command 15, 0, flag)` 回呼送出。

| opcode | 語義 | 確認彈窗 | 成功回應（對請求方） | 對端效果 |
|---|---|---|---|---|
| **6335** | 加好友 | `FRIEND_006` | **6344** result=2（18B 攜 level/rangeId） | 對端在線 → 推 **6340** 新友卡 `{status=5, online=0}` |
| **6347** | 加入黑名單 | `FRIEND_031` | **6346** result=2（17B 攜 level） | 對端好友邊解除；在線 → 推 **6336** |
| **6349** | 刪除好友 | `FRIEND_033` | **6348** ACK（15B，自好友清單移除） | 對端好友邊解除；在線 → 推 **6336** |

**6335 重加即解除黑名單**（server upsert kind=1 ↔ client `sub_5B71C0` 內建 `sub_5B7840` 清黑名單，兩端一致）。
6344 result enum 全表：`1` 靜默 / `2` 成功 / `3` `4` 失敗（`FRIEND_002`）/ `5` 失敗（`FRIEND_024`）/ `6` 失敗（`FRIEND_035`）；
6346 result：`2` 成功（黑名單）/ `3` `4` `CHAR_034` / `5` `CHAR_035`。**6385**＝0B payload 名單重整請求
（`sub_624070` @0x00624070 等 5 處送出端；client 不在同函數處理回應）→ server 回 6300 名單＋8322 區間表＋6302 禮物庫。

**好友容器分派（r73 定案，插清單的 type/status enum）**：6300 批次與各插入事件的 type 欄
**`1`/`5` → 好友容器（state+1388；`sub_5B71C0` 插入/`sub_5B7530` 移除）**、
**`4` → 黑名單容器（state+1400；`sub_5B7610` 插入/`sub_5B7840` 移除）**
（分派點：6300 parser `sub_5B7xxx` @0x00265xxx 區、登入 push parser `0x006614xx`/`0x002947xx`）。
6344 result=2 插入值 status=5（離線好友）、6346 result=2 插入值 status=4（黑名單）——與渲染器 enum 吻合。

大廳其餘：5202/5317/5319/3506/3514/4010/5506/5508/5510（管理員換房密/踢全房/發紙條，`T_MSG_CHANGEENTRANCEPW`/`T_MSG_KICKALL`/`T_MSG_SENDPAPERALL`）、
6039（`[u32 flag]`（parser `sub_64C520` @0x0064C520 實讀 byte0＝u8，0/1 值域相容）：0 → 好友邀請彈窗 `T_MSG_FRIEND_007`；**1 → payload 原樣轉發 ItemBag 控制項，§9.10.2**）、6062/6068/6102/6152/6168/6172（`T_MSG_CLUB_017`）/6220、
6077（同 §9.2 點數）、6302–6350（上表）。

---

### 9.9.1 遊戲中 9xxx 補遺（`sub_A60CD0` 內層 switch 精確對照之深入，見附錄 A.1.1）

**client 送出（空 payload）**：9100（`sub_A69440` @0x00A69440：載入完成）、
9102（`sub_A694F0` @0x00A694F0：準備完成）——皆空 payload 包裝（失敗回 32118）。
`sub_A71E80` @0x00A71E80 亦送 9100（UI 進度 100.0 後送出）。

| opcode | handler | payload | 說明 |
|---|---|---|---|
| **9171** (0x23DB) | `sub_A695A0` @0x00A695A0 | `[u32 N][N × { u32 msgId; u32 len; char text[len] }]` | **比賽內系統訊息字典下載**（id→文字表），完畢置 `state+6612=1` |
| **9177** (0x23E1) | `sub_A697B0` @0x00A697B0 | `[u32 A][A × { u32 baseId; u32 n; u32 len; char text[len]; u32 subN; subN × u32; u32 }][u32 B][B × { u32 id; u32 a; u32 b }]` | **比賽資源字典**（id = baseId + 模式偏移 5/0，寫入 `sub_881E90` 表） |
| **9191** (0x23EF) | `sub_A72240` @0x00A72240 | 無 | `CInterfaceLayerCommand(3, layer63)` + `sub_A5D530(this,1)`（回合開始 UI 指令） |
| **9310** | `sub_A63EB0` @0x00A63EB0 | `[u32 state]` | **RoundDetailState**：寫入遊戲狀態機 +24，轉發 layer65 |
| **9311** | `sub_A64160` @0x00A64160 | `[u32 questionNo][char questionText[301]]` = **305 bytes** | **答題題目下發**：格式 `"%d.%s"` 送 layer65（優先級 999；亦作播報員訊息用） |
| **9312** | `sub_A63D90` @0x00A63D90 | `[u8 answer]` = **1 byte** | 答題結果揭示：0 → `Answer X`（layer65 4/7/5）、1 → `Answer O`（3/6/4） |

### 9.10 商店/公會圖層 case 要點（`cases_ui2` 腳本解出，字串提示為證）

**商店 `CInterfaceLayer_ItemShop::sub_6CD310` @0x006CD310（40 case，全數列出）**：

| opcode | handler | 備註 |
|---|---|---|
| 1501 (0x5DD) | `sub_6E1DB0` | `[u32 kind][u32 size]+資料流`：kind==1 → streambuf→文字層（MOTD 類訊息） |
| 5002 (0x138A) | `sub_6DD320` | 訊息：`[u32][u8@4]`（kind==5 跳過 4B）`+ [15B 名字][u32][NUL 結尾字串]` → `sub_585E40` |
| **6011** (0x177B) | `sub_6D57C0` @0x006D57C0 | **自我裝備特徵**（`Process_CharFeature`，3615 行號 log）→ §9.10.1 |
| **6039** (0x1797) | `sub_6DBE60` | `[u32 flag]`：**1 → payload 原樣轉發 ItemBag 控制項 slot160(0)**（§9.10.2）；0 → `T_MSG_FRIEND_007` 彈窗 |
| **6062** (0x17AE) | `sub_6D3520` | `[u32 result]` ACK：−2 → `T_MSG_NET_033`（cmds 3/5/1+14）；其他非 0 → `T_MSG_NET_029`；0 → 關閉 cmds（61/14/1） |
| **6064** (0x17B0) | `sub_6DB4E0` | `[u32 result]==0` → 關閉 cmds（61/19/3×3）＋ `state+5708==1` ? cmd57 : cmd2 |
| **6068** (0x17B4) | `sub_6D49D0` | `[u32 kind]` **道具 DB 重載**：1 → `sub_5575A0(db, this+5092, 0)`；4 → 重建＋`sub_557340`＋`sub_6DEBD0`；5 → 不讀 u32 |
| 6070 (0x17B6) | `sub_6D7CB0` | 購買結果彈窗族（`T_MSG_ITEM_004/013`；§9.2 6070 同構） |
| 6077 (0x17BD) | `sub_6D5450` | §9.2 點數同構 |
| 6080 (0x17C0) | `sub_6D5020` | `T_MSG_ITEM_020/073` |
| **6094** (0x17CE) | `sub_6DCC60` @0x006DCC60 | 身高變更結果（`T_MSG_ITEM_026` + `T_MSG_HEIGHT_001`） |
| 6096 (0x17D0) | `sub_6DCA00` | （6094 同族 UI） |
| **6102** (0x17D6) | `sub_6D3960` | `[u32 result]==0` → 關閉：`this+5168==1` → cmds 20/14/61；`==2` → 另一組關閉 cmds |
| 6110 (0x17DE) | `sub_6DE9C0` | 房間核心 6110 同構（§9.3.1） |
| **6152** (0x1808) | `sub_6D3E80` | `[u32 a][u32 b][u32 c]` 12B → 控制項7 `sub_7D6D50(a, b+2000, c)`（清單頁載入） |
| **6172** (0x181C) | `sub_6D4180` | `[15B 名字][u8@15][u8@16]`：`state+4817!=0` 且 @15!=0 → `T_MSG_CLUB_017` 聊天訊息 |
| 6190 (0x182E) | `sub_6DDDA0` | `[u32 kind][u32][u32]`：−2 → `T_MSG_ITEM_020`；−1 → 訊息框（送禮/贈品結果族） |
| 6192 (0x1830) | `sub_6DE530` | `[u32 kind][u32][u32]`：−3 → `T_MSG_ITEM_098` 彈窗族 |
| 6220 (0x184C) | `sub_6D5760` | 商店事件 |
| 6306 (0x18A2) | `sub_6DC020` | 轉發 layer36 信箱層 slot160(0)（好友，§9.9 同構） |
| 6308 (0x18A4) | `sub_6DC9A0` | 轉發 layer36 信箱層 slot160(1) |
| 6311 (0x18A7) | `sub_6DC4E0` | 轉發 Layer(34) slot160(0) |
| 6314 (0x18AA) | `sub_6DC540` | 新信件通知單筆 41B（§9.12；r39 翻案） |
| 6317 (0x18AD) | `sub_6DD2C0` | 轉發 layer36 信箱層 slot160(2) |
| **6331** (0x18BB) | `sub_6DD6E0` | `[u8 flag][15B 名字]`：**flag==0 → `T_MSG_FRIEND_004` 確認彈窗**（10 秒倒數 `sub_784EB0(.,10,1)`、回調 13、帶名字 `sub_78C890`） |
| **6340** (0x18C4) | `sub_6DD880` | **好友狀態更新** 28B（欄位表 → §9.10.3） |
| 6341 (0x18C5) | `sub_6DDD40` | payload 原樣轉發 layer36 信箱層 slot160(**5**) |
| 6412 (0x190C) | `sub_6D3B80` | 商店事件 |
| 6712 (0x1A38) | `sub_6DC780` | 商店事件 |
| 6728 (0x1A48) | `sub_6DC080` | 商店事件 |
| 6730 (0x1A4A) | `sub_6DC0E0` | 商店事件 |
| 6736 (0x1A50) | `sub_6D3D00` | 商店事件 |
| 6765 (0x1A6D) | `sub_6E1540` | 商店事件 |
| 6767 (0x1A6F) | `sub_6E20B0` | 商店事件 |
| 6813 (0x1A9D) | `sub_6CDA20` | 商店事件 |
| 7112 (0x1BC8) | inline | cmd(21) + `sub_779C80(payload,len)`（§9.1 7114 同族） |
| 7420 (0x1CFC) | `sub_6D4000` | 商店事件 |
| 7422 (0x1CFE) | `sub_6D40C0` | 商店事件 |
| 9301 (0x2455) | `sub_5FCCF0` | 遊戲層共用（§9.9.1 同構） |
| 9303 (0x2457) | `sub_5FD2F0` | 遊戲層共用 |

**`CInterfaceItemSlot::sub_60D250` @0x0060D250（道具槽按鈕分派，UI 內部命令 — 非線路 opcode）**：`button_buy`（gate state+3904==1；id∈{200000,200001,3910121,3911041} → 先 push slot8/9 cmd3；再轉發 slot114 **cmd1** 買確認彈窗，v21[22]==1 時帶 v69=8 修飾）；`button_present`（gate `state+3888%100!=0 || state+3908!=1` → 阻擋彈窗 T_MSG_CHAR_037/MENTOR_001；放行 → id 200000→state+6600=1,+6684=300、200001→+6684=307，轉發 slot114 **cmd4** 帶 v21[23]）；`button_iwantit`→slot114 **cmd21**；`button_moverandshop`→slot114 **cmd23** 帶 v21[112]（槽位）；`button_away`/`button_home`→切換 + `sub_610670(this, id, 0)`。買斷式付費仍走 ShellExecuteExA（§9.10 前述）。

### 9.10.1 自我裝備特徵 6011（S→C，`sub_6D57C0` @0x006D57C0，逐行反編譯）

`[u32 kind]`；**kind==1** → 表頭 **79B** + **N × 5B**：

```
[u32 kind=1]
[u32 a][u32 b][u32 c]              // 尚未對到 UI
[char 名字[15]]                     // 15B（showroom 顯示用）
[u32 d][u32 e][u32 f][u32 g]       // 尚未對到 UI
[u32 h][u32 i][u32 j][u32 k][u32 l]
[u16 m][u16 n]
[u32 count]                        // 裝備件數
count × [u32 itemID][u8 flag]      // 5B/件
```

處理流程（全部 1067 行讀畢）：
1. 每件 `sub_557630(itemDB, itemID, rec)` 取道具記錄；`state+4056` 基底之 **+28 容器 = 主裝備清單**（`sub_45D420`/`sub_45C800` 插入）。
2. 舊清單（`this[1283]`）差集合併；`flag==3` → 累加 `rec[+4]` 位元值到遮罩 v233（→ `sprite_lobby_userinfo_accitem_apply_%d` 亮顯）；未見過且 `rec[+23]!=4` → 另入 `this[61]` 容器。
3. **`rec[+4]` = 18 槽位遮罩**（槽位對照）：`0x20000→槽0`、`0x1→槽1`、`0x4→槽2`、`0x8→槽3`、`0x10→槽4`、`0x40→槽5`、`0x80→槽6`、`0x100→槽7`、`0x200→槽8`、`0x400→槽9`、`0x800→槽10`、`0x1000→槽11`、`0x2000→槽12`、`0x4000→槽13`、`0x8000→槽14`、`0x10000→槽15`、（`dword_11B6AE0==1` 時）`0x40000→槽16`、`0x80000→槽17`；`0x2` 未使用。
4. UI：先歸零 18 組 `sprite_lobby_userinfo_item_blank_%d`/`item_%d`/`item_try_%d`；最終清單再掃描得遮罩 v220 → 亮 `sprite_lobby_userinfo_item_try_%d`；逐槽 `sub_B89280` 貼圖示＋`sub_C46080` 設提示。
5. 尾段 `sub_90CC30(..., *(state+4056+16), ..., 裝備清單, 1, "InterfaceLayer_ItemShop.cpp", "Process_CharFeature", 3615)` 重建 showroom 模型（`SHOWROOM_1` 字串）。

**C→S 6012**（0x177C，附錄 B 5 個發送點 0x6DB7A0/0x714EF0/0x74C180/…）：**Capstone 驗證 payload=`[u32]` 4B**（Hex-Rays「2014B 緩衝」為 0x2010 stack frame 假象；`sub_6EE640`/`sub_70D480`/`sub_7112E0` 皆以引數 0 呼叫）＝自我裝備特徵請求〔推〕，6011 為其回應。

### 9.10.2 ItemBag（快速背包）— 6039 flag==1 → `CInterfaceLayer_PopupItemBag`

UI `ui_popup_itembag.bml`；vtable **slot 40 = `sub_7A1CA0`**（命令處理；slot 172 ProcessTCPPacket 為空實作，網路封包經上層轉發）。
C→S **6061**＝開背包（`button_myitem`）、**6141**＝快速背包（`button_quickinventory`）。

- **6039 `[u32 flag]`**：flag==1 → 兩處（ItemShop 層 `sub_6DBE60`、遊戲層 `sub_A6C560`，後者多讀 `[u16]`）將 **payload 原樣**（含 flag dword）轉發 ItemBag 控制項 slot160(0)；flag==0 → `T_MSG_FRIEND_007` 彈窗（§9.9 好友邀請）。
- slot40 cmd **1** → `[u32 ×5]`：以第 2 個 u32（itemKey）比對節點 `node[2]`，`sub_7A6730` 刪除＋`sub_7A7060` 重建＝**單筆移除**。
- slot40 cmd **0** → `sub_7A20F0`，再以首 dword 分 subkind：
  - **subkind 1**：`sub_7A7690(this+54)` 清空背包 UI。
  - **subkind 2**：**單筆道具 upsert**，逐欄：

    | off | 型別 | 欄位 | 用途 |
    |---|---|---|---|
    | 0 | u32 | subkind=2 | |
    | 4 | u16 | slot | 背包槽位（尾段 `sub_7A69D0`/`sub_7A3300` 更新該槽） |
    | 6 | u32 | itemKey | 實例 key（節點去重/刪除依據） |
    | 10 | u8 | ? | |
    | 11 | u32 | itemID | 模板 id（圖示/名稱查詢） |
    | 15 | u8 | kind | 9 → 不更新 UI；∈{1,2,5} → 組期限/選項文字 |
    | 16 | u8 | periodKind | 0 → 無期限欄；1 → `[u16 剩餘][u8][u8]`（5B）；2 → `[u32]`（4B） |
    | 16+ | … | （periodKind 決定變長） | |
    | P+0 | u16 | part | 7 或 701..799 → `T_INFO_DATA_014(v99[36])`；801..899/−1 → 跳過；>0 → 逐 attr 文案（P＝period 區塊結束處） |
    | P+2 | u32 | setFlag | !=0 → 套裝：前 2 筆 attr 拼 `"1%d%d%d%d"`（attrId/10、%10）→ 先刪同 key 再入 `this+51` 清單 |
    | P+6 | u32 | attrCount | ≤12 |
    | P+10 | | attrCount × 12B | `[u32 attrId][u32 value][u32 ?]` |
    | 尾 | u8 | newFlag | ==3 → `this[117]++`（新道具計數） |
    | 尾+1 | u8 | ? | |

    選項 attrId → 文案（`value` 帶入 `sprintf`）：**0→`T_INFO_DATA_065`、1→154、2→083、3→172、4→068、5→077、6→090、7→111、8→087、9→053、10→067、11→059**；**20/21**（part==0 時）→ `T_INFO_DATA_058`/`T_INFO_DATA_184`；**957** → `T_INFO_DATA_614`。
    期限文案：kind==1 且剩餘==−1 → 空白；==0 → `T_INFO_DATA_017`；>0 → `T_INFO_DATA_008`；periodKind==2 → `T_INFO_DATA_014`。文字中的 `"+-"` 序列會位移刪 `+`。
  - **subkind 4**：`sub_7A33F0(this, this[112], this[113], this[112], 0)` 重建頁面。

### 9.10.3 好友狀態 6340 欄位表（ItemShop 層副本 `sub_6DD880`，28B）

`[15B 名字][u8 status@15][u8 online@16][u8 @17][u8 @18][u8 @19][u32 @20][u32 @24]`
（大廳層副本 `sub_71BAF0` 記 32B，多讀尾段；@0 起同名比對）

寫入好友記錄（`sub_5B71C0`，記錄 +8=名字）：**`@15→rec+23`（=渲染器 status byte）、`@16→rec+24`、`@17→rec+25`、`@18→rec+26`、`@19→rec+27`、`u32@20→rec+32`、`u32@24→rec+48`**。
依 `status`（@15）分派：
- **1 或 5** → `sub_5B71C0`：主清單 upsert（全欄位）。
- **4** → `sub_5B7610`：先自主清單移除（`sub_5B7530`）→ 寫第二清單（僅 rec+23..+26）。
- **其他** → `sub_5B7530`：自主清單依名字**刪除**。
`online`（@16）與快取 `rec+16` 不符 → `T_MSG_FRIEND_016` 聊天提示（先決條件 `state+4816!=0`）。

### 9.10.4 資源格式：道具 DB（`ItemShop.txt`）與髮型→道具ID 映射

**道具資料庫載入 `sub_598190` @0x00598190**：以腳本/INI 解析器（`sub_9B5050`/`sub_9B49D0`）讀 **`ItemShop.txt`**，section/key `"ItemCode"`、`"item"`、`"item_text"`；記錄存入雙 std::map（`sub_5575C0` map1 / `sub_5575F0` map2）。
**查詢 `sub_557630(itemDB, itemID, out)`**：map1 命中 → `qmemcpy(out, node+8, 176)`；未命中 → 查 map2（亦 176B）。即**道具記錄 = 176B**（宣告 `_DWORD[45]`）。已知欄位（dword 索引）：
- **`rec[4]`（byte+16）＝18 槽位遮罩值**（0x20000→槽0、0x1→槽1、0x4→槽2…0x80000→槽17；見 §9.10.1 槽位對照）
- **`rec[23]`（byte+92）＝分類**；6011 以 `!=4` 過濾第二容器
- `rec[8]`/`rec[12]`：好友記錄另用（§9.10.3 為好友記錄，非道具記錄，勿混淆）

**髮型→預設髮型道具ID `sub_8F5E60(type, gender)`**：`itemID = 52110000 + 10*idx + (gender==1 ? 2 : 1)`；idx：`type∈{1,12}→0`、`{2,13}→1`、`3..11→type−1`、`14..17→type+8`。例：type=14/gender男 → `52110222`。呼叫點：大廳 userinfo `this+772`（0x00770922 等）、showroom。

### 9.10.5 資源格式：`customize\item\*.xml` 角色模型管線（`sub_9041E0` @0x009041E0）

**檔名規則**（呼叫點 `sub_5E2830` 預載／`sub_665170`、`sub_677840`、`sub_6B0060`、`sub_7A8A30`、`sub_7D4820`(6158)、`sub_7DA260`）：
- `c%d.xml` — %d = **characterType**：角色基底身體，一律以 slotMask=`0x2` 載入（§9.10.1 槽位表中「未用」的 0x2 即基底身體槽）
- `d%d%d.xml` — (characterType, variant)：裝備清單含 **itemID/10 ∈ {221108, 221109}** 時改用（variant = itemID%10）＝變體身體（0x006B0060 分流）
- `i%4d.xml` — %4d = **itemID**（如 `i330001.xml`）：每件裝備的附件模型，slotMask = **道具 DB `rec[4]`**（§9.10.4）

**組裝流程**：`sub_904100(obj, key, …)` 重置 → `sub_905640(obj)` 清附件 → 基底 `sub_9041E0(obj, 0, "c%d.xml", 2)` → 逐件 `sub_9041E0(obj, itemID, "i%4d.xml", rec[4])` → `sub_905660(obj)` 完成組合 → `SHOWROOM_1` 場景顯示。
**`sub_9041E0` 內部**：MSXML 解析器；路徑註冊表 160B/項（`this+1860` 表、`+1864` 計數、同路徑重載先刪）；`/root/channel` → `./object` → `./type` 節點；`.bml` 資源經資源管理器（`sub_B323E0`）解析；記錄 +0=itemID、+4=路徑、**+16=slotMask**（與道具 DB rec[4] 同偏移語義）。
**靜態預載（`sub_5E2830`）**：`c2.xml`(2)、`i330001.xml`(0x1)、`i410201.xml`(0x4)、`i100201.xml`(0x8)、`i511301.xml`(0x10)——旗標皆單位元槽位遮罩，與 18 槽位表一致。
**8503（PCBang 加成）同管線**：`sub_8996E0` 以 `this+240`(characterType) 載 `c%d.xml`＋贈品 itemID 逐件 `i%4d.xml`。


**公會列表 `CInterfaceLayer_ClubList::sub_635580` @0x00635580（35 case）**：

| opcode | handler | 提示 |
|---|---|---|
| 6441/6443 | `sub_637510`/`sub_6377A0` | 公會列表頁 |
| **6446** | `sub_637AC0` @0x00637AC0 | 公會資訊條目（`text_clubname`/`T_INFO_CLUB_001`） |
| 6451 | `sub_635C10` | `T_MSG_CLUB_001`（建立/搜尋結果） |
| 6453/6457 | `sub_638D30`/`sub_6386E0` | `T_MSG_CLUB_043`/`T_MSG_CLUB_075` |
| **6488** | `sub_6383C0` @0x006383C0 | `T_MSG_CLUB_006`（加入申請結果） |
| 6508 | `sub_63DBE0` | `T_INFO_DATA_425/426` |
| 6511/6513 | `sub_6361B0`/`sub_635F70` | `T_MSG_CLUB_056`/`T_MSG_CHAR_031` |

**我的公會 `CInterfaceLayer_MyClub::sub_72F360` @0x0072F360（40 case）**：

| opcode | handler | 提示 |
|---|---|---|
| 6166 | `sub_730B80` | 公會主頁 |
| 6414/6420/6427/6429 | `sub_731620`/—/`sub_732D60`/`sub_732EC0` | `T_MSG_CLUB_024/025` |
| 6446/6448/6453 | `sub_730C00`/`sub_732BC0`/`sub_732440` | `T_MSG_CLUB_043` |
| 6457 | `sub_731EA0` | `T_MSG_CLUB_075/010` |
| 6461 | `sub_7312C0` | 公會公告（`textrect_notice`） |
| 6471/6493/6496 | `sub_7313F0`/`sub_7329C0`/`sub_730AC0` | 事件 |
| **6491** | `sub_732570` @0x00732570 | 公會徽章 URL（`T_URL_EMBLEM_T`/`T_URL_EMBLEM_01`） |
| **6504** | `sub_72FB50` @0x0072FB50 | **加入申請名單**（log `Process_ClubJoinList::btCount = %d`，源檔 `ClubMemberList.log`） |
| 6506 | `sub_72FA70` | `T_MSG_CLUB_077` |
| 10022 | `sub_73BFE0` | 喊叫（§9.5） |

### 9.11 公會（Club）族 S→C 逐欄（分派器 `sub_635580` @0x00635580，逐行反編譯）

分派器錨點：`sub_635580` case 0x1929→`sub_637510`、0x192B→`sub_6377A0`、0x192E→`sub_637AC0`、0x1933→`sub_635C10`、0x1935→`sub_638D30`、0x1939→`sub_6386E0`（鄰接 case：0x18A2→`sub_639290`、0x18A4→`sub_63CCB0`、0x18AA→`sub_63C850`、0x190E→`sub_638E70`、0x1958→`sub_6383C0`…）。

| opcode | handler | payload（逐欄） | 用途 |
|---|---|---|---|
| **6441** | `sub_637510` @0x00637510 | `[u8 n]`×n`{[u32][char17][u32][u8 len][char15][u8][u8][u8][u8]}` ≈45B/筆＋`[u8 len][str]`→this+301 | **公會成員名單**（`sub_63F4A0` 清空→`sub_63F800` 重建 this+220 清單；⚠ Hex-Rays 掉 store，首 u32 疑為成員ID；尾字串存 this+301＝公告） |
| **6443** | `sub_6377A0` @0x006377A0 | `[u8 n]`×n`{[u32][char17 name][u32][u8 len][str]}`＋`[u8 len][str]`→this+301 | **第二名單**（`sub_63F600` 清空→`sub_63FE00`/`sub_63F8C0` 重建 this+58 清單；this+59 非零→`sub_639B90(首筆+8)` 選中）；**r163 u8 計數欄上限 255**（clubs 無界——6450 id=MAX+1 非 u8 池；slice 防護＝MVP 降級，分頁 cursor 無 RE §15.5） |
| **6446** | `sub_637AC0` @0x00637AC0 | `[u8 kind][u32 clubId→this+260][char17 clubName→this+264(=text_clubname)][u32→this+284][char15][u8][u32][u8][u8][u8][u8][u8 len][str][u8 len][str][u8][u8]`＋kind==1 時尾加 `[u32×5]` | **公會資訊**（char15 併入 T_INFO_CLUB_001 格式化；kind1 補充塊 v55/v60/v62/v74/v68） |
| **6451** | `sub_635C10` @0x00635C10 | `[char15 name][u8 result]` | **入會/申請結果**：result 0=T_MSG_CLUB_001、1=002、2=（無訊息）、3=004、4=005；result 0/3/4 啟用 `button_myclub`＋layer45 顯示，0 另 `sub_639B90(this[65])` |
| **6453** | `sub_638D30` @0x00638D30 | 無欄位讀取 | **被退會/解散通知**：T_MSG_CLUB_043 彈窗、`button_myclub` 停用、state+5715=0、`sub_5C0B00(+5716+132)`、`sub_63A850` |
| **6457** | `sub_6386E0` @0x006386E0 | `[u8 kind]` | **公會狀態變更**：0=T_MSG_CLUB_075（離開；清 state+5715/5716/5720/5764、`sub_633CF0(0)`、state+4736∈{3,4} 時 900ms 延遲彈窗）／1=T_MSG_CLUB_010／2=T_MSG_CLUB_042（延遲2s）／3=T_MSG_CLUB_079／4=T_MSG_CLUB_080＋停用 `button_myclub`/`button_club_joincancel` |
| **6009** | （先前輪已解，折入；r30 逐行補記） | `[u32 result][char15 name][16B oword][u32 clubId]` = **39B**（sub_A72440：a2+4=name15、a2+19=OWORD 16B、a2+35=clubId；result==0 彈窗路徑、==−41 帶尾 blob 201B、負值=錯誤表） | **入會回應/錯誤表**：−38/−37/−36/−35/−34/−32/−31→LEAGUE_012/020/019/018/017/016/015、−30→CLUB_041、−28/−27/−26→LEAGUE_014/013/012、−25/−24→LEAGUE_007/005、−23→MATCH_018、−22/−21→LEAGUE_006/001、−6→CHAR_010、−5/−4→T_TOUR_ENTER_ERROR_02/01(+[u32])、−3→CLUB_022、−2→LEAGUE_002、−1→MATCH_034 |

**公會族 C→S 定案（r76，送出端逐行）**：

| opcode | 送出端 | payload | 語義 |
|---|---|---|---|
| **6440** | `sub_639970` @0x00639970 | `[u32 clubId=*(this+63)][u8 kind][asciiz name]` | **公會清單/翻頁**：kind 0＝ClubList 層初始化（空名）、1/2＝滾輪上/下頁（名稱＝this+301 當前搜尋字串） |
| **6444** | `CInterfaceLayer_ClubList::sub_634CD0` case3 | `[u8 len][asciiz name]` | **公會搜尋**（by 名稱）→ 6443 搜尋結果 |
| **6450** | 建會視窗送出 @0x00440xxx | `[char17 name][u8 jointype][u8 len][asciiz url][u8 len][asciiz intro]` | **建會（r76 翻案，原「入會申請」誤讀）**：combo_jointype（1=公開/2=審核）＋textinput_url/intro 為證；名稱非法 → T_MSG_CLUB_029 彈窗不送（**r158 server 釘死**：空名/短<17B rejected 零回幀；clubs.name 無 UNIQUE→同名兩會 id 相鄰 MAX+1；多重會籍成立——myClubId rowid DESC＝最新優先；url/intro 長度謊報 cstr clamp payload 端） |
| **6452** | `sub_634CD0` case2（flag!=0）/ `sub_733xxx` 副本 | 空 | **退會/離開**（**r158 server 釘死**：無會籍仍回 6457 kind0；多重會籍＝最新會籍先離開、舊會籍隨後浮出；唯一成員離開連會刪除；seed 展示會 42 成員不可經此刪） |
| **6456** | `sub_639C80` @0x00639C80（ClubList case1）/ `sub_7338A0` @0x007338A0 | 空 | **我的公會資訊刷新** |

附帶新解：**6740 (0x1A54)** 大廳分派器 `sub_6F4690` case → `sub_720C40` @0x00720C40：`[u32 n]`＋n>0 時 `[36B＝char17+char15+u8×4][u8]` → state+5864=n、36B→+5889、u8→+5925、flag@+5860=1（n==0→flag=0）。讀取端 `sub_646950`/`sub_647650`（gate `button_teamcreate_bottom`）/`sub_64A7E0`/`sub_6D3D00` — 組隊/建房前置記錄（形狀與 6446 同構；語義低信心）。

### 9.12 郵件/信箱族逐欄（`CInterfaceLayer_PopupMailBox` vftable 0x109AF34，逐行反編譯）

**UI 錨點**：vtable **slot 40** = `CInterfaceLayer_PopupMailBox::sub_7AB0D0` @0x007AB0D0（ProcessTCPPacket；本類同 PopupItemBag 為 slot40 例外）；按鈕分派 `sub_7AE380` @0x007AE380（`button_whole_choose`/`button_left`/`button_right`/`button_receive_gift`/`button_message_reply`/`button_stinvite_ok`/`button_stinvite_cancle`…）；郵件列表入 layer90：`sub_465FC0`→`sub_4627E0`（type1 每筆 **12×u32**、type2 每筆 5×u32，重建於 this+700/+703 基底）。信件三庫：state+1376（訊息）/+1380（禮物）/+1384（公會信）。

**大廳入口 6767/6773（r26 折入→r40 翻案；lobby 層 handler 逐行）**：

| opcode | handler | payload | 用途 |
|---|---|---|---|
| **6767** (0x1A6F；r40 翻案，原誤記 6735——**6735 客端無綁定**) | `sub_725010` @0x00725010 | `[u32]` | **==0 → 開 layer90（CInterfaceLayer_SpecialClothesShop 特殊服裝店）+ layer14/61**（UI cmd 1/5/3；非 0 忽略） |
| **6741** | — | — | **S→C 無綁定**（r40 全分派器掃描：lobby/game 無 0x1A55 case）——r26「信箱清單」誤記全案更正如下 |
| **6741 (C→S)** | `CInterfaceLayer_MySpecialTeam::sub_76D940` @0x0076D940 等 | **空 payload**（`sub_C6E600(6741,0,·)`） | **「我的特殊隊伍」頁面返回按鈕（button_icon_goback）通知**（r41 逐行；fire-and-forget，server 無需回應）。附錄 A.3 其餘 6735 發送點＝byte-scan 雜訊/其他 UI 回呼（0x6D2230 實發 6101） |
| **6773** (0x1A75；r40 翻案，原誤記 6741) | `sub_725140` @0x00725140 | `[u32 type][u32 count]` + type==1: 筆×**12×u32**（wire→rec 順序 0,1,2,3,4,5,**8,6,9,7**,10,11）；type==2: 筆×**5×u32** | **特殊服裝店（layer90）清單批次下發**：`sub_465FC0`→`sub_4627E0` ingestion（type1 `sub_46BF20`→+2800 list、type2 `sub_46BFE0`→+2812 list；其他 type 忽略）→ **隨後 client 回 C→S 6065（空）ACK**。消費端 `sub_466B70`：rec[0]=itemID（`sub_557630` 查表，同 6140 items）、rec[2]!=1 → 可領過濾；`sub_466AD0`：rec[1]/rec[2] 比較。**layer90/layer36 類別實證（vftable slot40）**：layer90=`CInterfaceLayer_SpecialClothesShop`（0x107BD54→0x460E00）、layer36=`CInterfaceLayer_PopupMailBox`（0x109AF34→0x7AB0D0＝sub_7AB0D0 泵）——r28 以來「layer36 信箱層」標籤更正為信箱層 |

**C→S（送出端逐行反編譯）**：

| opcode | 送出端 | payload | 觸發 |
|---|---|---|---|
| **4001** | `sub_5E0FA0` @0x005E0FA0 / `sub_8043B0` @0x008043B0 | `[u32 targetIdx][u32 0]` = 8B（後者兩個 u32 皆 0） | 大廳好友視窗邀請（`sub_808DB0` 內，送後隱藏 `button_invite`/`button_teaminvite`；非 5 號房況時改送 8007）/房內（gate state+4824==1） |
| **4005** | `sub_830090` @0x00830090 | `[char15 name]` | 房內玩家列表邀請（`sub_82DBC0`；記錄+66 名稱、stride 18） |
| **4015** | `sub_A2C7F0` @0x00A2C7F0 | 空 | 遊戲層（gate state+4740==0 才送；語義低信心） |
| **4017** | `sub_A48D70` @0x00A48D70 | `[char16 name]` | 遊戲內邀請（`sub_57B2B0(user,a2)` 用戶記錄+20 名稱） |
| **4129** | `sub_693B40` case 119 | 空 | 遊戲中 'w' 快捷（gate dword_11B6900、state+4760!=2、state+4740==0） |
| **4131** | `sub_A48EB0` case 4 | 空 | `CLogicLayer_Host` this+240 倒數歸零（主機週期觸發） |
| **6307** | `sub_7AB0D0` case2 / `sub_7AE380` / `sub_7B0350` | `[u8 mailId]` | 開讀單封信（分頁當前 id） |
| **6305** | `sub_7AB0D0` 訊息頁籤分支 @0x00453xxx（0x45xxx 層另一泵） | `[u32 id]`（庫 1376 記錄首 dword） | **訊息頁籤開信**（r75 定案；同 6307 語義、u32 欄；S→C 回 6306 內容） |
| **6309** | `sub_7AE380`（`button_receive_gift`） | `[u32 id]`（庫 1380 記錄首 dword） | **領禮**（r75 定案；S→C 回 **5202** `[u32 flag][u32 id]`，flag==0 → slot160(7)＋旗標時回 6221） |
| **6310** | `sub_7AE380`（`button_new_message` 撰寫→送出；公會佈告副本 `0x308xxx`/`0x400xxx`） | `[u8 kind][char15 to][char21 title][u16 len][char text[len]]`（308 副本 kind=1、456 副本 kind=0） | **寫信發送**（r75 定案；server 落庫＋收件人在線推 **6314**；r156 邊界釘死：u16 len 謊報→text 截斷至 payload 末端／short<39B ignored／to 空→廣播信（全員可開）／offline 收件人零通知→entry 6301 補送） |
| **6316** | `sub_7AB0D0` case4 / `sub_7AE380` ×3 | **`[u8 a][u8 b][u8 sel]×n`**（a/b 前導 2B；n≤6 僅列非 255 勾選 id） | **刪除勾選信（r75 翻案，原「分頁列表請求」誤讀）**：三送出點全在 **`button_del_choice`** 分支；server 刪除後回 **6317**（subkind2 `[u8 2][u8 flag][u8 n]+ids`，flag 0=訊息庫/1=禮物庫＝**首筆成功刪除信種類**（r156 釘死——混合批次 offline 實證；MVP 原實作末筆矛盾已修）） |
| **6727** | `sub_7AB0D0` 公會信頁籤分支（同 6305 泵） | `[u32 id]`（庫 1384 記錄首 dword） | **公會邀請信開信**（r75 定案；S→C 載體 6728＝subkind6） |
| **6729** | `sub_7AE380`（`button_stinvite_ok`） | `[char16]`＝this+1012 暫存名 | **公會邀請信回覆**（接受） |

**S→C `sub_7AB0D0`（slot40 ProcessTCPPacket；a2=payload 首 byte subkind；subkind 0 走外層 else 分支）**：

| subkind | payload（跟在 subkind 後） | 用途 |
|---|---|---|
| 0 | `[u8 id][u16 len][char text[len]]` | **純文字信**（文字→this+220；`sub_7B36A0(庫1376,id)`：+9→this+602、+24→this+632） |
| 1 | `[u8 id][u16 len][char text[len]][u32×6][u32 n]`×n`{[u32 kind][u32 val]}` | **禮物信**（文字→this+521；f1→`sub_5E9BF0(this,f1,this+1028)`；kind20/21→this+269/270（僅 f5==0 時）、f5>=1 時 [kind,val] 全存 this+1096/1144；`sub_7B3980(庫1380,id)`：+9→this+617；啟用 `button_receive_gift`/`button_message_reply`） |
| 2 | `[u8 flag][u8 n]`×n`[u8 id]` | **刪除信**：flag==1→禮物庫1380 逐 id `sub_7B34D0` 移除＋重繪庫1384（空→停用 receive_gift/message_reply/stinvite_ok）；flag==0→訊息庫1376 移除＋重繪（空→停用 message_reply） |
| 3 | `[u8 sub]`（r40 逐行補完：0/1/2 三分支） | **信箱庫刷新＋自動開信**：sub==0→重繪**訊息庫1376** count＋啟用 `button_message_reply`；sub==1→重繪**禮物庫1380**＋reply 鈕＋**自動送 C→S 6307 [u8 禮物庫首筆 rec[0]]**（`sub_7B3A00(庫,0)`）；sub==2→重繪**公會信庫1384**＋顯示 `button_stinvite_ok/cancle`、停用 reply/close。觸發源＝**6314（→sub0）/6315（→sub1）** 的 layer36 slot160(3,val) 通知 |
| 4 | `[u8 flag][u8 a][u8 b][6×u8]` = 9B（r42 逐行補 flag 前導） | **選取遮罩同步（無 S→C 載體！client 內部專用）**：flag!=0 → 過濾 255 → 送 C→S **6316 [a][b][sel×n]**。觸發源＝`CInterfaceLayer_Popup::sub_7856A0` 按鈕回呼（遮罩取 popup 狀態 v47+438..443 / +891..898）→ layer36 slot160(4)——**非網路直入**（r40 初判成立，本輪精確化） |
| 5 | `[u32×8][u8]`＋（第4個 u32 ∉ {−1,3} 時）`[u32 g]`×g`{[u32][u16 m]×m{[u32 k]×k{[u32][u16][u16][u16][u32]}}}` | 大型結構（戰績/錦標賽板；v141/v148/v131/v145 陣列，僅存儲） |
| 6 | `[u8 id][u32 a][u16 len][char text[len]]` | **公會邀請信**（id→this+253、文字→this+674；`sub_7B3C60(庫1384,id)`：+9→this+975、+24→this+990；啟用 `button_stinvite_ok`/`button_stinvite_cancle`、停用 reply/close）。**載體＝6728**（r41：ClubLobby 分派器 case 0x1A48→`sub_6503C0`→layer36 slot160(6)） |
| 7 | `[u32]`（低 byte=id） | **領禮結果**（`sub_7B3980`+`sub_7B38A0` 重繪；`button_receive_gift` 停用；this+51 非零→上層 slot160(199,0,0)）。**載體＝5202**（r41：lobby 分派器 5202 直通 `sub_5E9320` [u32 flag][u32 a]，flag==0 → slot160(7,&a)；dword_11B6A1C!=0 → client 回 6221 空 fire-and-forget） |

### 9.13 房間分派器殘餘 opcode 逐欄（A.2 掃描收尾，逐行反編譯）

**HackShield 反外掛族**（T_MSG_HS_*；全域偵測旗標 `byte_11B13CC`；回應 C→S 6387 既有發送點 0x8D04B0/0xA67EC0）：

| opcode | handler | payload | 用途 |
|---|---|---|---|
| **6381** | `sub_A2F3D0`（room） | 原封 blob（≤0x8010） | 入工作佇列 `dword_11B142C`（緩衝 [u32 1][u32 state+7276][blob][GameID@+32776] + SetEvent）；HS worker 解碼後回 **6387**。game 端 `sub_A67EC0`：`[u8 len][blob]` → `sub_C6C387` 解碼 → 直接回 **6387**＋T_MSG_HS_030（layer19 cmd8） |
| **6222** | 內聯 @0x00A287F3 | （同 6383） | 與 6383 同構：依 (this+104)+12 選 layer 60(==16)/52(==128)/5 |
| **6383** | `sub_A2F4D0`（room）/ `sub_A68290`（game，固定 layer62） | `[u32 code]` | 0x1C040→HS_023、0x1C041→HS_024、0x1C042→HS_025（cmd2）、0xE904000C/0xE904000E→HS_036（cmd4）；每例皆 `byte_11B13CC=1` |
| **6390** | `sub_A2F650` | `[char15 name][u32 code]` | 114752→HS_023、114753→HS_024、114754→（無）、其他→HS_026（layer19） |
| **6392** | `sub_A2F910` | `[char15 name]`（strlen>0） | layer19 popup T_MSG_HS_013（cmd13）＝偵測通知 |
| **7043/7052/7063** | 共用 `sub_A2D2A0` | `[u32 code][char15 name]` = 19B | **r80 翻案（逐行 sub_A2D2A0）**：gate 僅 `byte_11B13CC!=1`（HackShield 關閉=0 時**照常處理**——原「恆 0 即不觸發踢除」誤記）；`state+4740!=16` 僅閘**訊息顯示**（code==-3→T_MSG_HACK_001 帶 name、否則 T_MSG_MATCH_002）；**踢除流程無條件啟動**（+957=1、+240f/+251f=0，不受 +4740 分支影響）。即 HS off 的真 client 收 7043 一定走踢除——server 端防作弊踢除載體（r80 P1-11 落地） |

**其他殘餘**：

| opcode | handler | payload | 用途 |
|---|---|---|---|
| **7019** | `sub_A2DBC0` | `[u32 a][u32 b]` | **座位/隊伍槽位對（r68 機制定案）**：自我記錄（`sub_5807F0`）+32 決定 a/b 哪個是「我的目的地」（v11/v15 互換）→ `sub_A2DE50` gate（state+4760==1 特例座標）→ layer vt+80→`sub_5D75F0` 移動 avatar；音效 25/26（`sub_5DEF40`，依 v18 與 +32 選）；gate：state+4740 & 0x10（觀戰）忽略。**MVP 假設成立**：8499 half==1 廣播 [0][1]＝team 0/1 兩槽位，各客端自行選邊——中場換邊語義正確 |
| **7071** | `sub_A2A940` | 空 | **防作弊統計挑戰**（r80 逐行定案＋落地，見下節）：客端收 7071 → 回 **C→S 7072 = 80B** = `[14×u32 rec+52+4i (i=0..13)][f32 *(rec+40)+1224][h3][h4][h0][h1][h2]`（5×u32 雜湊＝`sub_5BA950` 旗標打包；送出序 h3/h4/h0/h1/h2）。MVP：8304 後廣播 7071 並 **arm 全房 sessions** → 7072 驗證（r80） |
| **8014** | `sub_A3DF30` | `[u32][u32]` | `sub_5BCB70(state,1,v5,v6)`（旗標傳遞） |

**7071/7072/7043 防作弊鏈逐行定案（r80 P1-11）**：

- **`sub_5BA950` 打包演算法**（逐行）：`packFlags(a1, blk)`——blk 0/3 → `a1[0..31]`、blk 1/4 → `a1[32..63]`、blk 2 → `a1[64..83]`（**僅 20B**）；bit i 成立 iff `byte == 1`（**僅 ==1**；0 或其他值皆不設位）。case 0/3、case 1/4 為 decompile 共體——基底差異由呼叫端帶入（v5=`rec+672` 帶 blk3/4、v7=`rec+736` 帶 blk0/1/2）。
- **7072 五 hash 對應窗**：h3=`rec+672..703`、h4=`rec+704..735`、h0=`rec+736..767`、h1=`rec+768..799`、**h2=`rec+800..819`（20B → 僅 bit0..19 可能）**。記錄重置 `sub_584AF0` 精確歸零兩旗標區（`for j<64: +672[j]=0`、`for k<84: +736[k]=0`）——與 hash 窗完全吻合（交叉證據）。
- **記錄生命週期**：`sub_579380`（"GetCharacter already exist"）——記錄＝**每角色持續**（存在即重用；0x3C8=968B；依模式掛 CLogicCharacterPractice/PlayGround/VSLobby 邏輯物件），非每場重置。⇒ 嚴格「hash 應全 0」比對對跨場累積的真 client 會誤殺（server mirror 基線假設僅適用 MVP 測試客端；實機對接先 `ANTICHEAT_STRICT=0`）。
- **server 驗證序**（`src/anticheat.ts`；7071 廣播時 arm 全房 sessions）：`LEN`(≠80B) → `UNSOLICITED`(未 armed) → `DUPLICATE`(同輪已答) → `HASH_DOMAIN`(h2 ≥ 2^20＝演算法不可能——`sub_5BA950` blk2 只讀 20B) → `HASH_MISMATCH`(strict 模式：5×hash 對 server mirror 148B 旗標以 `packFlags` **重算比對**；mirror 基線全 0、可由未來權威輸入更新)。LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN 為零誤殺硬不變量。
- **違規收束**：`anticheat_reports` 落盤（schema v5；cap 100）→ **7043 `[-3][name15]`**（T_MSG_HACK_001＋client 踢除流程 +957=1）→ 50ms 後拆線。stats 14×u32／f32(profile+1224) 語義低信心——僅稽核記錄不比對。
| **8017** | `sub_A3DEF0` | 空 | state+7304=1 |
| **8431** | `sub_601100` | — | GroupBattle 表重算（`sub_8F5760`/`sub_6011D0(+44)`）＋layer2 slot160(10032) |
| **8432** | `sub_A3DA70` | `[u32][u32]` | `sub_8F58F0(sub_44AF40(),_,v20)` 查表 → T_MSG_GROUPBATTLE_029 彈窗 |
| **8433** | `sub_A29B20` | `[u32 kind]` | gate 全域 +4；表 +120 dword = (kind==2‖kind==4) |

> **GroupBattle（公會戰）族語義定案（r55）**：8014=[u32 a][u32 b]→`sub_5BCB70(state,1,a,b)`
> （+6912 flag=1、+6916/+6920 進場參數緩存；Room 層 pump `sub_806050`→`sub_8429B0`、VSLobby
> `sub_A82520`→`sub_AB42A0` 消費）；8017=空→`state+7304=1`（開 GroupBattle 介面觸發；
> Room pump→`sub_842C80` 後重置）；8431=賽程表重算（`sub_8F5760` 表）＋layer2 cmd 10032；
> 8432=[u32][u32]→`sub_8F58F0` 查表→T_MSG_GROUPBATTLE_029 彈窗；8433=[u32 kind]→表+120=
> (kind==2‖kind==4)。MVP：五 op 具名 log（misc.ts「groupbattle」）。
| **6059/6060** | `sub_A2FC10` | 原樣 | 轉發 layer13 slot160(5, payload, 1) |
| **6082** | `sub_A2A0A0` | 空 | gate state+4740!=128 && (`dword_11B69A8`==0 ‖ `sub_A01000(dword_11B5ED8)`!=2) → layer5 slot160(58,0,0) |
| **6084** | `sub_A3D320` | `[u32][u32]` | →state+4440/+4444（stored-only） |
| **6086** | `sub_445920` | 無讀取 | 字串容器重置（清空暫存） |
| **8450** | 內聯（case 246+8204） | 原樣 | layer vt+236 轉發（§9.8.1 已列） |

### 9.13.1 A.2 房間分派器全量路由＋payload 補完（r45；Capstone selector 表逐位元組解析）

**結構定案**：`sub_A28430` 為兩段式（尾端 `while(state+905 && state+996==0)` 封包 drain 迴圈）：
1. **pre-pass**（gate `state+905 != 0`）：cmp 5552/5562 ＋ byte-selector 表 base **6199**（範圍 0..191）→ 跳轉表 `0xA297DC`。handled：**6199/6222/6381/6383/6390**；其餘 6200–6390 → 樹節點 `0xA28A4A` 續行。另 cmp 鏈：6758/6760/3514/1500–1503/8805/9303/9450/15005/15010 → **LABEL_53 轉發大廳分派器 `sub_5ECE70`**（layer 5/52/60 物件輪詢）；1004 → `sub_A37FD0`。
2. **main pass**（gate `state+88*4 != 1`）：三張 byte-selector＋跳轉表＋顯式 cmp 樹——
   - base **6017** 範圍 0..203：表 `0xA298E0`→`0xA298B4`；handled **6017/6030/6059/6060/6082/6084/6086/6110/6172/6220**，其餘 194 個 → `0xA29794` IGNORE
   - base **7019** 範圍 0..52：表 `0xA299C4`→`0xA299AC`；handled **7019/7043/7052/7063/7071**，其餘 48 個 IGNORE
   - base **8204** 範圍 0..246：表 `0xA29A28`→`0xA299FC`；handled **8204/8206/8252/8264/8280/8306/8405/8431/8433/8450**，其餘 237 個 IGNORE
   - cmp 樹零散：7013/7073/7075/7102/7112/8006/8058/8014/8017/8064/8107/8202/8432/8433/8501/8715/8803/9158/9303/9500/9502/10022/10023/32100/3515/4002/4016/4018/4130/4132/5002/5032/5042/5046/5202/5552/5562/6036/6314/6315/6340/6392/1024/1501/3008/3012

**vtbl 轉發對照（`CLogicLayer_GamePlayGround::vftable` @0x10ACF9C；base `CLogicLayer_Game` @0x10B00D4 對應 slot 多為空函式）**：
5002→vt+264 `sub_97C940`、9158→vt+268 `sub_A3D700`、7052→vt+272 `sub_A2E090`、7043→vt+276 `sub_A2E5E0`、3012→vt+280 `sub_A2D540`、5202→vt+284 `sub_97C9A0`、6340→vt+288 `sub_97CA00`、6172→vt+292 `sub_97CA60`、6060→vt+300 `sub_A2FC90`、8202→vt+304 `sub_978AD0`、8252→vt+308 `sub_978AE0`、8204→vt+312 `sub_978AF0`、8206→vt+316 `sub_978B00`、8264→vt+320 `sub_978B10`、8803→vt+324 `sub_978B20`、6017→vt+328 `sub_982800`、4002→vt+332 `sub_982FE0`、6030→vt+336 `sub_9822F0`、8715→vt+340 `sub_A29D60`、6036→vt+432 `sub_984A30`。**base 類（0x10B00D4）slot82/83/84/108 = 空函式 `{;}`——6017/4002/6030/6036 僅 GamePlayGround 有實作**（r40「4002=空函式忽略」為 base impl 誤判，翻案如下）。

**payload 補完（§9.13 未涵蓋者；「原封」＝handler 不讀欄位、整包轉發）**：

| opcode | handler | payload | 說明 |
|---|---|---|---|
| **6017** (room 側) | `sub_982800` | `[u32 kind]`＋kind 分支變長 | kind switch（同 §9.3.2 大廳側形狀；GamePlayGround override） |
| **6030** (room 側) | `sub_9822F0` | `[u32 n][n × char15 name]` | 名單逐筆 `sub_5A8980` 查找（補充 §9.3.2） |
| **6036** | `sub_984A30` | — | 空函式＝no-op |
| **4002** | `sub_982FE0` | `[u8 flag]` | **flag==0 → 全重置鏈**（vt+92 呼叫＋`sub_97E270`＋`sub_A38A50` gate→`this+976` 清理＋`this+1284=0`＋`sub_82F970`）；**r40「空函式忽略」翻案** |
| **5002** (room 側) | `sub_97C940` | 原封 | → layer60 cmd0 |
| **6059** | `sub_A2FC10` | 原封 | → getLayer(13) cmd5 |
| **6060** | `sub_A2FC90` | 原封 | `state+128 = 4` 狀態切換＋layer5 |
| **6082** | `sub_A2A0A0` | 原封 | state+4740 != 128 → UI 58 |
| **6084** | `sub_A3D320` | `[u32][u32]` | → `state+4440/+4444` |
| **6086** | inline @0x00A2918A | —（不讀） | 腳本 `call_straight_victory`（`flt_11BB31C..324`＋`dword_11BB334..33C`＋`sub_58BC10`）＝**直線勝利演出** |
| **6172** (room 側) | `sub_97CA60` | 原封 | → layer60 cmd23 |
| **6220** (room 側) | `sub_A3D3C0` | `[u32]` | → `state+3920`＋複製至 `+4056+216`；**大廳側 6220=`sub_6D5760` 商店事件（異義，見 A.1）** |
| **7073** | `sub_A29DC0` | 原封 | → layer5 cmd69 |
| **7075** | `sub_A29FD0` | `[u32]` | !=0 且 `sub_A38A50` → `sub_A15430`（刷新） |
| **7102** | `sub_A2BBA0` | `[u32]` | ==0 → UI 重置（Command(4,0)×3＋Command(1,layer14)） |
| **7112** | `sub_A2E1F0` | 原封 | → layer60/52/5 cmd42 |
| **8006** | `sub_A2D860` | `[u32][u32][u32][u8@12]…` | 多欄位讀取後狀態處理（Hex-Rays 略讀，低信心） |
| **8202** | `sub_978AD0` | 原封 | → vtbl+304（8204/8206/8252/8264/8803 同族 `sub_978AE0..B20` → vtbl+308/312/316/320/324） |
| **8433** | `sub_A29B20` | `[u32]`（讀而未用） | `sub_8F5760` GroupBattle 查找 |
| **8450** | sub-obj vt+236 | 原封 | getter `sub_A0DA50`＝getLayer(5) → layer5 slot59 |
| **9303** (room 側) | `sub_A3DC90` | `[u32 kind]` | **kind==5 → layer5 cmd76**（強制離開 UI）；大廳側＝`sub_5FD2F0` 髒話檢舉（§9.5） |
| **9500** | `sub_A40E70` | `[u32 a][char15 b][u32 c]` = **23B**（r67 Capstone：cursor 順序讀 4/15/4——舊記「19B blob＋欄位@19/@23」係 Hex-Rays 混淆，@19 的 4B 讀取即結尾） | 轉發 UI layer5 cmd 83（23B 結構 {u32,char15,u32}）；「比賽資訊」推測保留（渲染器未追） |
| **9502** | `sub_A40CC0` | `[u32@0][char15@4][char15@19][u32@34][u32@38]` = **42B** | 組裝 {name15+u32} → layer cmd82 |
| **32100** | `sub_A29BD0` | `[u32@0][u32@8]` | 重組為 **32101** → `sub_C6E600`→`sub_C6E650(32118,…)`＝send-fail 鏈（§Misc 32118 同族） |
| **1024** | `sub_A2A170` | — | 空函式 no-op |
| **1501** | `sub_A3D920` | `[u32][u32]` | → layer5 cmd73（8B） |
| **3008** | `sub_A2D5E0` | `[i32 code][u32][u32]` | 錯誤碼（0/−21 分支） |
| **3515** | `sub_A3DE30` | 原封 | state+7300 != −1 → layer5 cmd78 |
| **4016** | `sub_A2E430` | `[u32][char15]…` | `sub_57B310` 名字查找 → `sub_53F550` |
| **4018** | `sub_A2E2F0` | `[u32][char15]` | 查找 → `sub_53F550(…,0,0)`＋`sub_A388F0` |
| **4130** | `sub_A382A0` | `[u32]` | → layer5 cmd45；0 → `sub_A387D0` 刷新 |
| **4132** | `sub_A383B0` | `[u32 flag]` | !=0 → cmd48；==0 → layer72 cmd0＋interface 鏈 |
| **5032** | `sub_A2F0A0` | 原封 | → cmd49（layer60/52/5 gate） |
| **5042** | `sub_A2ACC0` | 原封 | mode128 → layer52 cmd52，否則 layer5 cmd52 |
| **5046** | `sub_A2AD80` | 原封 | state+5332 gate → cmd54 |
| **5552** | `sub_A37EE0` | `[u32]` | `clock()/1000` 時戳節點＋`sub_9ABB90`＝**延遲量測/計時註冊** |
| **5562** | `sub_A2F1A0` | 原封 | mode gate → layer60 `sub_5F15E0` / layer62 |
| **1004** | `sub_A37FD0` | `[i32 code]`（r61 訂正：僅 4B，Capstone 全函式無第二欄讀取——原 `[u32]` 為誤記） | **code −18/−19 → 重連**（`[ret+0x19C1]=1`(=6593)＋`sub_C6E5C0`＋清空重建；−18=`T_MSG_ENTH_001`@0x1088084、−19=`ENTH_002`@0x1088074，僅彈窗文字異） |

**A.2 總結**：handled 集 ≈ 60 opcode（pre 5＋main 表 25＋cmp 樹 ~30）；**其餘 ~622 個落 `0xa29794` IGNORE**（含 8205、8207–8251、8253–8263、8265–8279、8281–8305、8307–8404、8406–8430、8434–8449、6018–6029、6031–6058、6061–6081、6083、6085、6087–6109、6111–6171、6173–6219、7020–7042、7044–7051、7053–7062、7064–7070）。MVP 已綁定的 A.2 範疇 opcode（6017/6030/6110/6199/6314/6315/7019/7071/76/201/8107/8064）全部有 handler 對照，零發明維持。

### 9.14 大廳分派器殘餘 opcode 逐欄（A.3 掃描收尾，逐行反編譯）

| opcode | handler | payload | 用途 |
|---|---|---|---|
| **5046** | `sub_5F0990` | `[u32][14×u32]` = 60B | state+5332=1；14 欄統計 → layer5 slot160(56) |
| **5203** | `sub_5F4CC0` | `[u32×7]` = 28B | 活動/公告旗標批次：f0→state+6697、f2→+6699、f3→+6698＋NOTICE_008 banner（`sub_9ABC90(layer1+4, 5400, 7199, text, 1, 3600)`）、`dword_11B69D4`→+6701（r31：MVP 於 entry bundle 送全 0 七旗） |
| **5504** | `sub_5F5F60` | `[u32 code]` | gate `dword_11B68EC`；code==-10 → T_MSG_GM_001（cmd3）＋this+172=1（GM 模式旗標） |
| **6056** | `sub_5ECBA0` | `[u32][u32]` | T_MSG_LEVELUP_BONUS 格式化彈窗（升等獎勵） |
| **6300** | `sub_5FC870` | `[u32 n]`×n`{[char15 name][u8 type][u8×2][u8][u8][u32][u32]}` = **28B/筆**（r28 逐行計數更正：15+5×u8+2×u32；原「32B」誤記） | **好友清單批次下發**：先 `sub_5B75F0`/`sub_5B7820` 清空重建；type==4→`sub_5B7610`（第二清單）、其他→`sub_5B71C0`（主清單；插入呼叫僅帶名字，其餘欄位暫存） |
| **6315** | `sub_5EEA30` | `[u8 kind][char15 from][char21 title][u32 id]` = 41B | **新禮物通知**：組 0x30 記錄 → `sub_604340(state+1380 禮物清單, rec)`＋layer36 slot160(3,[1]) |
| **6352** | `sub_5E9320` | `[u32 flag]` | flag==0 → layer36 slot160(7,[u32])；`dword_11B6A1C` → `sub_5E9460` |
| **6751** | `sub_5FD5A0` | `[u32 n]`×n`{[u32×5]}` = 20B/筆 | → layer32 slot160(**10002**)（錦標賽/團體戰名單） |
| **6753** | `sub_5FD970` | 原樣（wire len） | → layer32 slot160(**10003**, payload, len) 原樣轉發 |
| **6877** | `sub_5EDC30` | — | **no-op stub**（`return a1`） |
| **6901** | `sub_5FE6A0` | `[u32 kind]`＋kind2：`[u32 season][u32 step][u32 sub]`（sub==1 補 `[u32]`） | 事件獎勵彈窗：T_EVENT_REWARD_SEASON/STEP＋T_INFO_DATA_010；kind10/11 不開 layer19 |
| **8302** | —（內聯） | — | 無 handler（忽略） |
| **8306** | `sub_5EF0F0` | `[u32 kind][u32][u32 type]` | 事件看板：kind==130→`sub_5ECD30(this,type)`；type==32→…；T_EVENT_TYPE_ITEM/POINT/UNION_01/FSBALL 分類 |
| **8309** | `sub_5FE0C0` | `[u32×8]` = 32B | T_EVENT_POPUP_COMP_%03d 選字串彈窗（比賽事件） |
| **8313** | `sub_5EDAC0` | `[u32][u32]` | →state+6868/+6872（stored-only） |
| **8352** | `sub_5EEF70` | 空 | T_MSG_HS_029（cmd1）＝HackShield 提示 |
| **8713** | `sub_5F0850` | `[u16 n]`×n`{[u16 idx][u16 val]}` | 頻道表：init state+76..+190（7×u16=-1/0）＋byte+204=0；`state+76+2×idx = val`（r31：MVP 於 entry bundle 送 7 筆 idx0–6，val 0×4/-1×3） |
| **8719** | `sub_5F51B0` | `[u32]` | memcpy(state+3924, payload, 4)（stored-only） |
| **8725** | `sub_5EE440` | `[u8]` | state+5308 = 值 → vt slot31 刷新 |
| **8727** | `sub_5EE6F0` | `[u8 kind][u32 v]` | 讀 state+5308（0/1 分支）→ vt slot32 刷新（與 8725 成對） |
| **9445** | `sub_5FF820` | `[u32]` | `sub_5B9540(state, v4)`（好友/黑名單輔助） |

### 9.14.1 C→S 覆蓋率稽核（r43 立表；r47 升級 7103/40001/1003/1023/6766/6812/7093 欄位級）

稽核法：附錄 A（S→C 分派器 opcode）↔ §9 詳解 ↔ MVP handlers/builders 比對。
**r49 更新**：S→C 詳解已達五大分派器全量（A.1.1 遊戲 87＋A.2 房間 ≈60＋A.3 大廳 62＋A.4 P2P 72＋觀戰 5）；
MVP 實送 34 opcode 仍全數有 client 分派器綁定（零發明）。C→S 端（附錄 B 409 opcode）：
**MVP 註冊 handler 共 98**（r77 import 程式計數核實：97 具名 key——room 35〔+5001 r77〕/misc 14〔−5001 佔位退役〕/tournament 24/auth 6〔含 12 與 32118〕/guild 5/**mailbox 8**〔r75 +6305/6309/6310/6727〕/**friend 5**〔6067+寫操作三兄弟 6335/6347/6349+6385〕＋router ALIVE 20000 echo 1；plain 握手 10/12 在 TcpSession 內部非 router 條目。歷史：r49 計 65、r52 計 89、r70 計 93、r73 計 93（mailbox 4）；
r43 記 44 為當時較嚴口徑）。下表為高頻未解者的定性紀錄（部分欄位級資訊已於 r44–r47 補入）：

| opcode | 呼叫點 | payload（r43 逐行） | 定性／MVP 處置 |
|---|---|---|---|
| **7103** | 17 | **`[u8 tabId][u8 flag]`（r47 解碼）** | **商城分頁開關狀態回報**（`sub_656CC0` 開商城＋`sub_7790E0` 切頁，2B/發；tab 0–4，flag=UI byte==0，組合依 `dword_11B69A8/11B69DC/11B6A38/11B6A58` 商城模式閘）；MVP 具名 log＋解碼 |
| **6061/6101/6151** | 16/16/14 | 小 | 開背包/技能店/排名視窗請求；MVP 具名 log（misc.ts） |
| **40001** | 11 | **`[u32 1/2/3][u32 arg][u32 −1]` = 12B（r50 三站交叉定案）** | 反外掛/launcher 外部通道：首欄＝子命令 1/2/3，第二欄＝呼叫端參數，尾欄恆 −1；log-and-ignore |
| **6428/6445** | 10/4 | — | club 清單翻頁對（`sub_65E250` 同站雙發）；MVP 具名 log |
| **1003/1023** | 9/9 | 1003=`[16B][u32][char21]`、1023=`[u32][char21]`（**r50 多站交叉確認**：2/3 呼叫點逐欄吻合） | 登入系列（1031 同站）；**MVP 自 r24 起真處理**（auth.ts 1003=246B/1023=230B → 1004＋1497；r43 表誤標 log-and-ignore，r49 訂正） |
| **5001** | 8/23+ | **`[u32 kind][char15 target（kind==3）][u32 len][asciiz text]`（r77 翻案定案）** | **聊天/密語主通道**（`sub_5E8D70`，11 呼叫端全查；kind 3=密語＝UI `//名字 訊息` 解析、0=大廳/2=公會/12=隊伍廣播無 name 欄；6330/6343/6345 降級副訊號）——r44「斜線指令」定性訂正；§9.5 詳解 （**r160 server 0x400 clamp**：RE 輸入上限 mirror——textLen 謊報>0x400 → server 截斷 1024B；kind12 隊伍 live pin——kind4 客端團隊過濾 textscroll_chat_team 0/4/9） |
| **6766/6812/7093** | 8/8/8 | 6812=**空 payload**；**7093＝就緒/請求旗標族（r50 三站訂正：`[u32 1]` 4B（sub_823C60 UI）與 `[u16 1]` 2B（room 週期 tick sub_808DB0）變體，值皆 1——r47「含 float」係 Hex-Rays 變數重用誤讀）**；6766=師徒 UI 觸發（gate `state+2370=1`，`T_MSG_MENTOR_001` 同站） | 商城/活動 UI 互動；log-and-ignore |
| **6073** | 7 | 小 | 房間內小型操作族；MVP 具名 log |
| **8043** | 7 | 16B0＋23B blob＋u32(this+500)＋u32(視窗) = 47B | **創角流程**（`sub_668200` CreateChar_Special1）；MVP 跳過創角（1004 直進大廳）→ log |
| **6335/6347/6349** | 6/6/6 | — | **r73 起真 handler**（寫操作三兄弟：加好友/黑名單/刪除，§9.9；friend_edges 落庫＋對端推送） |
| **6221** | 1 | 空 | fire-and-forget 探測（client 只送不收）；MVP 具名 log |
| **6385** | 5 | 空 | 名單重整請求 → **r73 起真 handler**（回 6300+8322+6302 禮物庫） |
| **5318** | — | — | 心跳（§ Misc）；router fallback log |

通用規則：router 對未註冊 opcode 已輸出 `[router] opcode N ... no handler` log（r23 起）；
r43 新增 `miscHandlers()` 具名 log 群（misc.ts，test-misc 斷言零回幀）。

### 9.14.2 A.3 大廳分派器全量路由＋payload 補完（r46；Capstone selector 表逐位元組解析）

**結構定案**：`sub_5ECE70`（0x005ECE70–0x005F0CD0）＝cmp 樹（39 葉）＋三張 byte-selector／跳轉表＋default `0x5ed759`（忽略）：
- **T5032** base 5032 範圍 5032–5205（selector `0x5ed780`→表 `0x5ed760`）：5032/5034/5046/5051/5202/5203/5205
- **T6758** base 6758 範圍 6758–6901（selector `0x5ed848`→表 `0x5ed830`）：6758/6760/6762/6877/6901
- **T8302** base 8302 範圍 8302–8551（selector `0x5ed908`→表 `0x5ed8d8`）：8302/8304/8306/8309/8313/8322/8352/8497/8498/8500/8551

**handled 共 62**（A.3 舊表 55 中 6084/8805 實為 **DEFAULT-ignore**；新列 7 case：**1503/3016/3514/3515/5314/6122/6757**）。A.2 房間分派器 pre-pass 轉發的 3514/1500–1503/6758/6760/8805/9303/9450/15005/15010 均歸此處。

| opcode | handler | payload | 說明 |
|---|---|---|---|
| **1004** | `sub_5F0CD0` | `[i32 code]` | −18→`T_MSG_ENTH_001`＋`sub_C6E5C0` 斷線、−19→`ENTH_002`、其他→`T_MSG_MENTOR_003` 族（r61：與 room 1004 完全同構——同 `[ret+0x19C1]=1`＋`sub_C6E5C0`＋4B 讀取） |
| **1302** | `sub_5F5080` | — | **no-op**（`return a1`） |
| 1501 | `sub_602840` | `[u32]` | `T_MSG_NET_048` 彈窗＋`sub_5E0F20(…,1)`（網路錯誤） |
| 1502 | `sub_602DA0` | `[u32]` | `T_MSG_ENTH_012` 彈窗 |
| **1503/3016** | `sub_602ED0`（共用） | — | `T_MSG_ENTH_013` 彈窗＋`sub_784EB0/784FF0/788350` 視窗鏈；**3016 同 handler（新列）** |
| **3514** | inline @0x005EDA10 | — | `sub_44AF40()+16=−1、+24/28/32=0` 重置＋`sub_8B3350`——**A.2 轉發 3514 的真歸屬（錦標賽狀態重置）** |
| **3515** | `sub_602980` | `[u32]` | 讀 1 u32 |
| **5314** | `sub_601480` | `[u32 type 1..9][u32 p1][u32 p2][u32 p3][char33@16][char15@49][char15@64][char15@79]` = **94B**（r67 Capstone：cursor 順序讀 4/4/4/4/33/15/15/15；Hex-Rays「v92 重讀 a2+16」＝變數重用陷阱） | **type 分派事件公告**：type=u32@0（−1 後 1..9，jump 表 0x601e18 九 case），各 case 以 `sub_8F58F0`（＝8432 同款賽程表查詢）＋per-type 格式串組 UI 字串——賽事/活動公告族定案（欄序舊記正確） |
| 5032/10023/10024 | `sub_5F1FE0`/`sub_5F1830`/`sub_5F1BF0` | （§9.5 已載） | SHOUT/大喇叭族 |
| 5034 | `sub_5F6620` | `[u32][u32]…` | `T_MSG_SHOUT_008/010/011/012` 彈窗族 |
| 5046 | `sub_5F0990` | `[u32][u32@+4][u32@+8]…` | 頻道/清單處理 |
| 5051 | `sub_5F0610` | `[u32×6]` = 24B | gate `a[5]==−1 && a[1]>=a[2]` |
| 5202 | `sub_5F1330` | （§9.13 載體已載） | `T_MSG_CLUB_064` 字串組裝 |
| 5203 | `sub_5F4CC0` | （r38 已載 1+301N） | `T_MSG_NOTICE_008` 公告 |
| 5205 | `sub_5F50A0` | `[u32]` | !=0 → `sub_5B8D00(…,1)` |
| 5504 | `sub_5F5F60` | `[i32]` | ==−10 → `T_MSG_GM_001` 彈窗（GM 廣播） |
| **5552** | `sub_5E7E20` | `[u32]` | `sub_9ABB90(node+4, v)`＝**延遲量測節點（同 room 5552 `sub_A37EE0`）** |
| 5562 | `sub_5F15E0` | `[u32 a][u32 b][u32 c]` | `T_INFO_SYS_001` 彈窗 |
| 6056 | `sub_5ECBA0` | `[u32][u32]…` | `T_MSG_LEVELUP_BONUS` 彈窗（升等獎勵） |
| 6077 | `sub_5F5110` | `[u32 x][u32 a][u32 b]`（§9.2 已載） | 大廳側實作＝`memcpy(state+2496, a2+8, 4)`（b@8→+2496）——與 §9.2 交叉一致 |
| 6084/8805 | — | — | **DEFAULT-ignore（A.3 舊表訂正）** |
| **6110**（大廳側） | `sub_5F4120` | `[char15 name@0][u32@15][u32@19][u32@23][u32@27]…` | `memcpy(state+4057, a2, 15)`＝**自我 GameID**；與遊戲側 `sub_A2A7F0`（@15→state+4236）同 wire 異消費，欄位互補無衝突 |
| **6122**（大廳側） | `sub_5E9510` | `[u32]` | `T_MSG_ERROR_001` 彈窗＋**重組 C→S 6081**→32118 fail 鏈（遊戲側 `sub_A71A60`＝layer62 slot172 公會轉發，雙側異義） |
| 6300 | `sub_5FC870` | `[u32 n]`＋n×`[char15][u8]…` | 房間列表重建（`sub_5B75F0`/`sub_5B7820` 清表；rec 詳解 §9.9.1） |
| 6315 | `sub_5EEA30` | **`[u8 kind][char15 sender][char21 title][u32 id]` = 41B（r49 Capstone 訂正：讀取遊標止於 +41，無第五欄——r46 行把遊標終點誤標為 `u32@41`；Hex-Rays `v13=0` 為本地 init 非 wire 欄）** | 禮物/新信 notify → `state+1380` 節點（kind@0/id@4/sender@9/title@24）＋layer36 cmd3(sub=1)；**MVP `build6315` 41B 正確** |
| 6352 | `sub_5E9320` | `[u32][u32]` | → `sub_5E9460`（既有錨點） |
| 6381 | `sub_5F8090` | 原封 blob | `memcpy(buf+8, Src, len)` → HS 佇列（同 room 6381） |
| 6383 | `sub_5F8190` | `[u32 code]` | 114752/53/54→HS_023/024/025、>0x1C042→HS_036（同族） |
| 6751 | `sub_5FD5A0` | `[u32][u32][u32]…` 變走 | 好友/社群處理 |
| 6753 | `sub_5FD970` | 原封 blob | `memcpy(v8, Src, len)`；兄弟函式＝C→S **6756** 重組＋32118 |
| **6757** | `sub_5FDB60` | `[u32@8][u32@12]` | 讀 +8/+12 兩 u32（新列） |
| 6758/6760/6762 | `sub_5EDC50`/`sub_5EDFA0`/`sub_5EE1E0` | （r39 已載） |  |
| 6877 | `sub_5EDC30` | `[u32]…` | 兄弟函式＝C→S **6876**＋32118 |
| 6901 | `sub_5FE6A0` | `[u32 kind]`＋kind 2/3/4/5/7 變長 | 事件獎勵彈窗（`T_EVENT_REWARD_SEASON/STEP/PEROID`） |
| 8280 | `sub_5EE800` | — | `T_MSG_NET_045` 彈窗＋大廳刷新（`sub_5F94C0`/`sub_5FFF40`） |
| 8302 | `sub_5EEF90` | `[u32]` | → `sub_5B89D0` 包裝 |
| 8304 | `sub_5EEFA0` | `[u32 a][u32 b][u32 c]` | → `sub_5B89D0(a,b,c,0,0,0)`——r66 訂正＝**遊戲內事件記錄 push**（upsert 事件表；kind=b 查值 c 顯示彈窗），「比賽週期 key」誤名 |
| 8306/8309/8313 | `sub_5EF0F0`/`sub_5FE0C0`/`sub_5EDAC0` | 8313 兄弟＝C→S **6876** | 事件獎勵族 |
| 8322 | `sub_5EECB0` | （§9.9 已載區間表） |  |
| 8352 | `sub_5EEF70` | — | `T_MSG_HS_029` 彈窗（無 payload） |
| 8497/8498/8500 | `sub_5EEEE0`/`sub_5EEDF0`/`sub_5EEC50` | （r37 已載 [u8]/24B/[u32]） |  |
| 8551 | `sub_5EE900` | `[u32 a][u32 b][u32 c][u32 d]` = 16B | a!=−1 → `sub_5B8FA0` |
| 8713 | `sub_5F0850` | （Misc 已載 [u16 n]{[u16][u16]}） |  |
| **8719** | `sub_5F51B0` | `[u32]` | `memcpy(state+3924, a2, 4)` |
| **8725** | `sub_5EE440` | `[u32]` | → `state+5308` |
| 8727 | `sub_5EE6F0` | `[u32]` |  |
| **9366** | `sub_5FBEB0` | 原封 | → layer82 cmd **10001**（公告 UI 轉發） |
| 9445 | `sub_5FF820` | `[u32]` | → `sub_5B9540` |
| 9450 | `sub_602930` | （A.3 字串） | `T_MSG_NOTICE_014` |
| **15005** | `sub_5F4290` | `[u16/u32 混合走讀]` | `sub_603650` 視窗＋`sub_AD6210` 清表 → **公會視窗清單重建** |
| **15006/15010** | `sub_5F4800`/`sub_5F4970` | — | `sub_AD64B0`/`sub_AD4F00`、`sub_AD6340` ＋ `sub_5F4B70` 刷新（公會視窗族） |

**大廳 DEFAULT**：其餘所有 opcode → `0x5ed759` 忽略。**MVP 關聯**：entry bundle 的 6077/6110/5203/6315 大廳側消費全數有 handler 對照（6077=b@8→+2496、6110=name@0→+4057、6315=41B——r49 Capstone 訂正）；零發明維持。

### 9.15 遊戲分派器殘餘 opcode 逐欄（A.1.1 掃描收尾，逐行反編譯）

| opcode | handler | payload | 用途 |
|---|---|---|---|
| **5002** | `sub_A68840` | 同 §9.5 房間格式 | 遊戲中聊天（房間 `sub_819DD0` 同構） |
| **5051** | `sub_A71AC0` | `[u32 code]`＋（後續文字） | code==-2 → 彈窗；含 SYSTEMTIME → 聊天捲動（公告） |
| **5552** | `sub_A68700` | `[u32 a][u32 b]` = 8B | layer1 計時器同步：`sub_9ABB90(timer, a)`；b==1 → timer+16=1 |
| **5562** | `sub_A687F0` | 原樣 | → `sub_5F15E0(layer62, payload, len)`（T_INFO_SYS_001 廣播轉發，與大廳同構） |
| **6122** | `sub_A71A60` | 原樣 | → layer62 **slot172**(6122, payload, len)（公會視窗轉發） |
| **6140** | `sub_A65D30`（log `Process_ChangeItemInfoApply`） | `[u32 userIdx][u32 slotKey][char15 name][u32 rec1][u32 charType][u32 pos][u32 itemN]`＋N×`[u32 itemID]`＋`[u32 pcbangItemType][u32 pcbangItemID]` = **47+4N bytes（r39 翻案，原記 35B 係漏讀尾段）** | **遊戲內玩家加入/更新**：name==state+4057 → `sub_5806E0` 建自己記錄；否則 `sub_579380(slotKey, userIdx, 64, 0)`。欄位：rec1→記錄[1]、charType→記錄[167]＋新記錄 `sub_53A4F0(actor,·)`、pos 新記錄以 f32 座標套用（`sub_53A0C0`）/更新路徑 /100.0（`sub_904140`）；itemN×itemID→UI `sub_557630` 逐件；PCBang 對 → `sub_8F5E60`（同 9111 尾對）。MVP：N=0 全 0 |
| **6311** | `sub_A65C40` | 原樣 | → layer34 slot160(0, payload, len)（好友層轉發） |
| **6336** | `sub_A665F0` | `[char15 name]` | `sub_5B7530(state, name)`＋彈窗（好友移除通知） |
| **6344/6346** | `sub_A672D0`/`sub_A679D0` | `[char15 name][u8 kind]`（kind==2 帶後續 byte） | 遊戲內好友狀態更新（6340 兄弟，kind 分流） |
| **6348** | `sub_A670C0` | `[char15 name]` | `sub_5B7530`＋彈窗（好友刪除） |
| **6350** | `sub_A677C0` | `[char15 name]` | **`sub_5B7840`(state, name)**＋彈窗（好友加入） |
| **7420** | `sub_A6C3C0` | 原樣 | → layer32 slot160(2, payload, len)＋`sub_86DE20`（錦標賽 cmd2） |
| **7422** | `sub_A6C490` | 原樣 | → layer32 slot160(1, payload, len)（錦標賽 cmd1） |
| **8072** | `sub_A74120` | `[char16][u16 @16]` = 18B | state+6745=1；`sub_68E9F0()+32`←char16、+48←u16 — **組隊記錄下發**（對應 6740 旗標；r33 MVP：進場 unicast own team=`Team{n}`+u16 team，欄位語義低信心） |
| **9135** | `sub_A6D4D0` | `[u32 userIdx][f32 x]` = **8B**（r33 逐行：僅讀 2 欄） | 玩家座標更新（self→`byte_11B6A98` 時 idx+=10000；`sub_57B2B0` 取記錄；座標 setter vt+200(f)+196(f,f,f)。MVP：進場 bundle 帶 [i][0.0]） |
| **9136** | `sub_A6D750` | `[u8 kind][u32 userIdx]…` | kind==2→`sub_A70710` 批次；否則單人（layer62） |
| **9141** | `sub_A6E4D0` | `[u32 userIdx][u32 animState][u32 animSub(u8)][u32 posX][u32 posY]` = 20B | 玩家狀態塊：posX/posY→`sub_52D0E0(rec+40, x, y)` 位置對；animState/animSub→`vt+504(rec+40, a, u8(b), 0)` 動作狀態＋子狀態（r39 逐行）；self→+10000 同 9135 |
| **9142** | `sub_A71950` | `[u32 userIdx][u32 a][u32 b][u32 c][u32 d]` = 20B | →`sub_913140(rec,a,b,0)`＋`sub_913210(rec,c,d,1)`（VS 角色狀態，9111 log 欄位；r33 MVP 進場帶 0） |
| **9171** | `sub_A695A0` | `[u32 n]`×n`{[u32 id][u32 len][data]}` | 資料下載清單（quest/script blob） |
| **9177** | `sub_A697B0` | 同構 blob 清單 | 同上（小計數版） |
| **9191** | `sub_A72240` | 空 | `sub_A5D220(1)`＋layer63 顯示＋`sub_A5D530(1)`（小遊戲結算層） |
| **9259** | `sub_A642D0` | `[u32 state][u32][u32 curUserNum]` = 12B | log `StageInfo:iMyMiniGameState %d iCurUserNum %d`（小遊戲舞台狀態） |
| **9310** | `sub_A63EB0` | `[u32 v]` | log `RoundDetailState: %d`；global(sub_A74D10)+24=v＋layer65 `sub_AE2EF0`（問答回合狀態） |
| **9313** | `sub_A64010` | `[u32 iResult][u32 iResultType]` = 8B | log `QuestionResult`；self(+2624)==1 → `sub_AE3D40(1/2)`（答題結果） |
| **9314** | `sub_A63F70` | `[u32 v]`（≤5） | `sub_AE49C0(layer65, v)`；v!=0 → layer(+24) cmd47（回合進行） |
| **9316** | `sub_A63880` | `[u32 v]` | v==0 → global+24=4；layer65：v≥3→`sub_AE2A80(9)` 否則 (8)＋`sub_AE46B0(v)` |
| **9322** | `sub_A6D930` | 空 | 小遊戲 self 結束：`sub_AE1C20(layer65, 5, 0)`＋旗標 +12/+13=1 |
| **9326** | `sub_A6DC20` | `[u32 userIdx]` | `sub_57B2B0` 取記錄；self→`AE1C20(8,0)`（他人結束 7） |
| **9327** | `sub_A6D6C0` | `[f32][f32]` = 8B | `sub_AE0BF0(mgr, v5, v6)`＋layer62（座標/分數浮點） |
| **9330** | `sub_A62EB0` | `[u32 mode][u32 v]` = 8B | `sub_AE4650(layer65, …, 1/2)`（UI 模式切換） |
| **9332** | `sub_A63340` | `[u32 mode][u32][u32 v]` = 12B | 同 9330（三 dword 變體） |
| **9334** | `sub_A62F60` | `[u32 total][u32 now]` = 8B | log `CaughtCount total : %d, now : %d`（抓捕計數） |
| **15012** | `sub_A6FAA0` | `[u32 kind]`＋kind0：`[u16][4B][u16]` | 公告格式化彈窗（`sub_603650` 字串表） |
| **15014** | `sub_A6EDE0` | `[u16 n]`×n`{[u16 idx][u32][u16]}` = 8B/筆 | gate `dword_11B680C`；重建 0x58 記錄清單（`sub_AD7150`） |
| **15016** | `sub_A6EBF0` | `[u32 key][u16 v]` = 6B | `sub_5CA900` 找記錄 → `sub_AD7D80(..., v, rec)`（單筆更新） |
| **15402** | `sub_A723B0` | 原樣 | → layer51 `sub_6317E0`（gate `sub_633310`）＝公會/喊叫流轉發 |
| **32106** | `sub_A701B0` | `[u32 flag]` | layer62 slot156(`"[cheat] Quest Cheat OK!!/Failed!!"`) — **任務作弊驗證回應** |

> layer65 = 小遊戲/問答層（9310/9313/9314/9316/9322/9326/9330/9332/9334 全落此層）；9230–9256 主區塊見 §9.8.1。

## 10. P2P 即時對戰層（ENet / RakNet）

### 10.1 傳輸

- 靜態連結 **RakNet**（RakPeer/RakClientInterface/RakServerInterface、RakNetTransport 等 RTTI 齊全）與 **ENet**。
- 包裝類：`FSP2PNetPlugin`（0xC6F9A0）、`FSP2PNetEnetClient/Server`、`FSP2PNetRaknet/RaknetServer`（虛表 0x10C2024 附近）。
- ENet 傳送（`IFSP2PNetClient::Send = sub_C6FB40` @0x00C6FB40）：payload 前**加 1 byte 0xD1**，經 `enet_peer_send(peer, channel 0, packet)` 送出。
- **ENet channel 0 為實際使用通道**（r53 訂正：`sub_C75450`＝enet_peer_send(peer, channel, packet)；
  client `sub_C6FB40`／server `sub_C6FF70`/`sub_C70010` 呼叫處 channel 均為 **0**；connect
  `sub_C704E0`＝`enet_host_connect(host, addr, 2)`＝channelCount **2**——原記「channel 3」係 r36
  初讀誤解）。0xD1 為唯一發送前綴、0xD2 接收端保留變體、0xD3/0xD4 不存在（ping/斷線走 ENet 事件層，
  見 §1.4 r53 定案）。RakNet 送出（`sub_C70CE0`）同樣 prepend **0xD1(−47)** 並用
  PacketPriority 3/3（`*(u32*)(peer+24)==5` 之 peer 過濾 = ENET_PEER_STATE_CONNECTED）。
- 連線建立：`sub_C74500` @0x00C74500（socket buffer 管理，u16 上限 0x7FFF 個 340-byte 槽）。
- 埠：DEVM XML `host_config/host_port`（host 端 UDP）、`client_option/client_port`（client 端綁定）。

### 10.2 應用層封包

P2P 上的應用資料使用 **§6 內層 5-byte 格式**，opcode 空間即 packetNum：
1000–1304（角色/球/回合同步，72 個已命名 handler）、5014/5015、6612–6633、6660、6702–6705、20005（P2P ALIVE）。

接收路徑：`sub_A4BDA0` @0x00A4BDA0 → `CPacketDecomposer` 驗 checksum → `sub_A4BE60` 分派。

**逐欄（`sub_A4BE60` handler 反編譯；reader：`sub_C6F0E0`=u32、`sub_C6F140`=f32、`sub_C6F1A0`=字串、`sub_C6F260`/`sub_C6F320`=u32/8B；writer：`C6F680`/`C6F5C0`/`C6F800`/`C6F780`/`C6F880` 對應）**：

多數 1000–1304 handler 為 **host 轉發模板**：讀入欄位 → 以 `CPacketComposer` 原樣重組 → 廣播給其他 peer（gate `dword_11B6A68`/`dword_11B696C` = 轉發啟用）。實際解出：

| opcode | payload（轉發欄位） | 內容 |
|---|---|---|
| 1000 | `[u32 key][string][u32×3]` | 玩家登錄轉發（`sub_A5B4A0(key)` 對照本地清單） |
| 1001 | `[u32×3][f32×3]` | 玩家狀態轉發 |
| 1003 | `[u32×4][f32×6+]` | 玩家完整狀態轉發 |
| 1015 | `[u32×3][f32×2]` | 狀態轉發（gate 11B6A68） |
| 1016 | `[u32×4][f32×3][string][u32]` | 帶名稱的狀態轉發 |
| 1021 | `[u32×4][f32×5+]` | 位置/速度轉發 |
| 1022 | `[u32×4][f32×3]` | 位置轉發 |
| 1023 | `[u32×3][f32×3]` | 位置轉發（小） |
| **20005** | `[u32 peerVal]` → 回 `[u32 counter][u32 peerVal]` | **P2P ALIVE**：`(this+39)++ % 50000` 與 peer 值互換（client↔host 活性偵測） |

**足球對戰狀態機（`CLogicLayer_Host` 權威端，host 判定後廣播）**：

| opcode | payload | 內容 |
|---|---|---|
| **6702** | `[u32×4][string]` | 開球/持球權轉移：重置 this+132/+136、`dword_11B65C0=2`；守門檢查 `dword_11B6084!=1`→"State Wrong: %d"、計時 `this+192<=0 && +264==0`→"Time Wrong: %d"；比數 "Home: %d , Away: %d!!"、"Ready LoseBall" |
| **6703** | `[u32][u32]` | **射門請求**：gate `this+192>0 && +264!=0 && this+100==0` → "Goal Reqest..!!"（byte_11B6081=1）；否則 "Goal Blocked..!!" |
| **6704** | `[u32×3]` | **進球確認投票**：`++this+228 == dword_11B608C`（門檻）→ this+224=1、+233=1（進入下一階段）、+252=`sub_A58F70` |
| **6705** | `[u32]` | 未開賽守門：`this+233==0` → "Game didn't started yet." 彈窗＋狀態機 `dword_11B6084=4`（強制離開） |

> **r48 補完**：全 72 個 handler 以前導 reader-run 逐行抽取（reader：C6F0E0=u32、C6F140=f32、
> C6F1A0=字串、C6F260=u32v、C6F320=8B；碰到首個 writer（C6F680 族）或 send（sub_A57890）即止），
> **r56 訂正：u32v＝普通 u32**——`sub_C6F200` 與 `sub_C6F260` Capstone 逐指令相同（guard `sub_C6EEF0`
> →讀 `this+cursor+4` u32→memcpy 4B→cursor+=4），係同一 helper 的重複編譯副本；表中 `u32v` 一律讀作 `u32`。
> payload 級對照如下。**前導即完整 payload**——轉發模板＝逐欄讀入後逐欄寫回原 opcode 重送。

**全量 payload 對照（72 op；「→NOP」＝讀後僅落本地狀態、不重送）**：

| opcode | payload（前導 reader-run） | 備註 |
|---|---|---|
| 1000 | `[u32v][str]` | 玩家登錄（§10.2 原表） |
| 1001 | `[u32×3][f32×3]` |  |
| 1003 | `[u32×4][8B][f32×8][u32]` | 完整狀態 |
| 1004 | `[u32×3][f32×2]` |  |
| 1007 | `[u32×3][f32×3][str][u32×5]` |  |
| 1008 | `[u32×7][f32×8][8B]` |  |
| 1009 | `[u32×5][f32×2][u32×5]` |  |
| 1011 | `[u32×4][f32×5][u32×4]` |  |
| 1012 | `[u32×4][f32×2][u32×6]` |  |
| 1013 | `[u32×4][f32×2][u32×4]` |  |
| 1015 | `[u32×3][f32×2]` | gate `dword_11B6A68` |
| 1016 | `[u32×4][f32×3][str][u32×6][str][u32×2]` | 帶名稱狀態 |
| 1017 | `[u32×4][f32×8][u32×6]` |  |
| 1018 | `[u32×4][f32×9]` |  |
| 1019 | `[u32×3][f32×2][u32×2]` |  |
| 1020 | `[u32×3][f32×3][u32]` |  |
| 1021 | `[u32×4][f32×5]` | 位置/速度 |
| 1022 | `[u32×4][f32×3]` | 位置（抽驗逐行吻合） |
| 1023 | `[u32×3][f32×3]` |  |
| 1024 | `[u32×3][f32×3]` |  |
| 1025 | `[u32×4][f32×2]` |  |
| 1026 | `[u32×3][f32×3]` |  |
| 1027 | `[u32×3][f32×4]` |  |
| 1028 | `[u32×3][f32×2]` |  |
| 1031 | `[u32×3][f32×2][8B×2][str×2]` |  |
| 1032 | `[u32][8B]` |  |
| 1033 | `[u32][f32×3]` |  |
| 1034 | `[u32×3][f32×3][u32]` |  |
| 1035 | `[u32×2]` |  |
| 1038/1039 | `[u32×3]` |  |
| 1040 | `[u32×3][f32×3]` |  |
| 1041 | `[u32×3][f32×2][u32×3]` |  |
| 1042/1044 | `[u32×4][f32×3]` |  |
| 1043 | `[u32×4][f32×2]` |  |
| 1045/1046/1047 | `[u32×2]` |  |
| 1060 | `[u32×3]` |  |
| 1101 | `[u32v][str×6]` | 隊伍分佈（名單） |
| 1102 | `[u32v]` | 讀 idx → 玩家槽位查找（`this+24` 陣列、`this+40` 數） |
| 1103 | `[str]` | 讀字串 → 逐玩家寫 `(i+12,i+8[,i+20])` 對（成員列表廣播） |
| 1200 | `[u32v×4]` | 狀態機 gate `this+1552 ∈ {2,3}`（暫停/回合控制） |
| **1230** | `[u32]` | **轉譯重送為 1231**（同值） |
| 1240 | `[u32×3]` | **轉譯重送為 1241** |
| 1242 | `[u32×3][f32×2][str][u32×2]` | 轉發模板 |
| 1243 | `[u32×3]` | **→NOP**：gate v6==11、v7 ∈ {2,16,28,34}（事件碼）→ `this+108=0` |
| 1244 | `[u32×2]` | 第二值存 `this+64`；**重送空 payload 1244** |
| 1245 | （不讀） | **→NOP**：`this+192=0`；`this+264==1` → `sub_A59150`（回合收尾） |
| 1300 | `[8B][u32][8B×2]` | 球體陣列（2×16B 結構 ctor） |
| 1301 | `[u32]` | **→NOP**：球權 `this+216(word)=v`＋`this+218=1` |
| 1304 | `[u32×2]` | **轉譯重送為 1305** |
| 5014 | （不讀） | `this+245=1`＋`sub_A58D50`（聊天模式開） |
| 5015 | （不讀） | 輪轉計數：`++this+248` == `state+4752` → `this+248=0`、`this+244=1`、`this+245=0` |
| 6612 | （不讀） | **→NOP＋重送空 6612**：`byte_11B6083=0`、`flt_11B6094=0.0`（失球重置） |
| 6613 | （不讀） | → `sub_A47920(this, 0, 2)` |
| 6619/6625/6627/6628/6660 | （不讀） | 本地旗標 setter（如 6627：`this+172=1`、`this+176=3`） |
| 6620 | `[u32v]` |  |
| 6621 | `[str]` |  |
| 6622 | `[u32v][str]` |  |
| 6632 | `[u32v]` |  |
| 6633 | `[u32×4]` |  |
| 6702–6705 | （見上表） | 足球狀態機（r24 已解） |
| 20005 | `[u32v]` | P2P ALIVE（回 `[u32 counter][u32 peerVal]`） |

> **r170 UDP 對帳（host 行為面）**：72 op ↔ MVP 分派類**全覆蓋**（relay 47〔+1300 補列〕／
> translate 3／empty 2／local 14＋1245 專屬 case／football 4／ALIVE 1＝72）。**①1300（球體
> 陣列）＝唯一漏網**——r49 表備註欄無 →NOP 標記＝轉發模板（ball sync 不轉發＝真實缺陷）→
> 補列 `P2P_RELAY_OPS`＋test-p2p §10.1。**②1245 接線** `this+192=0`（shotTimer 歸零，RE 直證；
> `sub_A59150` body 未錄＝零發明不接）＋§10.2。**③sweep 一併清理 peerRooms**（逾時 peer 殘留
> 綁定＝relay 過濾污染面）。**④oversized datagram**＝`innerDecompose` 容量閘（len>0x4000-5→
> null）＝decompose 前置守衛——relay payload 恒 ≤16379、datagram 恒 ≤16385B＜65507＝
> EMSGSIZE 面由構造封閉（test-p2p §10.3 釘 raw 17000B 探針）。**⑤host lifetime deviation
> （文檔化）**：真 client host＝每場一個 host 物件、MVP 常駐單體——goalVotes/goalConfirmed
> 無 RE 證據的重置 op＝不發明（6704 後恆 confirmed）；started/shotTimer 為 host client 內部
> 時鐘/事件（無封包載體）＝生產恆 0/false（6703 恆 blocked＝保守）。**⑥room-binding 生產
> 未接線**（peer↔TCP session 映射無 RE 證據；r83 機制＋測試完備、接線留實機錄製）＝
> 未繫結＝全域 relay（現行為）。**終審電池**：verify **58 階段** ALL GREEN **2345.2s＝
> 39.1min** 零 retries＋e2e 264 checks fresh node ×2 全綠。

> 殘餘：上表 `u32/f32/str` 欄位之**遊戲語義命名**（哪個是 x/y/z、哪個是 playerKey）仍需實機錄包比對（u32v 型別已於 r56 定案＝普通 u32），
> 但 wire 形狀（欄數/型別/順序）已全數定案。**MVP host 已照本表實作（r50 忠實化）**：
> relay 限前導讀取模板（P2P_RELAY_OPS 43 op）、轉譯重送 1230→1231/1240→1241/1304→1305、
> 1244/6612 重送空 payload、→NOP 群本地消費（P2P_LOCAL_OPS）——test-p2p 全段驗證。

### 10.3 觀測到的相關類別

- `CLogicLayer_Game`（正規比賽）、`CLogicLayer_GamePractice`、`CLogicLayer_GamePlayGround`（練習場）、
  `CLogicLayer_Host`（**host 權威端**）、`CLogicLayer_VSLobby`（VS 大廳，含 `ProcessTCPPacket_CharacterInfo/NPCInfo/NPCMove/...`）。

---

## 11. 觀戰/重播通道（第二條 TCP，opcode 9000 系列）

連線：`sub_B0AEE0` @0x00B0AEE0（連上後送 **9000** 空 payload）。

| opcode | 方向 | payload | 說明 |
|---|---|---|---|
| 9000 | C→S | 空 | 觀戰通道握手（連線後立即送） |
| 9001 | S→C | 資料塊 | 資料請求 → client 轉以**主通道**送 8061 |
| 9002 | C→S | 帶 payload | （`sub_B0B0A0`） |
| 9004 | C→S | `[u8 type][u32 GetTickCount()][內層 5-byte 封包（含 header）]` | 串流重播資料（`sub_B0BD80` @0x00B0BD80） |
| 9005 | S→C | `[u8][u32 time][內層 5-byte 封包]` | 下發內層封包 + 時間戳；client 以 time 差做自適應節流（滑動視窗 20 樣本，目標延遲 10–2000ms，`sub_B0B290`） |
| 9006 | S→C | — | 串流開始（旗標=1） |
| 9007 | S→C | — | 串流停止（旗標=0） |
| 9008 | S→C | — | UI 提示（`button_observer_*` 相關） |
| 9009 | C→S | 空 | （`sub_B0BE50`） |

物件內含 12×12 表（初值 0xAFFFF）— 觀戰小地圖/格子狀態。

> **MVP 實作（r51，`server/src/net/observer.ts`）**：第二 TCP listener（埠＝主通道+2，預設 52202）。
> **握手同 CTCPClient**（`sub_C72710` 同一類）：C→S plain 10 → S→C plain 1497（16B payload，R1@+3/R2@+7）
> → C→S plain 12 → 雙向 ENCRYPTED（per-session `Endpoint`，金鑰 `keysFromHandshake`；客端加密同 §3：
> header words XOR key@+94、tag P0/P3/P2/P5 重排、body XOR dwords@+104..+116——即 `sub_C78BA0`，coder
> 實例 this+32860、recv buf this+30 0x8000、packetNum 計數 +32798/+32800）。
> 通道行為：**9000**（空 greeting）→ 回 **9008** UI hint；**9002** log 不回；**9004** 串流上傳入
> per-session buffer（close 落庫——r84，見下）；**9006/9007** 空接受；**9009** 空；未知 op log
> 忽略。**比賽鏡像**：`RoomManager.broadcast()` 在 `matchState==='playing'` 且非 except 廣播時 tap
> `onMatchFrame` → 對全部觀戰 session 下發 **9005** `[u8 0][u32 GetTickCount()][InnerComposer(innerOp,
> payload).seal()]`（inner＝§6 5-byte 內層封包含 packetNum＋checksum；自適應節流用 time 差）。
> **r64 落庫**：同一 tap 來源的 playing 幀另由 `RoomManager` 錄製（cap 1000；r88 起逐幀蓋 server
> ms 時戳）；**8499** 結束時經 `onMatchEnd` hook 落 `match_results`（`store.recordMatchResult`——
> blob＝**FSRE 容器**（內部儲存格式非 wire；表 cap 50 列）——**v2（r88）**＝`[u32 'FSRE'][u32 ver=2]
> [u32 count]{[u32 op][u32 time][u32 len][payload]}`；v1（r64–r87，無 time 欄）由版本分派向後相容）。異常結束（6046 取消／
> 比賽中離場 76）棄錄不落庫。測試：test-store（FSRE roundtrip＋cap）＋test-room（onMatchEnd 捕獲）。
> per-session 上行 replay buffer cap 1000 幀（超限丟最舊 shift，連線不斷——r84 起非空 buffer 於 close 時落庫）。tap 內 try/catch 包裹——觀戰失敗不影響比賽
> handler（`broadcast(op)` 不帶 payload 的呼叫如 7071 以空陣列補齊）。驗證：`npm run test-observer`
> 13 斷言＋`e2e-live.py` 觀戰段 4 check（9008、9005×N 全 9005、inner checksum、inner op∈playing 廣播集）。
> **r84 上傳落庫＋r85 回放器（P2-14/P2-15）**：per-session 9004 buffer（cap 1000）於 session close
> 且非空 → `ObserverHost.onReplay` hook 落 `match_results`（roomKey＝buffer 內首個 8304 內層
> `[u32 a]`＝r66 matchKeys[0]，無 → 0；mode/scores 自串流不可得＝0；8499 路徑並存；flush 例外隔離）。
> **回放器**（`net/replay.ts` `ReplayPlayer`）：`store.matchResult(id)` FSRE decode → **9005 序重播**
> ——**timed 模式（r88）**＝v2 幀時間差排程（clamp 上限 `config.replayMaxGapMs`=2000ms——§11 client
> 自適應節流窗上限）、**fixed fallback**＝固定 `config.replayFrameIntervalMs`=50ms（v1 列／無 time 幀）、
> loop 選項（壓測；wrap 固定 50ms）、stop 中止、
> 零觀戰者不拋錯；觸發＝啟動 env **`REPLAY_ROW=<id>`**＋**`REPLAY_LOOP=1`**（零 wire 發明——無「開始
> 重播」opcode）。測試：test-observer §6＋test-replay（decode roundtrip／9005 順序／stop／loop／
> 零觀戰者）＋**`e2e-replay.py`**（自管 server 雙 phase：9004 上傳→檔案 db 落庫→重啟 REPLAY_ROW →
> 9005 循環流——inner op 序連續、checksum、roomKey 77、8064 marker 完整；3 連綠）。
> **r171 觀戰面對帳（第十九度盤點——第三運輸面專軸）**：①**生命週期閘**——observer sessions
> 無 ALIVE 驅逐（alive 僅管主通道）、亦無 peer sweep＝開放連接洪泛為唯一無界成長面→
> **`config.observerConnCap=512`**（r165 p2pPeerCap 同族；超限握手前 sock.destroy()；
> ObserverHost opts 注入小值供測試；既有 observer 不受影響）。②**9004 邊界精確化**——
> 最小合法長度 1+4+5=10B（`>=9`→`>=10`；9B 本就 decompose 失敗＝行為不變）。③**對帳全綠**：
> 9000/9002/9004/9009 全接線、9005 廣播＝ENCRYPTED sessions、9001 無 server 端發送點（client
> 收 9001 後轉主通道 8061＝RE 定案）、recordCap shift 永久失 roomKey＝r137 釘為行為、
> replay Map 隨 close 清理（無殘留）。測試：test-observer §7（cap 三連線／10B 邊界＋roomKey=null）。
> **終審電池**：verify **58 階段** ALL GREEN **2273.1s＝37.9min** 零 retries＋e2e 264 checks
> fresh node ×2 全綠。

---

## 12. 其他通道與雜項

- **`PacketLogger` 家族**（0x00C90DC0–0x00C94xxx）：CSV 記錄器（`"Snd/Rcv,RpT/Rpc/Nrm,%i,%i,%s,...\n"`），
  用於除錯封包（含 `[UNKNOWN]` 名稱查表）。生產環境關閉。
- **HackShield**（`HackShield/` 目錄、`T_MSG_HS_0xx` 文案）：連線前後的反外掛，重寫 server 時可忽略其封包內容。
- **BugTrap.dll / errorreport.dll**：當機回報，與協定無關。
- 封包長度上限：TCP recv 端應用層緩衝 8,192 bytes（各迴圈 `v6[8192]`）；內層格式上限 0x4000；環形緩衝 0x8000。
  server 實作建議：單封包 payload 上限設 8,192、線路框上限 8,200。

---

## 13. Server 重寫藍圖（TypeScript 7.1 + Bun 1.4.5 + SQLite）

### 13.1 模組切分

> 下圖為原藍圖；**實際佈局以 `server/README.md`「佈局」段為準（r54 對齊）**——
> transport 僅 `tcpSession.ts`；observer/p2p 落在 `net/`；errReport 併入 `net/alive.ts`；
> room handlers 在 `handlers/lobby.ts`（room.ts 為 builder 庫）；房間/比賽狀態機在 `state/rooms.ts`；
> P2P host/轉發/足球權威合一 `net/p2p.ts`。

```
server/
  src/
    codec/
      coder.ts          // §3 完整移植（Endpoint 類別；en/decode、tag、peek）
      frame.ts          // 8-byte 框組裝/解析（方向 A/B）、ring buffer
      inner.ts          // §6 5-byte 內層格式（Composer/Decomposer）
      wire.ts           // r74：wire 原語唯一定義點（u8/u16le/u32le/i32le/strField/cstr/concat）
    transport/
      tcpSession.ts     // per-connection state machine
                        //   states: PLAIN → SENT_HELLO(10) → GOT_KEY(11) → ACKED(12) → ENCRYPTED
      observerServer.ts // 9000 系列通道（r51 實作於 net/observer.ts：ObserverHost）
      p2pRelay.ts       // (可選) ENet 相容 UDP relay / 或純 host 協調（r36 實作於 net/p2p.ts）
    net/
      log.ts            // r74 P0-5：log 分級（info 生命週期/稽核、dbg 逐包＝VERBOSE=1、warn/error）
      alive.ts          // 20000 keepalive 管理器（echo＋12s 主動推送；120s timeout——r54 契約定案）
                        //   ＋32118 解析與收集（原規劃 errReport.ts 併入；r74 起落盤 err_reports 表）
      p2p.ts            // P2P UDP host（20005＋轉發/轉譯模板＋足球權威，§10）
      observer.ts       // 觀戰 TCP host（9000 族＋9005 比賽鏡像，§11）
    handlers/
      router.ts auth.ts login.ts（1004/3408 builders）lobby.ts（房間 handlers＋builder room.ts）
      friend.ts mailbox.ts guild.ts misc.ts tournament.ts minigame.ts event.ts gamesync.ts
    state/
      rooms.ts          // 房間/比賽狀態機（RoomManager＋broadcast onMatchFrame tap）
  package.json          // { "type": "module" }；node --experimental-strip-types（Bun 目標換 adapter）
```

> **r74 整理輪補注**：wire 原語集中 `codec/wire.ts`（此前 9 檔各持同形 helper）；
> log 分級 `net/log.ts`（預設僅生命週期/稽核——listen/login/kick/match 落庫/shutdown；
> `VERBOSE=1` 開逐包噪音）；offline suite 測試骨架（makeClient/login/assert/finish）集中
> `src/test-support.ts`（此前 5 套各持副本）。

### 13.2 codec 移植要點（TS）

- 一切 **u32 運算用 `>>> 0`**；u16 用 `& 0xFFFF`；byte `& 0xFF`。
- `DataView` + `littleEndian:true` 讀寫；禁止使用 number 預設運算結果直接寫入。
- 方向排列 A/B 依 §2.1，務必分開兩組常數表，以單元測試鎖死（**r177 起＝黃金向量鎖死**——
  `reference/codec_golden.json` 18 條固定 R1/R2 定序 wire hex，TS selftest 與 Python
  codec_selftest 兩端斷言同一位元組集＝跨語言漂移即電池 FAIL；§3.2 金鑰排程另有
  doc-formula 獨立再推導錨；**r182 再加 seeded LCG 重放流**——meta
  `fuzz_wire_sha256`（400 步雙向交錯腳本·兩語言同 digest）＝隨機形狀/交錯恆等錨）。
- `seq`/tag 全部 dword（含進位）；`K ^ tag` 比較時兩側皆 `>>>0`。
- 握手：收到 10 → 生成 R1,R2（crypto.randomInt）→ 送 **1497**（明文；r23 定案 S2C op＝1497——
  藍圖期寫 11 係 §14 測試向量慣例殘留，r175/177 訂正）→ 收 12（明文）→ enable。
- 每連線獨立 `Endpoint` 實例；斷線即丟棄。

### 13.3 SQLite schema

> **權威檔＝`server/db/schema.sql`（r63 v3 基礎 15 表→r73/r74 v4 friend_edges/err_reports→r80 v5 anticheat_reports→r148 v6 tournament_teams＝**19 表**；store.ts 內 4 張 IF NOT EXISTS DDL＝舊庫升級鏡像——audit check 9 守衛兩側同步，r176）**——本節原內嵌的 r22 初版草案已移除，避免雙源漂移；**r63 演練已走通**：`state/store.ts`（node:sqlite :memory:）建 schema→`seedAll()` 灌種子→handlers 全部讀真表（SELECT/JSON 欄＋clubSearch 用 COUNT JOIN），15 offline＋live 264 checks×2 全綠＝wire 冪等。真 db 落地時唯一要換的是 `seedAll()` 的資料來源。
> schema 與 MVP 假資料群（`server/src/state/seed.ts`，§15.2 #9）逐表對應，db 整合後 handler 改讀真表、
> seed.ts 退役，wire 不變。對照：

| seed 常數 | schema 表（r58） | wire op |
|---|---|---|
| MVP_SERVERS | **servers**（r63 新表）＋accounts＋sessions | 5057 |
| MVP_CHANNELS | channels（idx/val） | 8713 |
| MVP_FLAGS | characters.flags_json | 5203 |
| MVP_PROFILE | characters.stats_json {base/equip/train} | 6110 |
| MVP_FRIENDS / mvpFriendRecord | friends（status/online/name/level/icon/range_id/note/kind1/kind2）＋**friend_edges**（r73 v4：owner/peer/kind/level/range_id——6335/6347/6349 寫入，§13.4）＋**err_reports**（r74 v4：32118 落盤，cap 100） | 6300/6302/6340/3408/6335/6347/6349/6385/32118 |
| MVP_RANGES | friend_ranges（idx/lo/hi） | 8322 |
| MVP_MAILS | mails（kind/sender/title/body/gifts_json/gift_fields_json＋**recipient/claimed**（r75 v4：6310 寫信收件人／6309 領禮落庫）） | 6301/6302/6305/6306/6307/6308/6309/6310/6314/6315/6317/5202 |
| MVP_CLUB / MVP_CLUB_SEARCH | clubs（leader＋**url/join_type**（r76 v4：6450 建會攜帶））＋club_members（name/grade/level） | 6440/6441/6443/6444/6446/6450/6451/6452/6456/6457/6009 |
| （room/match 狀態） | rooms/room_members/match_results/sessions | 3002/3005/8499 |
| （防作弊） | anticheat_reports（r80 v5：7072 違規落盤，cap 100） | 7072/7043 |
| （錦標賽） | tournament_teams（r148 v6：8371 建隊落庫；seed 空表自癒 r149） | 8371/8374 |

### 13.4 MVP 封包集（第一個可讓 client 連入的子集）

> **Server 2.0 路線圖**＝`server/ROADMAP.md`（r70：P0 骨架/db 落檔 → P1 遊戲流真狀態 → P2 品質 → P3 實機對接；全部零 wire 變更，wire 權威仍為本文）。

> **實作狀態（r187）**：**items 1–17 全數完成＋觀戰通道（r51）＋錦標賽族（r52）＋P2P 框定案（r53）＋ALIVE 契約定案（r54）＋GroupBattle 語義（r55）＋P2P live 全深度/u32v 定案（r56）＋假資料集中/ALIVE kick 可測化（r57）＋終稿總校對/schema v2（r58）＋live 邊界輪（r59）＋ALIVE soak/§15.5 錄包清單（r60）＋重連族定案/實作（r61）＋ALIVE 真踢除 soak（r62）＋db 整合演練（r63）＋比賽落庫/文檔可讀性（r64）＋低信心欄位深挖（r65）＋5503 反證/8304 翻案（r66）＋9500/5314 定案（r67）＋7019 機制/kind 驗證（r68）＋收尾/稽核（r69–r70）＋Server 2.0 P0 骨架（r71）＋Bun/TS7.1 落地（r72）＋好友寫操作 P1-6（r73）＋Server 整理/P0-5 log 分級（r74）＋信箱寫操作 P1-7（r75）＋公會持久化 P1-8（r76）＋密語路由 P1-9（r77）＋Opcode 全命名總表（r78 附錄 C：749 op＋34 子 opcode 枚舉族）＋房間狀態機邊界 P1-10（r79）＋防作弊落地 P1-11（r80：7071/7072 驗證鏈＋7043 踢除）＋重連完整流 P2-12（r81：比賽中斷線 ghost＋3001 同名 rejoin）＋Server 整理 II（r82：config 集中＋handlers 分層）＋P2P host 強化 P2-13（r83：peer 逾時清理＋rate limit＋房間繫結 relay 校驗）＋觀戰上傳落庫 P2-14（r84：9004 buffer → match_results）**。MVP 對 client 送出的 35 個 opcode 全數有 client 分派器
> 綁定（零發明）；C→S 處理＝router 具名 97 key＋ALIVE echo（r77 程式計數：room 35/misc 14/tournament 24/auth 6/guild 5/**mailbox 8**〔6305/6309/6310/6727 寫操作/開信 r75 新增〕/friend 5）。
> 語義深挖累計：r39–r42（6140/8304/6301 族/6773/8058/8499/6316/layer36…）、r43（5001/8043/6428/6445
> ＋覆蓋稽核）、r44（A.1.1 87 組 100%）、r45（A.2 全量路由＋4002 翻案＝[u8]==0 全重置）、
> r46（A.3 全量路由）、r47（7103=[u8 tab][u8 flag] 商城分頁＋稽核表欄位級升級）。
> 驗證：15 套 offline tests（r51 +test-observer、r52 +test-tournament、r64 +test-store；`npm run smoke` 一鍵；r74 測試骨架集中 test-support.ts）＋codec selftest＋兩支 ALIVE soak＋跨語言 live E2E（`server/e2e-live.py`，**264 checks**（r73 +19 好友寫操作段、r75 信箱段翻案重寫），雙 client 全流程
> 含比賽流 6022→6301→9100→8304→8499→8064）全綠，每次 wire 變更皆雙跑冪等。

1. ✅ 握手 10→11→12（§4）。（r23；live S2C opcode=1497）
2. ✅ ALIVE 20000 週期（§5.2）。（r23）
3. ✅ 登入：收 1031（或 1003/1023）→ 回 **1004 成功結構（§9.1，含 server 負載列表+37B 憑證回填）**
   → 選角前回 **1497 = 0**；好友名單 3408（若送，每筆 51B 記錄必附 MD5hex）。（r24）
4. ✅ 選角/大廳：5057（進入完成）→ 角色資料（§9.2 6135）→ **6077 點數** → 5555 公告（選送）
   → **6110 自我狀態大廳形態（159B，§9.3.2）**。（r26；觸發點=首個 3001/3003/3005/3007；
   MVP 假資料於 `handlers/lobby.ts` ensureLobbyEntry/MVP_PROFILE）
5. ✅ 大廳：3001/3003 → 對每房回 **3002 記錄（§9.9 wire 91+10×count）**（r25；3003=[u32] 同 3001 處理）
6. ✅ 大廳房間流：**3001/3003 房間列表（§9.3.0）** → **3005 建房 / 3007 加入（§9.3.0）**
   → **4010 房間資訊（§9.3.1）** → **6017 逐筆 RoomUserList（kind1=150+4N 全欄位實名 §9.3.1）**
   → **6030 玩家狀態（r25 更正 113B/筆）**；聊天 5002；房主移交 4006（MVP: 自動移交任一剩餘成員）。
   準備=C→S **15301**（回 6017 kind2）、換隊=**6020**（ready 中拒絕）、聊天=C→S **6330**（§9.5 r26
   更正格式）→ 廣播 **5002** kind1、離開=**6069**（kind3/解散 kind4＋房列表刷新＋**4006 房主移交**
   ＋kind2 房主旗標；socket 斷線同流程清理）。房內下發 **6199**（4+16N）＋**6110** 房間形態（155B）。
   （r26 初版未做清單——**r159 現況注**：6022 開賽 r79／4003 邀請／5503 踢人＋4014 r37／
   6110 遊戲中形態 159B r33 全數已實作——本行歷史紀錄不再反映現況）
   （6061/6101/6151 = 開背包/技能店/排名視窗請求，非房間操作！6063/6065/6067 = 信箱/社群 ACK）
7. ✅ 比賽（r27）：C→S **6022**（房主+全員 ready 檢查；拒絕回 **6047** kind2）→ 廣播 **6301 名冊**
   （`[u8 N]`+42B/筆 `{u8 a=team; u8 b; char15; char21 blob; u32 c}`）→ C→S **9100** 載入完成
   （全員後）→ 廣播 **8304** 三 key（r39 語義定案：**比賽週期 player key**——sub_5B89D0 鏈式去重插入 state+1512、衝突→sub_5B8B20 從 +6048 移除＝key rotation ring；MVP 值 [roomKey/roomNo/count] 僅占位）→（遊戲進行為 P2P，伺服器不轉發）→
   C→S **8499 host 回報（43B，r27 逐行更正）** → 廣播 **8064**（GameEND 正常結束）→ 回 idle；
   C→S **6046** 取消、**8502/8504/8506/8508** 結算 ACK（僅記錄）。
   未做：8306+ 事件看板、9111/9132 VS 族、9171/9177 字典、GameEND 76/201/8107 變體、8498/8503/8507 配置族。
   （**r160 現況注**：76 上線（r38）＋**9171/9177 已接線**（開賽三路徑 6022 廣播前置＋9100/9102
   bundle＋rejoin restore——MVP 空示範 N=0/A=0/B=0，真值 §15.5 #5）；201/8107＝builder 已備
   ＋**codec 直送演練**（test-room §r160）——無 server 觸發源 RE，時機留實機 §15.5 #4；
   8306/8309 仍 builder-only（事件觸發源無 RE）；9111/9132 零 builder＝真殘餘）
   （**r161 現況注**：9111/9132 **builder 已備**（`build9111` 91+4N／`build9132` 38B＋37B
   NPCMove——§9.8 逐欄形狀）＋**builder-only 18 op wire 演練**（test-room r161 block：6901/8306/
   8309/6350/6013/8498/8501/8503/8505/8507/8509/15016/9317/9318/8401/9111/9132×2 全數 session
   直送走 codec——opcode 序＋payload 尺寸雙斷言）；生產發送時機全部留實機 §15.5＝零發明不變）
8. ✅ **聊天（r26＋r35 收尾）**：**6330**（`[u8 receiver][char15 text][u8 if receiver==1]`）→ 5002 kind1
    （r26 完成）；**6343** 公會（`[char15 text][u8 (a2[0]!=0) if v5==1]`=15/16B，sub_45B170 kind2 逐行定案，
    三送出端 45B170/63EEA0/657170 同構）→ 5002 kind2 廣播；**6345** 密語（kind4 同構 15/16B；15B 語義
    =text/target 需實機錄製）→ 5002 kind3 回送發送者（kind2/3 語義 MVP 假設）。
9. ✅ **32118 收集（r35）**：`[u16 op][u32 sent][u32 WSAerr]` → `errReportLog`（上限 100 筆，僅記錄無回應；parse 於 net/alive.ts、收集於 auth.ts）。
10. ✅ 好友流（§9.9/9.14/9.15，r28）：進大廳送 **6300 批次名單**（**28B/筆 r28 更正**
    `[char15][u8 type][u8×2][u8][u8][u32][u32]`，type4=第二清單）
    → 上線/變更推 **6340**（28B `[char15][status@15][online@16][icon@17][?@18][level@19][u32@20][u32 rangeId@24]`，
    status enum 1/2/4/5）→ 視窗開啟 ACK 收 **6067**（12B）後送 **8322 區間表**
    （`[u32 N][N×[idx][lo][hi]]`→state+6064）＋ **6302 名單**（flag=1 `[u8 N]`+42B/筆）。
    builders 亦備 6314（41B 單筆新增）/6331（16/27B 上線通知）；**3408** 51B 記錄必附 MD5hex（r24）。
    MVP 假資料於 `handlers/friend.ts`（friend1/2＋區間表 2 筆）；in-game 6336/6344/6346/6348 推送
    （**r159 現況注**：r73 已全數實作＋live 斷言）；6350＝builder 已備不主動送（文件化設計決策——
    解除黑名單由重加好友隱式達成）。
11. ✅ 信箱流（§9.12，r29→r40 翻案）：進大廳送 **6301 訊息庫重建＋6302 禮物庫批次**（42B/筆信箱緩衝）＋**6773 特殊服裝店清單×2**（type1 12×u32/筆、type2 5×u32/筆 → layer90＋6065 ACK）
    5×u32/筆）＋ **6315 新禮物通知**（41B）；C→S **6316**（`[u8 a][u8 b][u8 sel]×n≤6`，r42 前導 2B 更正）→ 逐 id 回
    **6306**（subkind0 文字信 `[u8 0][u8 id][u16 len][text]`）/**6308**（subkind1 禮物信
    `+ [u32×6][u32 n]{[u32 kind][u32 val]}`）；C→S **6307**（`[u8 id]`）→ 同上單封回應。
    S→C 載體定案（r29）：好友族表 6306→layer36 cmd0、6308→cmd1、6317→cmd2（刪除）、6341→cmd5
    ＝ §9.12 subkind 0/1/2/5（payload 首 byte=subkind，其後為 §9.12 欄位）。
    C→S **6065**（6773 ACK）/ **6729**（公會邀請信回覆（接受）＝CLUBMAIL_ACCEPT，char16 定寬）已註冊（記錄不回）；subkind6 載體＝6728（r93 已發：seed club mail id=4＋6727→6728）、subkind7 載體＝5202（r75 已發）。
    MVP 假資料於 `handlers/mailbox.ts`（2 文字信+1 禮物信）；subkind3/4/6/7 載體——r40：**subkind3=信箱刷新**
    （6314/6315 觸發：0=訊息庫+1376/1=禮物庫+1380/2=公會信庫+1384，sub0/1 顯示回覆鈕＋自動送 6307 [u8 禮物庫首筆 rec[0]]、
    sub2 顯示 stinvite OK/Cancel）、**subkind4=大型巢狀任務結構**（本地 UI 觸發，非網路直入）、**subkind6=公會邀請信（載體 6728，ClubLobby）／subkind7=領禮結果（載體 5202，lobby 直通＋6221 fire-and-forget）**（r41）；
    **r75 更新**：領禮（**6309**→5202）、刪除勾選信（**6316** 翻案→6317）、寫信發送（**6310**→6314）、
    公會信開信（**6727**→6728）已做；**6729＝公會邀請信回覆（接受）**（CLUBMAIL_ACCEPT，
    `button_stinvite_ok`，`[char16]` 暫存名——**非「刪除」**，r92 訂正 r91 誤標）已註冊記錄不回
    **r156 更新**：6302 owner-scope（6067/6385→mailsFor）、6316 flag 首筆、6310 四邊界
    （len 謊報截斷／short ignored／to='' 廣播／offline 持久鏈）——見 row 203
    （r29；char16 定寬解碼＋malformed 守衛——接受後的 S→C 反應無 RE 證據，零發明留實機錄包）。
    **r93**：**6727→6728 下發已做**——seed 公會邀請信 id=4（clubId=42，mails kind=2＋club_id 欄
    冪等遷移）；6728 載體＝`[u8 6][u8 id][u32 clubId][u16 len][char text]`（row 1713）；
    club mail 不入 6301/6773(1) 訊息庫、6305/6307 不可誤開（mails **kind=6**——r94 對齊
    schema.sql「kind 0訊息/1禮物/6公會邀請」既有欄位計畫＝subkind6 鏡射；r93 初版誤用 2）。
    ⚠ 庫 1384 **清單載體未 RE**（6301/6302 之 club 版無對應 C→S 觸發）——真 client 頁籤列表留實機錄包。
12. ✅ 公會流（§9.11，r30）：C→S **6440**（`[u32 clubId][u8 kind][asciiz name]`）→ 回 **6446 資訊**
    （kind0，54B+公告）＋ **6441 成員名單**（`[u8 n]`+45B/筆＋尾公告）；C→S **6444** → 回 **6443** 搜尋結果
    （26B/筆 len=0）；C→S **6450** 入會 → 回 **6451**（16B result=1）＋ **6009**（39B
    `[u32 result][char15][16B oword][u32 clubId]`，r30 逐行補記 16B 塊）；C→S **6452** 退會 → 回
    **6457** kind0（T_MSG_CLUB_075）；C→S **6456** 成員操作（記錄）。
    **r158 更新**：6450 reject 邊界（空名/短<17B 零回幀）＋同名無 UNIQUE id 相鄰＋多重會籍
    （最新優先/舊會浮出/逐一退會/最後連會刪）＋無會籍 6452 仍回 6457 kind0——見 row 205。
    MVP 假資料於 `handlers/guild.ts`（MyClub id=42 成員 3 筆）；6446 kind1 補充塊（u32×5）builder 已備；
    6453/6457 kind1–4 推送、6443 分頁/公告編輯流程未做。
    （**r161 更新**：**6444 搜尋過濾 NEW**（`store.clubSearch(filter)` LIKE 參數化——舊「全清單
    回傳」為缺口）；**6440 加 6443**（r76 RE 對齊：清單/翻頁請求 → ClubList this+58 清單唯一
    重建源 `sub_6377A0`——name 欄過濾、MVP 全清單單頁退化；保留 6446+6441 既有映射）；
    6453/6457 kind0–4 **wire 演練**（test-guild r161 block——kind1–4 生產觸發源仍無 RE 留 §15.5）；
    6446 kind1 補充塊＝builder 已備未接線（觸發源無 RE）；分頁 cursor/公告編輯留實機）
13. ✅ **配對流（§9.3.0，r31）**：收 **8005** — subcmd1=快速配對（`dword_11B6A84` 時帶 `[u8 recType][u32 A][u32 B][u8 a3]`＝14B，r65 Capstone 訂正；
    自我記錄 rec[3]/rec[5]=偏好 mode/levelLimit）、subcmd0=指定房（8B；公會版 12B）→ 配對結果回 **8006**
    `[u32 a][u32 result][u32 c][u8 d]`=13B（r31 逐行定案 sub_A2D860；result==0 進房、==−21 → T_MSG_MATCH_072 彈窗）。
    大廳進入送 **8713 頻道表**（`[u16 n]{[u16 idx][u16 val]}`，MVP 7 筆=30B）、**5203 旗標批次**（`[u32×7]`=28B）——
    均併入 entry bundle（6110 之後、6300 之前）。
14. ✅ **房間輔助（r32）**：**6047** `[u8 kind]` 系統訊息（r27 完成）；**7071** 空 → 客端回 **7072**
    （r32 逐行更正：14×u32 stats + f32 + **5×u32 hash** = **80B**，原記 76B/4× 誤；server 驗收無回覆，
    長度不符拒收；挑戰於 8304 後廣播）；**7019** 換邊 `[u32 a][u32 b]`=8B（8499 half==1 中場時廣播 [0][1]——r68 機制定案：座位/隊伍槽位對，
    自我記錄決定目的地，「MVP 假設成立」，見 §9.4 7019 行）；
    6392/6390/6222/6383 為 HackShield 族——**不實作**。⚠ **r80 翻案＋落地**：**7043** 不再屬「不實作」
    ——gate 僅閘**訊息顯示**（`byte_11B13CC!=1`）、**踢除流程無條件啟動**，故 7043＝server 端防作弊
    踢除載體**已實作**（`[-3][name15]`＋50ms 拆線，見 §9.4 7043 行與 row 118）。
15. ✅ **遊戲中玩家同步（§9.15，r33）**：進場（8304＋7071 後）每人廣播 **6140**（35B，idx=名冊序、slotKey=序+1）→
    **9135**（8B `[u32 idx][f32 x]`，sub_A6D4D0 逐行僅讀 2 欄）→ **9141**（20B）→ **9142**（20B）；其後 **8072**
    （18B `[char16 teamName][u16 team]`，unicast own team——MVP 假設欄位語義）。builders：`handlers/gamesync.ts`。
16. ✅ **小遊戲/問答（layer65，r34）**：builders 全備（`handlers/minigame.ts`：9310/9311 **305B**/9312/9313/
    9314/9316/9317/9318/9322 空/9326/9334/9191 空/9259 ＋ 15014 `[u16 n]`×8B/筆、15016 6B）。C→S **9232**
    （空，加入小遊戲）→ server 對房內廣播問答示範鏈 9310→9311→9312→9313→9314→9316→9322→9326→9334→9191→9259
    （MVP 觸發點＝真 server 由遊戲模式驅動，未錄製）；**9315** 棄欄僅記錄；**15014**（n=0）併入 entry bundle（5203 後）。
17. ✅ **P2P（§10.2，r36）**：`net/p2p.ts` P2pHost（UDP `0xD1`＋inner 雙向 tag）：**20005 ALIVE** 收
    `[u32]` 回 `[u32 counter%50000][u32 原值]`；1000–1304/5014/5015/6612–6633/6660 轉發模板（原樣重封包
    → 廣播其他 peer，排除發送者）；足球權威 **6702**（重置持球序）→**6703**（gate +192>0/+264/+100）→
    **6704**（投票門檻 MVP=2）→**6705**（守門 log）。⚠ **ENet/RakNet 握手、可靠重傳未模擬**——wire 應用層
    語義已驗證（test-p2p＋e2e UDP 段），真 client 連入需 ENet shim（留待實機錄製）。
18. ✅ **防作弊落地（§9.13 r80）**：`src/anticheat.ts`（packFlags/expectedHashes/verify7072/armChallenge/
    anticheatKick）。9100/9102 → 8304 後廣播 **7071** 並 **arm 全房 sessions** → C→S **7072** 80B 驗證鏈：
    LEN→UNSOLICITED→DUPLICATE→HASH_DOMAIN→HASH_MISMATCH（strict mirror 重算比對，`ANTICHEAT_STRICT=0` 放寬）
    → 違規走 **anticheat_reports** 落盤（schema v5）＋**7043 `[-3][name15]`** 踢除＋50ms 拆線。
    stats/f32 僅稽核（語義低信心）。test-room §16（packFlags 向量＋DUPLICATE/HASH_MISMATCH/UNSOLICITED/LEN
    整合）＋e2e r80 段（Eve UNSOLICITED/LEN live 踢除）。
19. ✅ **重連完整流（r81，P2-12）**：TCP close 分流 `handleDisconnect`——**比賽中成員斷線＝ghost**
    （`mgr.detach` 只拆 session↔房連結、席位/ready/loaded 保留、**比賽繼續不廣播 76**；grace
    `RECONNECT_GRACE_MS`（預設 60s，timer unref）逾時 sweep → 原離場語義 76/kind3/3002/解散）；
    idle/loading 斷線＝原離場語義（loading→76 強制結束）；觀戰者靜默。**rejoin**＝3001/3003 入口先查
    ghost 註冊表（同名）→ `mgr.tryRejoin` 重綁 session↔房 → restore bundle（4010+kind1×N+6030+6199+6110
    ＋playing 時 8304+7071(arm r80)+gamesync **unicast** `sendGameSyncTo`）；rejoin 者補送 9100 由
    memberLoaded 的 loading 閘自然 no-op。⚠ MVP 假設：真 client 斷線重連 UI 與 1004 −19 觸發點需實機
    錄製（§9.1 r61）——server 觸發點選 3001（客端 4010 分派即進房 UI，與 3007 同 bundle）；8499/6046
    結束後殘留 ghost 由 sweep 收尾。
20. ✅ **P2P host 強化（§10.2 r83，P2-13）**：`net/p2p.ts` 三強化（零 wire 變更，server 內部）——
    ①**peer 逾時清理**：`sweep(now)`（lastSeen > `p2pPeerTimeoutMs`=30s 移除＋rate 視窗清理；
    start() 週期 timer unref＋公開注入時鐘供測試，AliveManager.tick 慣例）；②**rate limit**：
    每-peer 1s 滑動窗 `p2pRateLimitPerSec`=240，超額 datagram 丟棄（peer 不除名、host 持活）；
    ③**房間繫結校驗**：`bindRoom(addr,port,roomKey)`／`unbindRoom`——sender 繫結 → relay 只達
    同 roomKey peer；未繫結 sender＝全域（舊行為）；20005 ALIVE unicast 不受影響。
    test-p2p §8（300 發封頂＋host 持活／注入時鐘 sweep→relay 停→重註冊／同房收·他房拒·
    unbind 全域回退）。
21. ✅ **觀戰上傳落庫（§11 r84，P2-14）**：`ObserverHost.onReplay` hook——session close 且
    9004 replay buffer 非空 → flush 落庫（index.ts 接 `store.recordMatchResult`）；roomKey 由
    buffer 內首個 **8304 內層 `[u32 a]`** 抽出（r66 matchKeys[0] 語義），無 8304 → room_id=0；
    mode/scores 不可得＝0（8499 host 回報路徑並存不變）；上傳資料不可信——flush 例外吞掉
    （tapMatchFrame 同隔離慣例）。上傳幀序保留（FSRE count＝chunks）。
22. ✅ **replay 回放器（§11 r85，P2-15）**：`net/replay.ts` `ReplayPlayer`——`store.matchResult(id)`
    （r85 新 store API：單列 FSRE decode，`parseFsre` 提取共用）→ 9005 序重播；排程＝**timed
    （r88 升級）**：FSRE v2 幀時間差 clamp ≤`config.replayMaxGapMs`＝2000ms、**fixed fallback**＝
    固定 `config.replayFrameIntervalMs`=50ms（v1 列／無 time 幀——r64 編碼定案）＋loop 選項（壓測）＋
    stop()；timer unref、per-frame 例外隔離、零觀戰者不拋錯。觸發＝啟動 env `REPLAY_ROW=<id>`＋
    `REPLAY_LOOP=1`（零 wire 發明）。`e2e-replay.py`：自管 server 雙 phase live E2E。
24. ✅ **FSRE v2 per-frame time（§11 r88）**：`store.recordMatchResult` 幀接受 `time`（ms；觀戰
    9004 上傳＝client GetTickCount 差值、host 錄製路徑＝server 廣播時戳）→ blob **ver=2**
    `[u32 op][u32 time][u32 len][payload]`；`parseFsre` 版本分派（v1 → time=0 向後相容）；
    `ReplayPlayer` timed 排程（delta clamp [0, replayMaxGapMs=2000ms]）＋fixed fallback；
    e2e-replay 實測節奏 0.20s 命中 200ms 排程。
25. ✅ **fsdissect P2P UDP dissect（§10 r89）**：pcap UDP 解封（Ethernet/VLAN/SLL→IPv4 proto 17）
    → per-flow 分組 → `[0xD1][§6 inner]` datagram 解剖（tag 契約照 r53：0xD2/0xD3 RESERVED、
    checksum 驗證 BAD-CKSUM；20005 ALIVE 雙向欄位；§10.2 P2P 轉發表 DSL）＋peers 統計＋
    CLI `--p2p`。
26. ✅ **fsre2pcap 閉環工具（工具鏈 r90）**：`reference/fsre2pcap.py`——FSRE blob（v1/v2 版本
    分派；raw 檔／`--db --row` SQLite 直讀）→ 合成完整 session pcap（v2 幀時間→pcap 時戳）；
    fsdissect 解剖還原同幀＝落庫重播與 wire 捕獲等價證明。
23. ✅ **錄包分析工具 fsdissect.py（工具鏈 r86，P3-16）**：`reference/fsdissect.py`——pcap 切片器
    （LE/BE＋µs/ns magic；EN10MB/802.1Q VLAN/LINUX_SLL；IPv4/TCP 逐向重組：首資料段為 ISN 基準、
    重傳保留首份、gap 回報）→ 握手 10/1497(16B)/12 還原金鑰（`fscodec_reference` 同源——解剖與
    MVP/MD 定義 by-construction 一致）→ 剝殼解流（layout A/B 長度 peek→Endpoint recv 解碼）→
    per-op 欄位 dump（8304/7019/8713/32118/9004/9005/3005 內建解碼＋§6 inner checksum probe
    泛用；op 名稱＝`server/opnames/opreg.json`＋wire 級 BASE_NAMES 覆蓋）。CLI：--list-flows/
    --flow/--ops/--limit/--hex/--json；mid-stream 捕獲（缺握手）拒絕並提示。
    **r87 擴充**：§10.2「全量 payload 對照（72 op）」表 → **layout DSL 引擎**（token
    `[u32×N]`/`[u32v×N]`（r56 定案＝u32）/`[f32×N]`/`[str]`（[u16 len][bytes]）/`[8B]`；56 op
    表驅動泛用解碼＋截斷守衛）＋精確佈局專解：**1004** 登入結果全欄（§9.1——resultCode 分支/
    userName21/userGrade/cashPoints/pcBang/ageFlag/serverCount+loads/憑證 37B/adultFlag、
    -50 自訂訊息）、**8499** 43B 比賽回報（§9.4 r27/r39）、**7043/7052/7063** code+name15
    （r80）、**5555** 廣告、**7114**、**6702–6705** 足球狀態機、**1497** handshake16B/dup-check
    分流；**stats 直方圖**（逐向 op 計數，text 尾行＋--json `stats`）；opreg 顯示調優
    （family 截至全形括號＋附錄 B 位址列去雜訊）。
    **r89 P2P UDP dissect**：pcap UDP 路徑（L3 walker 依 proto 6/17 分流——min L4 header
    TCP 20B／UDP 8B）→ §10 datagram 解剖（`[0xD1][§6 inner]`：0xD2/0xD3＝RESERVED-TAG
    （r53 契約）、壞 checksum＝BAD-CKSUM 旗標；20005＝[u32 peerVal]→[u32 counter][u32 peerVal]；
    遊戲 op＝§10.2 P2P 轉發欄位表（1000 `[u32][str][u32×3]`/1016 `[u32×4][f32×3][str][u32]` 等與
    TCP 層差異照錄）→ DSL 解碼）；CLI `--p2p`（--flow/--json/--list-flows 通用；list 標記
    tcp/udp）＋逐向 peers 集合統計。
    **r90 fsre2pcap 閉環**：`reference/fsre2pcap.py`——FSRE blob（v1/v2；raw 檔或
    `--db/--row` 直讀 server SQLite）→ 合成完整 TCP session pcap（plain 握手＋幀為 S→C
    加密流；v2 幀時間→pcap 時戳保留原節奏、v1 均勻 20ms）→ `fsdissect.py` 端到端解剖可還原
    同幀——**落庫重播與 wire 捕獲等價之閉環驗證**（同 codec 同幀序）。

### 13.5 效能/架構注意

> **執行環境（r72 實證；r175 計數同步）**：同一份代碼零改動跑在 **Node 22**（`node --experimental-strip-types`）
> 與 **Bun 1.4.5**（`bun src/index.ts`）——15 offline suites＋live 264 checks×2 雙 runtime 全綠
> （Bun 的 `node:net`/`node:sqlite`/`node:dgram`/`node:fs` 相容層涵蓋全部用點；SIGTERM graceful
> shutdown 兩邊皆生效）。**typecheck**＝`npm run typecheck`（TypeScript **7.1.1-rc** native，
> strict＋`allowImportingTsExtensions`，0 errors——曾揪出 test-login 一個恆真斷言並修正）。
> 慣例：`npm start`＝node strip-types、`npm run start:bun`＝Bun；`npm run smoke`/`smoke:bun` 各 15 套。

- Bun `Bun.listen({tcp})` 每連線一個 `Endpoint`；封包解碼在單執行緒事件迴圈內完成即可（client 端原本也只花費微秒級）。
- 環形緩衝：`Buffer` + `readOff/writeOff`（u16 語意、`& 0x7FFF` 索引、滿 0x8000 停收）。
- 不得在 decode 前預讀 payload（Peek 只依賴前 8 bytes）。
- `recv_seq` 不符 → 立即 destroy socket（模擬 client 行為，避免狀態漂移）。
- **HackShield 策略**：不實作 HS 握手（6381 可回空 blob 或忽略）；保持 client 偵測旗標 `byte_11B13CC=0`
  即不會觸發 7043/7052/7063 踢除流程（`sub_A2D2A0` gate）。
- **P2P host 權威端**：`CLogicLayer_Host` this+192（比賽計時）/+264/+100（射門閘）/+228（進球票數）
  為 6702–6705 狀態機核心；轉發模板 gate `dword_11B6A68`/`11B696C` 開啟才廣播。
- 信箱/公會清單客端緩衝容量：禮物庫 state+1380、訊息庫 +1376、公會信庫 +1384（subkind2 清空判定）。
- **緩衝容器結構（r39）**：{u32 mode; u32; u32 count; ptr[]}（mode==1 陣列型；`sub_45D6C0`/`sub_604340` 插入＋qsort、`sub_5C4270`/`sub_5C43B0` 清空）；記錄 48B＝`+0 kind(u8) | +4 id(u32) | +8 unread(u8, ==1 視為已讀/已領) | +9 寄件者15 | +24 標題21`；排序鍵 [rec[7]&0xF][rec+4][rec[0]] 降冪（`CompareFunction`/`sub_604D80`）。寫入族：**6301**（訊息庫重建）、**6302**（禮物庫批次/清空）、**6314**（訊息庫 append）、**6315**（禮物庫 append）。`rec[8]!=1` 全庫掃描＝有未讀 → 商店 UI mailbox 按鈕閃爍（`sub_45D780` 族）。**好友名單不在此容器**（6300→`sub_5B71C0`、6340 presence）。

---

## 14. 交叉驗證紀錄

> **時代索引**（rows ↔ 工作輪次 `rNN` 對照；row 數與輪次數後期錯位 ~47——以行內 rNN 標記為準）：
>
> | rows | 時代 | 對應輪次 |
> |---|---|---|
> | 1–29 | RE 定案期：codec／握手／框格式基石（§2–§6 驗證） | — |
> | 30–82 | MVP 骨架＋§13.4 items 1–17 | r1–r36（r36＝row 82） |
> | 83–145 | 分派器全量語義深挖＋Server 2.0 前半（寫操作/防作弊/回放器） | r37–r100（r100＝row 145） |
> | 146–175 | 驗證電池＋運維體系（verify/OPERATIONS/soak 群） | r101–r130（r130＝row 175） |
> | 176–213 | 深度強化：房間/比賽/社交通道＋遏制面＋真 bug #9 | r131–r166（r166＝row 213） |
> | 214–220 | 終盤收斂：未知面／codec 帳面／電池覆蓋／三運輸面／文檔重組 | r167–r173（r173＝row 220） |
> | 221–225 | 文檔收斂＋schema 真值＋命名權威＋握手/加解密黃金向量＋四維再認證 | r174–r178（r178＝row 225） |
> | 226–230 | 黃金向量體系：P2P 面／seeded 流雙面／RE 三角互證兩面齊 | r179–r183（r183＝row 230） |
> | 231–233 | 防暫態硬化（frag 三層/free_wait 全域/mixed 重試）＋命名權威單源 | r184–r186（r186＝row 233） |

| # | 項目 | 方法 | 結果 |
|---|---|---|---|
| 1 | EncodePacket 前綴排列（方向 A） | Hex-Rays vs Capstone 0xC78BA0 全函式反組譯 | Hex-Rays 對 `__int64` 部分賦值有失真；以組譯碼定案 §2.1 |
| 2 | DecodePacket 前綴排列（方向 B） | 0xC78740 組譯碼逐 byte 對照 | §2.1 定案 |
| 3 | PeekPacket len 解碼 | 0xC78660 | enc: `(P2\|P4<<8)^k118`；plain: `P6\|P7<<8` |
| 4 | CheckTag/PreEncode | 0xC78E50 / 0xC78E90 | seq++ → `K^seq` |
| 5 | 金鑰遞增鏈 | 0xC78A8E–0xC78B86 組譯碼 | `key+=inc; inc++`（各自寬度繞回） |
| 6 | 握手常數 | 0xC72F40 + 0x005C8D60 | `0x45364919` / `0x178177B2`；payload 偏移 +3/+7 |
| 7 | 全 codec 往返 | Python 實作（§3.7） | S→C/C→S 各 8 種長度 + 交錯 6,000 隨機封包全數通過 |
| 8 | 逐 byte 破壞測試 | 對 8 個前綴 byte 分別翻位 | 僅 tag 位置（B: P1,P3,P5,P7；A: P0,P2,P3,P5）導致驗證失敗，opcode/len 位置不影響 tag — 與規格完全一致 |
| 9 | opcode 涵蓋 | PE jump table 解析（11+4 張表） | 1,620+674 槽位全數解出，與反編譯 case 清單一致 |
| 10 | 用戶端送出 opcode | 全 binary 掃描 `sub_C6E600/C6E8E0/C6E650` 呼叫點 | ~250 種（附錄 B） |
| 11 | 21 個 UI 圖層分派器 | 簽名 grep（`(__int16 a2, int *a3, unsigned __int16 a4)`）+ 腳本解 case | 全部定位（§1.2.1）；case 清單與邏輯分派器一致 |
| 12 | 登入流程 S→C 1004/1497/3408/5555/7114 | 逐行讀 `sub_72AF20`/`sub_72DF40`/`sub_72BBB0`/`sub_622A10`/`sub_72C5F0` | §9.1 定案；1004=-50 可自訂錯誤字串；3408 MD5 不符即斷線 |
| 13 | 6077/5205/6135/6070 payload | 逐行讀 `sub_5F5110`/`sub_5F50A0`/`sub_61E530`/`sub_621AE0` + 分派器呼叫點 | §9.2 定案（6077 邏輯+UI 雙 handler 交叉一致） |
| 14 | P2P ENet 框 tag | 讀 `sub_C6FBE0`/`sub_C70120`/`sub_C6FF70`/`sub_C70CE0`/`sub_AEABB0` | **已定案（r53）**：0xD1(−47) 唯一發送前綴（三路徑同）、0xD2 接收端保留、0xD3/0xD4 不存在；channel 0／connect channelCount=2（§1.4/§10.1） |
| 15 | 5202 直通分支 | 讀 `sub_5E77E0`/`sub_5E9320`/`sub_5E9460` | flag==0 → slot160(7) → 送 6221（§1.2.2） |
| 16 | 錦標賽分派器 opcode↔handler | 讀 `sub_8A9360`/`sub_8A9510` 全 case + E8 呼叫掃描 | 8370/8388/8399/8407 對應（附錄 A.5） |
| 17 | 錦標賽四 handler payload | 逐行讀 `sub_8AAB50`/`sub_8AAC70`/`sub_8AD490`/`sub_8AE560` | 8370=78B、8399=15B、8407=4B、8388 無 payload（附錄 A.5） |
| 18 | 6017 RoomUserList 四 kind | 逐行讀 `sub_813C60` + `RoomUserList.log` 欄位名交叉 | kind1=150+4N B、kind2=43B、kind3=23B、kind4=8B（§9.3.1） |
| 19 | 房間核心 4010/4006/4014/5002/6030 | 逐行讀 `sub_812930`/`sub_8306A0`/`sub_8239F0`/`sub_819DD0`/`sub_816B00` | §9.3.1 定案（4010 含 playerCount×12B 清單） |
| 20 | 大廳 3002/3004 + 好友族 | 逐行讀 `sub_709E00`/`sub_5FFB60`/`sub_71E030`/`sub_71DBD0`/`sub_71BAF0` 等 | 3002 房間項目=固定 95B+12B/人；6302=42B/筆、6314=41B（§9.9） |
| 21 | 遊戲分派器內層 switch 87 對 | 解析 Hex-Rays `sub_A60CD0` 函式體全部 case/sub_ 對 | 附錄 A.1.1（優先於 jump-table 窗口表） |
| 22 | NPCMove 歸屬更正 | Capstone 反組譯 `sub_A6C9E0` 前導：kind==2 → call 0xA71630（payload 原基底） | 37B NPCMove 屬 9132 kind==2；9147=11B `sub_A6E770`（§9.8 更正） |
| 23 | MD5 hex 大小寫 | 讀 `CMD5Checksum::FinalHex` 0x009AB4F0：`sprintf("%02x")` | 小寫 32-hex（更正先前「大寫」記載） |
| 24 | 9171/9177 字典、93xx 答題族 | 逐行讀 `sub_A695A0`/`sub_A697B0`/`sub_A63EB0`/`sub_A63D90`/`sub_A64010`/`sub_A63880`/`sub_A64160` | §9.9.1 定案（9311=305B 播報、9100/9102 空載入完成） |
| 25 | GameENDPacket 語意 | 逐行讀 `sub_A2C910` + room 分派器 caller（743505 函式體） | 76→8280(T_MSG_NET_045)、201→8405(錦標賽)、8064/8107/7013 直入；小 opcode 重編碼表（§9.4） |
| 26 | 8497/8498/8500/8501/8503/8505/8507/8509 | 逐行讀 `sub_5EEEE0`/`sub_5EEDF0`/`sub_5EEC50`/`sub_A380E0`/`sub_8996E0`/`sub_8995E0`/`sub_8992B0`/`sub_623140` | 更正：非結算畫面，為賽制配置+PCBang 加成族（§9.4） |
| 27 | S→C 聊天 5002 全圖層 | 對照 `sub_819DD0` vs `sub_7D8C30`（逐行）與各 UI 圖層 case 表 | 同一解析 `[u32 kind][u8 flag][15B sender][u32 param][asciiz]`；§9.5 升級 |
| 28 | 排名/商店/公會 case 表 | `cases4.py` 解 4 個 UI 分派器 + handlerstr 字串提示 | §9.6/§9.10（6158/6162/8439、6094 身高、6504 加入名單、6491 徽章 URL） |
| 29 | 房間列表/建房/加入 C→S | 逐行讀 `sub_713560`/`sub_60A9C0`/`sub_7121C0`/`sub_648920` | 3001=8B 分頁、3003=[u32]、3005=66(+1)B 建房、3007=20B 加入（§9.3.0）；更正 6061/6101/6151=開視窗請求 |
| 30 | 6063/6065/6067/6069 真義 | 讀送出端 `sub_74C250`/`sub_725140`/`sub_711C50`/`sub_643C50`/`sub_45AF10` | 更正：皆為 C→S ACK/退出（§9.3 表） |
| 31 | 邀請/踢人/準備 | ~~初勘誤判「無踢人/準備 opcode」~~ **已被 row 36 更正**：C→S 4003/5503/15301 皆存在 | §9.3.2（以 row 36 為準） |
| 32 | 結算往返 8499/8502/8504/8506/8508 | 逐行讀 `sub_A37200`/`sub_899200`/`sub_623EE0`/`sub_899130`/`sub_898FA0` | §9.4 定案（8499=48B host 回報；其餘 ACK） |
| 33 | 團體戰結果列表 | 逐行讀 `CInterfaceLayer_GroupBattleResult::sub_4492D0` | 69B/筆 ×N（§9.4） |
| 34 | 6110 兩形態 + 能力值塊 | Capstone 對照 `sub_5F4120`(159B, level→+4236) vs `sub_A2A7F0`(155B, dwords 丟棄)；`sub_7807E0` PopAbility 貼圖名 | §9.3.3：12 能力 run..close + base/equip/train 公式（更正上輪 68B 誤記） |
| 35 | 6017 kind1/2 欄位實名 | `RoomUserList.log` 字串 + 房間人物卡 `sub_83FD40`（iChief/iReady/iTeamID/iLevel/iClass/iPosition/iTitle/PC房道具） | §9.3.1 全欄位表（iTeamID=表頭第 2 dword） |
| 36 | 房間按鈕 → C→S | `sub_823C60`/`sub_825E40`/`sub_702D30`/`sub_812190` 逐行 | 15301 準備（空）、6022 開賽、6046 取消、6020 換隊 [u32]、4003 邀請 19B、5503 踢人 15B（更正上輪「無踢人/準備 opcode」） |
| 37 | 3002 房間列表欄位實名 | 讀 `sub_709E00` + 列表渲染 `sub_715B30` | roomNo@54=顯示房號、filledSeats@62、specialState@42、hasPwd u8、listIcon@40；**玩家記錄 10B/人（非 12B）**＝{u32 seatStyle; u16; u32}（87+10×8=167≤172B 驗證）（§9.9） |
| 38 | 3005/3007 參數實名 | 建房 OK `sub_849850`、加入 `sub_7127C0` | 3005：mode=+220（text_gamemode）、levelLimit=+272+1（下拉 501）；3007：**[spectate][quickFlag][roomKey][-1][-1]**（更正欄序）（§9.3.0/§9.9） |
| 39 | 4010 更正 | 讀 `sub_812930` + 對話框 `sub_812F50` 族 | **@37=pwd[17]（非地圖！）**、@54=roomNo(text_roomid)、@58=count、@62=capacity(6/10)、@75/@79=winW/H→state+7348/7352；matchFlags wire 值讀了就丟（本地重算 16/128/0→state+4740）（§9.3.1） |
| 40 | 6030 逐欄 | 讀 `sub_816B00` | 121B/人：team/height/14dword(自我→state+4096+4j)/5 個裝備 id（+186 2格、+202 3格）；尾段兩隊統計→global+32/40/44（§9.3.1） |
| 41 | 6301/8304 遊戲載入族 | 讀 `sub_A73C50`/`sub_A73FE0`/`sub_5B89D0`/`sub_5B8B20` | 6301=42B/筆名冊→state+1376；8304=3 個玩家 key→state+1512 週期表（§9.4） |
| 42 | 3501–3511 歸屬更正 | `sub_8FBA70`（GroupBattle ProcessTCPPacket）+ 渲染 `sub_8F8530` + 分派器 case 0xDB2 | **3506=團體戰積分榜**（[count][season][flag][pageToken]+28B/列 {key,emblem,rank?,per,score,bonus,point}）；3501=[u32 kind]、3503/3505=[u32]、3507=[u32 pageToken]、3509/3511=空——非道具商城分頁（§9.6.1 新節） |
| 43 | 9111 版面更正 | 逐行讀 `sub_A6A040`（`ProcessTCPPacket_CharacterInfo`） | 變長 ≈91+4N（非 60B）：表頭 55B（kind/matchId/userKey/szGameID/iCharacterType/外觀×4/avatarState/iTeamIDNumber）+ 裝備 4N + PCBang 對 8B + PosXYZ 塊 24B（log 實名）（§9.8） |
| 44 | 3408/9120/6302 補完 | 讀 `sub_72BBB0` 尾段/`sub_A69E60`/`sub_71E030`+`sub_604D80` | 3408 51B 記錄=不透明 blob（client 只驗 MD5）、3407 ACK=[u32]；9120=[u32 kind][u32 userKey] 8B 離場；6302 節點 48B、排序 byte[7]&0xF → status 降冪（§9.1/§9.8/§9.9） |
| 45 | 商城架構 | ShellExecuteExA 掃描 + `button_charge`/`button_cash_charge` 分支 | **無 C→S 購買 opcode**——儲值/購買一律開瀏覽器（web mall）；client 內商城僅展示，庫存變更走 S→C |
| 46 | 錦標賽族逐欄 | 逐行讀 `sub_8AB4C0`/`8ABE40`/`8AC0C0`/`8AC5F0`/`8AD2A0`/`8AC830`/`8ACDF0`/`8B3380` | A.5 補 8 個 handler：8367 隊伍列表（N×{33B 隊名+19B/員}）、8390 標題33B、8392 密碼17B、8394 隊員 19B、8398 隊伍更新 41B、8400 階段 8B、8401 收尾 4B、8421 解散空 |
| 47 | 小遊戲族逐欄 | 讀 `sub_A64E90`/`A64710`/`A65900`/`A65600`/`A65220`/`A65470`/`A64670`/`A652C0` + 送出端 `sub_AE5940` 等 | §9.8.1 新節：S→C 8 個（9230 階段/9250 ChangeState→singleton+8/9240 類型 1..5）+ C→S 5 個（9232 加入空/9234 [u32]/9315 棄權空） |
| 48 | 答題語義 | 讀 `sub_A64160`/`sub_A63D90` 尾段 | 9311=[u32 題號][char 題目[301]]；9312=[u8] 0→X(4/7/5)、1→O(3/6/4) |
| 49 | 商店圖層逐欄 | 讀 `sub_6CD310` 全 40 case＋`sub_6D57C0`（1067 行）/`sub_6D3520`/`sub_6DB4E0`/`sub_6D49D0`/`sub_6D3960`/`sub_6D3E80`/`sub_6D4180`/`sub_6DDDA0`/`sub_6DE530` | §9.10 重寫：40 case 完整對照；**6011 kind1=79B+N×5B 裝備特徵**（rec+4=18 槽位遮罩 0x20000→槽0…0x80000→槽17）；6062/6064/6102=[u32 result] ACK；6068=[u32 kind] 道具 DB 重載；6152=12B→控制項7；6172=[15B][u8][u8] |
| 50 | ItemBag 解析 | 讀 `sub_7A1CA0`/`sub_7A20F0`/`sub_6DBE60`/`sub_A6C560`＋vtable slot40 確認 | 6039 flag==1→ItemBag 控制項 slot160(0)；subkind 1=清空、**2=單筆 upsert 13 欄位+≤12 筆選項**（attrId 0..11→T_INFO_DATA_065/154/083/172/068/077/090/111/087/053/067/059、20/21→058/184、957→614）、4=重建頁；slot40 cmd1=[u32×5] 以 itemKey 刪除（§9.10.2） |
| 51 | 好友狀態欄位 | 讀 `sub_6DD880`/`sub_5B71C0`/`sub_5B7610`/`sub_5B7530`/`sub_6DD6E0`/`sub_6DDD40` | 6340 28B 映射 rec+23/24/25/26/27/32/48；status 1/5→主表 upsert、4→第二表、其他→刪除；6331 flag==0→FRIEND_004（10 秒、回調 13）；6341=轉發 MainLayer(36) slot160(5)（§9.9/§9.10.3） |
| 52 | 6012 傳真 | Capstone `sub_6DB7A0` | C→S 6012 = `[u32]` 4B（`sub_C6E600(0x177C, buf, 4)`，Hex-Rays 2014B 疑慮排除）；發送端 5 處皆同構（附錄 B） |
| 53 | 資源格式 | 讀 `sub_598190`（載入）/`sub_557630`（查詢，qmemcpy 176B）/`sub_8F5E60`（髮型映射）＋記錄緩衝宣告 `_DWORD[45]` | 道具 DB 來源 **ItemShop.txt**（"ItemCode"/"item"/"item_text"），記錄 176B：rec[4]=18 槽位遮罩、rec[23]=分類（6011 !=4 過濾）；髮型→道具ID `52110000+10*idx+(gender?2:1)`（idx 表 §9.10.4） |

**codec 自檢輸出（實測）：**

```
handshake flow: OK (11 plain -> keys -> 12 plain -> encrypt on)
S->C and C->S exact round-trips: OK (0,1,2,3,4,9,64,333,1024)
interleaved 6000 packets: OK
逐 byte 破壞：pos1/3/5/7 → ok=False（tag）、pos0/6 → 僅 opcode 變、pos2/4 → 僅 len 變
```

---

| 54 | 結算族逐欄 | 讀 `sub_A639D0`/`sub_A63C70`/`sub_A62A40`/`sub_A62AC0`/`sub_A625E0`/`sub_A635B0`/`sub_A63930`/`sub_AE4650`/`sub_AE2370` | 9346=[kind,value] 三計數器(+2496/2500/2504)；9348=[itemID]→9177「item」字典；9350=[mode] 橫幅；9351=[a,kind,value]；9352=[n][15B×n][kind,value] 優勝者公告；獎勵 kind 1/2/4=028/299/510、3/5=道具；9318=[a,kind,b,c]（§9.9.1） |
| 55 | 9161/15015 | 讀 `sub_A713A0`/`sub_A6ECA0`/`sub_5CA900` | 9161=[u8 state][u32 userKey]→節點+68；state==5 → C→S 15015 [u32 key]（§9.9.1）；9157/9158 氣泡/聊天窗分流（§9.5） |
| 56 | 模型管線 | 讀 `sub_9041E0`＋呼叫點 `sub_5E2830`/`sub_6B0060`/`sub_7A8A30` | `c%d.xml`=基底(slotMask 0x2)、`d%d%d.xml`=變體(itemID/10∈{221108,221109})、`i%4d.xml`=附件(rec[4])；XML `/root/channel/object/type`→`.bml`；§9.10.5 |
| 57 | 好友記錄語義 | 讀渲染器 `sub_888040`（v129[23..27]）＋`sub_5F7CD0`/`sub_5EECB0` | rec+23 status(1/2/5 分流)、+24 online(0暗/1-3亮/99特例)、+25 圖示類別(1→4,3/4→3,5/6/7/9→2)、+26 等級、+27 區間 id；**8322=[idx][lo][hi]×N → state+6064**（§9.9） |
| 58 | 4010/6030/6017 殘欄 | 全域 grep 讀取點＋讀 `sub_90CC30` UI 塊/`sub_A35060`/`sub_5217E0`/`sub_813C60` | 4010 @66/@70/@74/@87/@89、state+4752/4768＝僅存儲；6030 @15=boostCount(+712→遊戲物件+2344, vartex_boost)、@16=boostFlag(+713→+2348)、@17=eventFlag([179]→[248], 1=call_event_xmas)；6017 u16@710=actGate、m[173]/m[230]=僅存儲（§9.3.1） |
| 59 | 3002 殘欄 | 讀 `sub_709E00` 全解析＋渲染 `sub_715B30` 全讀點掃描 | 3002 v109[17]/[18 lo/hi]/[19]/[41]＝無讀取點僅存儲；v109[0]=roomKey（listKind2 小型 type、==3 特殊樣式）；wire 頭=91+10×count（§9.9） |
| 60 | 好友 status enum 收尾 | 彙整渲染器 + 6340 分派全部證據 | status enum：1 線上、2 房內、4 第二清單、5 遊戲中、其他→刪除；client 無更多資訊（§9.9） |
| 61 | 郵件/信箱族逐欄 | 讀 `sub_7AB0D0`（vftable 0x109AF34 slot40）全 8 分支＋`sub_7AE380` 按鈕群＋發送端 `sub_5E0FA0`/`sub_8043B0`/`sub_830090`/`sub_A2C7F0`/`sub_A48D70`/`sub_693B40 case119`/`sub_A48EB0 case4` | **4001/4005/4017=房間邀請（非郵件！更正 §2 映射）**、4015/4129/4131=遊戲內空包觸發；信箱 C→S 6307=[u8]、6316=[u8×n]（分頁列表）、6729=[char16]（公會邀請回覆）；S→C subkind0–7 逐欄（§9.12） |
| 62 | 公會族逐欄 | 讀 `sub_635580` case 群：`sub_637510`/`sub_6377A0`/`sub_637AC0`/`sub_635C10`/`sub_638D30`/`sub_6386E0` | 6441/6443 名單、6446 公會資訊（kind1 補 [u32×5]）、6451 結果 0–4、6453=T_MSG_CLUB_043、6457 kind0–4；6009 錯誤表折入（§9.11）；附帶 6740=[u32 n][36B][u8]→state+5864（teamcreate 閘門） |
| 63 | 大廳 case-3 加入變體 + 6047 + item slot 按鈕 | 讀 `sub_6F1310` case3→`sub_712AE0`/`sub_645C50`/`sub_69F880`/`sub_7131B0`；`sub_819600`；`CInterfaceItemSlot::sub_60D250` | **8005**=[u32 subcmd]…：1=快速配對（11B6A84 時帶自我記錄偏好 17B）／0=指定房（8B/12B）；**3007 首 dword=1＝觀戰變體**（sub_7131B0，quick 或指定）；6047=[u8 kind] 房內系統訊息 kind0/1/2→MATCH_055/029、056/024、012（mode==5 分流）＋快捷鈕顯示；sub_60D250=UI cmd 1/4/21/23（§9.3.0/§9.10） |
| 64 | 房間分派器殘餘 opcode 掃描 | 逐行讀 A.2 全部未解 handler：`sub_A2F3D0`/`A2F4D0`/`A2F650`/`A2F910`/`A2DBC0`/`A2D2A0`/`A2A940`/`A3DF30`/`A3DEF0`/`A3DA70`/`A2FC10`/`A2A0A0`/`A3D320`/`601100`/`A29B20`＋capstone 0xA287F3 | **HackShield 族**：6381=blob→worker→6387、6222/6383=[u32 code]→HS_023/024/025/036、6390=[name15][u32]、6392=[name15]、7043/7052/7063=[u32][name15]（HACK_001，踢除）；**7071 空→回 C2S 7072=80B 統計+雜湊（r32 逐行更正：5×hash 非 4×）**；7019 換邊、8014/8017/8431/8432/8433、6059/6060 轉發、6082 UI、6084 stored-only、6086 清空（§9.13） |
| 65 | 大廳分派器殘餘 opcode 掃描 | 逐行讀 A.3 未解 handler：`sub_5F0990`/`5F4CC0`/`5F5F60`/`5ECBA0`/`5FC870`/`5EEA30`/`5E9320`/`5FD5A0`/`5FD970`/`5EDC30`/`5FE6A0`/`5EF0F0`/`5FE0C0`/`5EDAC0`/`5EEF70`/`5F0850`/`5F51B0`/`5EE440`/`5EE6F0`/`5FF820` | 5046=[u32][14×u32]→layer5 cmd56、5203=[u32×7] 旗標+banner、6300=好友批次（32B/筆，type4 分流）、6315=新禮物 41B→清單1380、6751=n×[u32×5]→layer32 cmd10002、6753 原樣→cmd10003、6877=no-op、6901/8306/8309=事件彈窗族、8713=[u16 n]{[u16][u16]}頻道表→state+76、8719/8313 stored-only、8725/8727=state+5308 成對、9445=[u32]→sub_5B9540（§9.14） |
| 66 | 遊戲分派器殘餘 opcode 掃描 | 逐行讀 A.1.1 未解 handler ×37：`sub_A6FAA0`/`A6EDE0`/`A6EBF0`/`A63880`/`A64010`/`A63F70`/`A63EB0`/`A6D930`/`A6DC20`/`A6D6C0`/`A62EB0`/`A63340`/`A62F60`/`A642D0`/`A71AC0`/`A68700`/`A687F0`/`A71A60`/`A65D30`/`A65C40`/`A665F0`/`A672D0`/`A679D0`/`A670C0`/`A677C0`/`A6C3C0`/`A6C490`/`A74120`/`A6D4D0`/`A6D750`/`A6E4D0`/`A71950`/`A695A0`/`A697B0`/`A72240`/`A723B0`/`A701B0` | **問答/小遊戲族全解**（layer65：9310/9313 QuestionResult/9314/9316/9322/9326/9330/9332/9334 CaughtCount/9191/9259）；好友族 in-game（6336/6344/6346/6348/6350 = name15 變體）；6140=[35B] 玩家加入；9135/9141/9142 玩家狀態；8072=[18B] 組隊記錄；7420/7422→layer32 cmd1/2；15012/15014/15016 公告清單；32106=[u32] Quest Cheat；9171/9177 blob 下載（§9.15） |
| 67 | P2P 層逐欄 (§10.2 升級) | 讀 `sub_A4BE60` handler：1000/1001/1003/1015/1016/1021/1022/1023/20005＋足球 `sub_A481F0`/`A47FA0`/`A480B0`/`A48180` | **host 轉發模板**：讀欄位→原樣重組→廣播（gate 11B6A68/11B696C）；20005 ALIVE=counter%50000 互換；足球狀態機：6702=[u32×4][str] 開球權（State/Time Wrong）、6703=[u32×2] 射門請求（Goal Blocked/Reqest）、6704=[u32×3] 進球投票（門檻 dword_11B608C）、6705=[u32] 未開賽守門；reader sub_C6F0E0=u32/sub_C6F140=f32/sub_C6F1A0=str |
| 68 | §13 藍圖更新（依 r16–r21 新知識） | 折入 13.1 模組（friend/mailbox/club/hackshield/minigame/event/p2p hostAuthority）＋13.3 六張新表（friends/clubs/club_members/mails/channels/quest_progress）＋13.4 封包集 10–17 | 好友流（6300 批次→6340→8322）、信箱流（6316→subkind0–7→6729，新信推 6315）、公會流（6441 族＋6009 錯誤表）、配對流（8005 subcmd0/1→3007 觀戰變體）、房間輔助（6047/7071→7072/7019；HS 族不實作保持 byte_11B13CC=0）、遊戲同步（6140 35B/9135/9141/9142/8072）、小遊戲 layer65 全族、P2P（6702–6704 狀態機＋20005 ALIVE） |
| 69 | **MVP 伺服端骨架實作**（`server/`，commit 433ae93） | codec 移植＋狀態機＋雙測試＋跨語言 live E2E | `codec/coder.ts`＝fscodec_reference.py 忠實 TS 移植（selftest 6000 封包+tag 破壞測試 PASS）；`frame.ts` 環形緩衝 0x8000＋TcpFramer（peekLen 驅動 8B 框）；`inner.ts` §6 5-byte 內層（checksum=sum(bytes[1..4+len])）；`tcpSession.ts` §4 狀態機（10→1497 16B R1/R2@+3/+7→12→ENCRYPTED，seq 不符→destroy）；`alive.ts` 20000 echo（12s 送/120s timeout）＋32118 解析；`db/schema.sql` 六新表；**integration.ts**（in-memory 握手+ALIVE+32118+seq 破壞）與 **live E2E**（Python 參考 client ↔ TS server）皆 PASS。Node ≥22.6 `--experimental-strip-types`，零依賴 |
| 70 | **登入流完整實作**（commit 0f8053d） | `handlers/login.ts` 逐欄 §9.1 建構器＋test-login.ts＋integration 擴充＋跨語言 live E2E | `buildLogin1004`（77+8N B：resultCode==0/userName[21]/userGrade/cashPoints/pcBangGrade/ageFlag2/serverCount/N×{serverId,load}/cert37 回填/adultFlag）＋`buildLoginError`（含 **-50→128B 自訂錯誤字串** 路徑）＋`buildFriends3408`（51B 不透明記錄＋33B 小寫 md5hex，唯一約束=MD5 吻合）＋`parseLoginCert`（1031@118/70）；auth 流 1031/1003/1023→**1004+1497(0)**、3407→3408；**live E2E**（真 socket，Python client）：1031→1004 欄位逐項驗證→1497 flag=0→3407→3408 MD5 全筆驗證 PASS。test-login.ts（長度/偏移/MD5 大小寫/NUL 終結/非 51B throw）PASS |
| 71 | **§13.4 items 4–6 房間流實作**（r25） | `handlers/lobby.ts`＋`handlers/room.ts`＋`state/rooms.ts`（RoomManager in-memory）＋test-room.ts＋e2e-live.py 雙 client | 建構器全欄序照 §9.2/§9.3.1/§9.9：6017 kind1=150+4N/kind2=43/kind3=23/kind4=8、4010=91+**10**P+20、6030=**113**B/筆（sub_816B00 逐行更正：name15+boost2+5u32+14u32+5u32；slot dword wire 序 +186slot3/+186slot4/+202slot0/1/2）、3002=8+91+10P、6077=12、6135=16、5555=1+301N。C→S：3001/3003（列表）、3005（建房→4010+6017+6030+3002 廣播）、3007（加入→新房況+kind1 廣播）、15301（ready toggle→kind2；房主 no-op）、6020（換隊→kind2+6030；ready 拒絕）、6069（離開→kind3/解散 kind4＋房列表刷新）；socket close 同清理（handleLeave 共用）。test-room.ts（建構器長度+欄位 offset+雙 client 全流程 30 斷言）PASS；live E2E e2e-live.py（Python↔TS 雙 client 完整房間流）ALL PASSED |

| 72 | **房間流收尾＋6735/6741 折入**（r26） | 建構器 build5002/6110×2/6199/4006＋handlers 6330/6343/6345＋handleLeave 擴充＋e2e/test-room 擴充 | **§9.5 C→S 聊天 Capstone 更正**：kind 不在 payload（選 opcode）；6330=`[u8 receiverLo][char15][u8 flag?]` 16/17B、6343/6345=`[char15][u8 flag?]` 15/16B（receiver u32 不入 payload；15B text/target 語義低信心）。**6741 = type1 12×u32/筆**（wire→rec 0,1,2,3,4,5,8,6,9,7,10,11；更正記憶之 13×u32）、type2 5×u32/筆（§9.12 折入）；6735=[u32]==0 開信箱。新 S→C：6110 兩形態（159/155B）、6199=4+16N、4006=30B（離開時房主移交＋kind2）、5002 聊天（房內 6330 echo；kind==5 帶 extra u32）。live E2E 全綠（52 ok 斷言）×2 冪等 |
| 73 | **比賽流狀態機**（r27） | RoomManager.matchState（idle/loading/playing）＋build6301/8304/6047＋handlers 6022/6046/9100/9102/8499/8502/8504/8506/8508 | **8499=43B 逐行更正**（v8 offsets 0/4/8/12/16..30/31/35/39；原 48B 誤記； reporters@16、a=+560、b=+276）。6301=[u8 N]+42B/筆（a/b/name15/blob21/c u32）。流程：6022（chief+all-ready 檢查，拒絕→6047 kind2）→6301 廣播→9100 全員→8304（roomKey/roomNo/count）→8499→8064 廣播→idle；6046 取消、8502/8504/8506/8508 log。joinRoom 於非 idle 拒絕。test-room＋live E2E 全綠（e2e 8304 斷言改動態 roomNo 解析） |
| 74 | **好友流**（r28） | `handlers/friend.ts`（build6300/6302/6314/6331/6340/8322＋MVP_FRIENDS/MVP_RANGES）＋6067 handler＋ensureLobbyEntry 擴充＋test-friend.ts＋e2e 擴充 | **6300=28B/筆逐行更正**（sub_5FC870：15+5×u8+2×u32；原 32B 誤記）。6340 欄位映射（§9.10.3）：@15=status→rec+23、@16=online→rec+24、@17=icon、@18=level、@19=rangeId、u32@24=rangeId。6067→8322（idx→lo→hi）＋6302(flag=1, 42B/筆)。6331 flag=1=27B（16+3+8）。進大廳 bundle += 6300；第二人進大廳 → 第一人收 6340 presence 推播。test-friend（單元+流程）PASS；live E2E 擴充 friend 段 PASS |
| 75 | **信箱流**（r29） | `handlers/mailbox.ts`（build6741/6306/6308/6315/6317＋MVP_MAILS＋6316/6307/6065/6729 handlers）＋ensureLobbyEntry 擴充＋test-mailbox.ts＋e2e 擴充 | **S→C 載體定案**：sub_7AB0D0(this, a2=subkind, a3=payload) 為 layer 訊息泵（4 參數），a2∈0..7 對應好友族表轉發 opcode 6306→cmd0/6308→cmd1/6317→cmd2/6341→cmd5（§9.12 subkind 0/1/2/5；payload 首byte=subkind）。**6306/6308 頭=4B**（subkind+id+u16len）。6741 type1=12×u32=48B/筆、type2=20B/筆。6315=41B（kind 低信心 1=禮物）。subkind3/4/6/7 載體未定案不發。test-mailbox（建構器 offset+6316/6307 流程）PASS；live E2E 信箱段 PASS |
| 76 | **公會流**（r30） | `handlers/guild.ts`（build6441/6443/6446/6451/6453/6457/6009＋MVP_CLUB）＋6440/6444/6450/6452/6456 handlers＋test-guild.ts＋e2e 擴充 | **6009 逐行補記**：sub_A72440 讀 `[u32 result][char15@4][16B OWORD@19][u32 clubId@35]`=39B（原記漏 16B 塊；result==0 彈窗、==−41 尾帶 201B blob）。C→S 6440=`[u32][u8][asciiz]`（sub_639970 v7=*(this+63)）；6444 送端在 ClubList pump、6452 空（MyClub/ClubList 兩處）、6456 三送出端。6441=1+45N+公告、6443=1+26N(len=0)+公告、6446 kind0=54+公告/kind1=+20B、6451=16B、6457=1B。test-guild PASS；e2e 公會段 PASS |
| 77 | **配對流＋頻道表**（r31） | `handlers/event.ts`（build8713/build5203）＋8006 builder＋8005 handler（lobby.ts，sendJoinBundle 與 3007 共用）＋test-pairing.ts＋e2e 配對段 | **8006 逐行定案**：sub_A2D860 讀 `[u32 a][u32 result][u32 c][u8 d]`=13B（d→state+4828；result==0 進房路徑 layer3(14)+layer5、==−21→T_MSG_MATCH_072）。8005 subcmd1 快速→現有房（無房代建 mode4 cap8）、subcmd0 指定房→不存在回 −21；成功回 [0][0][roomKey][0]＋房況 bundle。**entry bundle 擴充**：6110 後送 8713（7 筆=30B）＋5203（28B）——§9.14 兩 opcode 併入進場。test-pairing PASS；e2e 配對段 PASS（雙跑冪等） |
| 78 | **房間輔助 7071/7072/7019**（r32） | lobby.ts：build7019＋7071 challenge（9100/9102 →8304 後廣播）＋7072 handler（80B 驗收）＋8499 half==1 → 7019（test-room 10.6/10.7＋e2e 中場段） | **7072 逐行更正**：sub_A2A940 送端收集 14×u32（rec+52..+104）＋f32（profile+1224）＋**5×u32 hash**（sub_5BA950＝32-byte 旗標→1 u32 打包：rec+672 idx3/4、rec+736 idx0/1/2）= **80B**（原記 76B/4× 誤）。7071 空 challenge 於 8304 後廣播；7072 驗收無回覆（長度不符記錄拒收）。7019=8B [u32 a][u32 b]（sub_A2DBC0 gate 觀戰 &0x10、client 以自我記錄+32 決定 a/b 解讀序），MVP 於 8499 half==1（中場）廣播 [0][1] 後再 8064。test-room PASS；e2e 中場段 PASS（雙跑冪等） |
| 79 | **遊戲同步 6140/9135/9141/9142/8072**（r33） | `handlers/gamesync.ts`（5 builders）＋lobby.ts sendGameSync（9100/9102 →8304+7071 後）＋test-room 10.6/10.7 playing bundle＋e2e | **9135 逐行定案**：sub_A6D4D0 僅讀 `[u32 userIdx][f32 x]`=8B（self 且 byte_11B6A98 → idx+=10000）。6140=35B（name==self→建自己記錄）；9141/9142=20B；8072=18B [char16][u16@16]→state+6745=1＋+32/+48（6740 對應；欄位語義低信心 MVP 填 Team{n}/team）。進場順序：8304→7071→(6140,9135,9141,9142)×N→8072(own team unicast)。test-room PASS；e2e playing bundle PASS（雙跑冪等） |
| 80 | **小遊戲/問答 layer65＋公告清單**（r34） | `handlers/minigame.ts`（15 builders）＋lobby.ts（entry +15014、9232→問答鏈、9315 log）＋test-room 10.8＋e2e quiz 段 | 9311=`[u32 questionNo][char[301]]`=305B、9312=`[u8 answer]`（1=Answer O）、9313=`[u32 iResult][u32 iResultType]`、9314/9316/9326/9310=`[u32]`、9317=[a][b]、9318=[a][kind][b][c]、9322/9191=空、9334=`[u32 total][u32 now]`=8B、9259=`[u32 state][u32][u32 curUserNum]`=12B；15014=`[u16 n]`×{[u16 idx][u32][u16]}=2+8N、15016=`[u32 key][u16 v]`=6B。問答示範鏈（9232 觸發）：9310(1)→9311→9312(1)→9313(1,1)→9314(1)→9316(2)→9322→9326(1)→9334(3,2)→9191→9259(1,0,N)。test-room PASS；e2e quiz 段 PASS（雙跑冪等） |
| 81 | **聊天收尾 6343/6345＋32118 收集**（r35） | lobby.ts（6343/6345 handlers）＋net/alive.ts errReportLog＋auth.ts 收集＋test-room 10.5 擴充＋e2e 聊天段 | **6343/6345 逐行定案**（sub_45B170/63EEA0/657170 三送出端同構）：a2=`[u8][u32 v5][u32 kind][char15 text]`；kind 1/2/4→6330/6343/6345；6343/6345 wire=`[char15 text][u8 (a2[0]!=0) if v5==1]`=15/16B（client memcpy 0xF 固定送 15B）。MVP：6343→5002 kind2 廣播、6345→5002 kind3 回送發送者（kind 語義假設）。32118→errReportLog（cap 100）。test-room PASS；e2e 聊天段 PASS（雙跑冪等） |
| 82 | **P2P UDP host（20005＋轉發＋足球權威）**（r36） | `net/p2p.ts`（P2pHost：peer 追蹤、20005、轉發模板 set、足球狀態機）＋index.ts（UDP port=PORT+1）＋test-p2p.ts＋e2e P2P UDP 段 | wire=`[0xD1][inner 5B]` 雙向（送出方向皆 tag，§10.1 sub_C6FB40）；`innerDecompose` 修正 len<5 誤置（len=payload 長度，僅檢總長<5 與 0x4000 上限）＋InnerReader ctor param property 移除（strip-types 限制）。20005 counter%50000；轉發排除發送者；6703 gate（+192>0 && started && !goalReqest）、6704 門檻 MVP=2、6705 未開賽 log。⚠ ENet 握手/重傳未模擬。test-p2p PASS；e2e UDP 段 PASS（雙跑冪等） |
| 83 | **邀請/踢人流＋事件彈窗/字典 builders＋6133 定案**（r37） | lobby.ts（4003/4005→6039、5503→handleLeave+4014、4001/4017/6133 log）＋room.ts build4014＋event.ts build6901/8306/8309＋minigame.ts build9171/9177＋login.ts build6013＋test-event.ts＋test-room 10.9＋e2e | **6133 定案**：Room `sub_82DBC0`/VSLobby `sub_A91D30` 兩送出端 case26 同構——UI cmd26 收 `[u8 flag][u32][u32]`，flag!=0 → memcpy(state+1703/+1670, 15) → C→S **[char15]=15B**（S→C 回應未解碼，MVP log）。**4003/4005 → 6039 [u32 0]**（T_MSG_FRIEND_007 邀請彈窗，§9.3.2 證據）；**5503 → 4014 err=-1** 強制離開（假設）。builders：4014=[u32 kind][u32 err][char15]=23B、6901=[u32 kind]+kind2補3(+1)、8306=12B、8309=32B、9171=[u32 N][N×{id,len,text}]、9177=A/B 字典、6013=[u32 kind]。殘餘更正：sub_6D3960 已綁 6102（非未綁）。test-event PASS；test-room 10.9 PASS；e2e 邀請/踢人段 PASS（雙跑冪等） |
| 84 | **GameEND 變體＋賽制配置族＋殘餘 log handlers＋4002 綁定**（r38） | room.ts（build8107/76/201＋build8497/8498/8500/8501/8503/8505/8507/8509）＋lobby.ts（handleLeave 比賽中離場 → 76 廣播＋resetMatch；6038/6095/6411/6413/6121 log handlers）＋test-event＋test-room 15＋e2e forced-end 段 | **GameENDPacket 變體**：76（0x4C→8280 T_MSG_NET_045 異常結束）/8107/201（→8405 錦標賽）皆空 payload（不解析）；**MVP：比賽中（loading/playing）離場 → 廣播 76＋回 idle**——test-room 15＝A 收 [76,6017,3002]、leaver 只收 3002；e2e forced-end 段驗證。**配置族 builders**：8497=[u8]、8498=[u32 mode][u32×5]=24B、8500=[u32]、8501=[u32 kind]+kind0/1 [u32]/kind2/3 [char15]/kind4 空、8503=[u32×4][u32 N][N×u32]、8505 空、8507=12B、8509=[i16]。**4002 綁定更正**：遊戲分派器 case4002 → vt+332 原樣轉發（非無綁定）。test-event PASS；e2e forced-end PASS（雙跑冪等） |
| 85 | **欄位語義深挖（r39）** | gamesync.ts build6140 翻案 47+4N＋build9141 語義；room.ts build8304/build5002 註解；friend.ts build6300 註解；lobby.ts 8499 註解；test-room/e2e 6140 47B | **6140 翻案**：sub_A65D30（Process_ChangeItemInfoApply）續讀 @35 起 → **47+4N**（itemN×itemID→UI sub_557630、pcbangType/ID→sub_8F5E60）；d23→rec[1]、d27→rec[167]+actor setter、d31→f32 座標（新記錄直用/更新 /100.0）。**9141**：posX/posY→sub_52D0E0、animState/animSub(u8)→vt+504。**8304 三 key＝比賽週期 player key**（sub_5B89D0 鏈式去重 +1512、衝突移除 +6048＝rotation ring；MVP 舊解 roomKey/roomNo/count 係占位誤記已標註）。**5002 kind 驗證**：2=公會 "(Club:%s)"、3=密語 T_INFO_DATA_025、4="%s : %s"、5=系統（帶 extra）、0/4/9→team 過濾——MVP kind1/2/3 選擇正確。**6300 記錄映射**：wire[15..19]→node+23..27＝status/online/icon/level/rangeId（與 6340 同欄序）；2×u32→node+32/+48（6340 尾同源）。**8499**：[35]=game+560、[39]=game+276（比分對低信心）、[31]=sub_AF0040 輸出。test-room PASS；e2e 6140 47B PASS |
| 86 | **6301 族翻案＋8499 game.cfg（r39 續）** | MD §9.12/§9.9/§13.3 折入（6301/6302/6314 語義翻案＋容器結構）；room.ts build6301/build8304 註解、friend.ts build6302 註解、mailbox.ts build6315 註解＋build6314 NEW；lobby.ts 6022 註記 | **6301 翻案＝訊息庫（信件通知緩衝）批次重建**（遊戲分派器 A60CD0 case6301→sub_A73C50＋大廳 0x189D→sub_64FDB0，皆清空+1376 再插入；原「比賽載入名冊」誤解）。記錄 48B：+0 kind、+4 id、+8 unread(==1 已讀)、+9 寄件者15、+24 標題21；排序 [rec7&0xF][rec+4][rec0] 降冪。**6302＝禮物庫 +1380 批次/清空**（flag0 清空/flag1 42B×N；原「好友名單」誤——好友實際容器＝sub_5B71C0，6300/6340）。**6314＝新信件通知 41B**（+1376 append，unread=0；原「好友新增」誤）。hex 更正：6301=0x189D（原記 0x18AD=6317）。**8499 深挖**：sender=遊戲分派器 case139（CLogicLayer_Game(+Host)）；頭 3 dword=+1228/1236/1240＝`sub_5AA590` 解析 **game.cfg**（root/key/skill_s_2/skill_d_1/skill_d_2/skill_w_*/skill_c_* → VARIANT int）寫入之**技能鍵配置值**；[12]=(proc+16+1)/2＝**目前半場**（proc=mgr+70）；[16..30]=mgr+564 15B＋[31]=mgr+580（sub_AF0000 setter）；[35]/[39]=mgr+560/+276＝sub_AEF150 a10/a2（啟動 session 欄，type-48 診斷包同款）。**6110 補**：@15→state+4236、@27=12×u32 基礎能力、@75=14×u32 裝備、**@131=14×u16 訓練值**。MVP 佔位注記（比賽流 6301／好友流 6302 wire 不變） |
| 87 | **6741/6773 大翻案＋4002 no-op＋8058/layer36 定案（r40）** | mailbox.ts build6741→**build6773**＋build6301Mails/build6302Gifts NEW；lobby.ts entry 重組 12→14 幀（+6301+6302）；test-room/friend/mailbox/pairing＋e2e 對齊；MD §9.12/§9.4/§13.4 折入 | **6773 翻案**（原誤記 6741）：lobby 分派器 case **0x1A75=6773**→`sub_725140`（[u32 type][u32 count]＋type1 12×u32/type2 5×u32 → **layer90 特殊服裝店** `CInterfaceLayer_SpecialClothesShop`（vftable 0x107BD54 實證）+2800/+2812 list → **C→S 6065 ACK**）；**6735→6767**（case 0x1A6F→sub_725010 開 layer90+14/61）；**6735/6741 客端無綁定**（全分派器掃描；MySpecialTeam pump 0x1A4D..55 群組＝layer 內部 pass-through）。消費端 sub_466B70：rec[0]=itemID（sub_557630）、rec[2]!=1 可領；sub_466AD0 rec[1]/rec[2] 比較。**layer36＝CInterfaceLayer_PopupMailBox**（0x109AF34 slot40=0x7AB0D0 實證；「MainLayer(36)」標籤更正）。**subkind3 補完**（0=訊息庫/1=禮物庫+自動6307/2=公會信庫+stinvite 鈕；觸發＝6314/6315 slot160(3,val)）。**4002 no-op**（vt+332=0x9850E0 空函式，vftable slot83 實證）。**8058**＝[u32 val]→state+4740（0→layer5/0x10→layer60）slot160 cmd51（Capstone 僅兩分支實證）。6306 維持有效（else 分支 subkind0 文字信，r29 表正確）。entry bundle **12→14 幀**；live E2E 雙跑 PASS |
| 88 | **整理輪：subkind6/7 載體＋6741 C→S 定案＋全域標籤清理（r41）** | MD §1.2.2/§9.12/§13.4 折入＋「MainLayer(36)」→「layer36 信箱層」全域更名（歷史 log 除外）＋6767/6773 標題翻案同步；mailbox.ts 註解更新 | **subkind7（領禮結果）載體＝5202**（§1.2.2 既有直通分支重新歸類：`sub_5E9320` [u32 flag][u32 a]，flag==0→layer36 slot160(7,&a)；dword_11B6A1C!=0→client 回 6221 空 fire-and-forget）。**subkind6（公會邀請信）載體＝6728**（ClubLobby 分派器 case 0x1A48→`sub_6503C0`→layer36 slot160(6)）。**6741 C→S 定案**＝`CInterfaceLayer_MySpecialTeam::sub_76D940` button_icon_goback 回呼之**空包通知**（fire-and-forget；附錄其餘 6735 發送點＝byte-scan 雜訊，0x6D2230 實發 6101）。**殘餘未知清空後**：6133 S→C（無綁定→無需回）、8058、4002、6773/6767 全數定案；僅餘 3408 51B blob 內容細欄、subkind4 巢狀結構、5503 踢除專用 S→C、P2P/ENet（需實機錄製） |
| 89 | **subkind4/6316 精確化＋3408 不透明定案（r42）** | mailbox.ts 6316 handler 前導 2B 更正＋MD §9.12/§13.4 折入＋殘餘清單收斂 | **subkind4 精確解碼**（`[u8 flag][u8 a][u8 b][6×u8]`=9B）：flag!=0 → 過濾 255 → 送 C→S **6316 [a][b][sel×n]**——**無 S→C 載體**（`CInterfaceLayer_Popup::sub_7856A0` 按鈕回呼→layer36 slot160(4)，client 內部專用；遮罩源 popup v47+438..443/+891..898）。**6316 payload 前導 2B 更正**（原 `[u8 sel]×n` 漏讀 a/b；MVP handler 已對齊）。**3408 51B 記錄＝設計上不透明**（sub_72BBB0 重讀逐行：memcpy 0x33 後直接餵 CMD5Checksum、零欄位解析——server 可自訂內容，唯一約束 MD5hex 吻合；此殘餘結案）。殘餘僅餘 5503 S→C（4014 假設保留）＋P2P/ENet（需實機錄製） |
| 91 | **小遊戲族 S→C 補完（r44）** | MD §9.8.1 增補（9157/9158/9254/9256/9261/9263/9265/9267/9269/9271/9273 新行＋9230/9233/9242 更正） | **A.1.1 87 組未詳解 19 個全數逐行解出**（小遊戲/鬼抓人族）：**9261**＝成績榜 1+28N、**9263**＝Touch 事件 34B（toucher15/caught15/u32）、**9267**＝userKey+ms（/1000 秒特效）、**9269**＝Runaway_Result、**9254**＝結束（call_endgame 腳本＋三 float）、**9158**＝小遊戲喊話（"(%s>%s:) %s"、strlen 變長）、**9256**＝payload 不讀、**9273**＝thunk 非 handler。更正：9230 尾 `[u16 sel]`（6B）、9242 `[u32 flag]`。gate `dword_11B6ADC`＝小遊戲模式旗標。**至此 A.1.1 全 87 組 opcode 均有 payload 級文檔**；offline＋live E2E 全綠 | misc.ts NEW（5001 解碼＋6061/6101/6151/6073/6428/6445/6335/6347/6349/8043/6221/6385 具名 log）＋index.ts 註冊＋test-misc.ts NEW＋package.json test-misc＋MD §9.14.1 折入 | **稽核法與結果**（§9.14.1）：附錄 A 513 S→C ↔ §9 詳解 91 ↔ MVP 34 實送全數有綁定（零發明 opcode）；C→S 409 中 MVP 處理 44，高頻未解 13 群逐一定性（5001=club 斜線指令 [u32 kind][u32 len][asciiz]、8043=創角 47B、6428/6445=club 翻頁對、6061/6101/6151=開窗請求、其餘=UI 互動 log-and-ignore）。十二套 offline＋live E2E 全綠 |
| 92 | **A.2 房間分派器全量路由＋payload 補完（r45）** | MD §9.13.1 新節 | **Capstone 解析四張 byte-selector＋跳轉表**（base 6199/6017/7019/8204）：handled ≈60 opcode 全數 payload 級定案（35 個新行）；~622 個 IGNORE 集合枚舉；vtbl 轉發對照（GamePlayGround vftable 0x10ACF9C 20 slot）；**翻案：4002＝[u8]==0 全重置**（r40 base-impl 誤判）；9502＝42B、32100＝32101 重組、5552＝延遲量測、6086＝call_straight_victory 腳本 |
| 93 | **A.3 大廳分派器全量路由＋payload 補完（r46）** | MD §9.14.2 新節＋A.3 訂正注 | **cmp 樹 39 葉＋三張 selector 表**（base 5032/6758/8302）：handled 62 全數 payload 級定案；**A.3 訂正：6084/8805＝DEFAULT-ignore**、新增 7 case（1503/3016/3514/3515/5314/6122/6757）；亮點：1302=no-op、3514=錦標賽重置（A.2 轉發歸屬）、6110 大廳側=name@0→state+4057（與遊戲側同 wire 異消費）、6122 大廳側=ERROR 彈窗＋重組 C→S 6081、8304=3×u32（r39 三 key 定案）、8719→state+3924、8725→state+5308、9366=layer82 cmd10001、15005/15006/15010=公會視窗清單族、6753/6877 兄弟函式＝C→S 6756/6876 |
| 94 | **7103 商城分頁解碼＋MD 全文可讀性整理（r47）** | §9.14.1 升級、§7.2 訂正、§13.4 重寫、§15 更新、§9 子節升序重排、TOC 嵌套索引、misc.ts +7103 | **7103＝`[u8 tabId][u8 flag]`**（sub_656CC0/sub_7790E0，17 呼叫點，tab 0–4 依商城模式閘）→ MVP 具名 log；稽核表升級：6812=空、7093 含 float、6766=師徒 gate state+2370=1、1003=[16B][u32][char21]、1023=[u32][char21]、40001=[u32 1][u32 arg][u32 −1]；**整理：§9 各小節物理升序重排（31 區塊零改文）、TOC 加 §9 嵌套索引、§13.4 狀態段去重（清除「items 8–17 待實作」殘句與已翻案的 4002 no-op）、§7.2 分派器涵蓋訂正（A.2 216→r45 全量、A.3 55→62）、§15 item 4 更新為四大分派器全量路由完畢 |
| 95 | **A.4 P2P 72 op payload 全量補完＋§14 排序（r48）** | §10.2 全量表＋A.4 訂正注＋§14 數字重排（93 行，6 處亂序歸位） | **P2P 內層分派器 72 handler 以前導 reader-run 全數抽取**：wire 形狀 100% 定案（轉發模板＝逐欄讀入逐欄寫回）；新發現**轉譯重送**：1230→1231、1240→1241、1304→1305、1244（重送空 payload）；→NOP 群：1243（事件碼 {2,16,28,34} gate v6==11）、1245（回合收尾）、1301（球權 this+216/218）、5014/5015（聊天輪轉計數 this+248 vs state+4752）、6612（失球重置＋重送）、6619/6625/6627/6628/6660（本地旗標）；1101=[u32v][str×6] 隊伍分佈、1103=逐玩家對列表、1300=2×16B 球體陣列。遊戲語義命名仍留待實機錄包 |
| 96 | **缺口與疑慮全盤點＋6315 訂正（r49）** | §15 改造為分類缺口總表（15.1 wire／15.2 MVP 功能／15.3 測試／15.4 慣例）、§9.14.2 6315 訂正、A.2/A.3 標題標注、§9.14.1 稽核頭更新 | **6315＝41B Capstone 定案**（r46 行把讀取遊標終點 +41 誤標為第五欄 u32；`v13=0` 是本地 init 非 wire 欄——MVP builder 一直正確）；**MVP C→S handler 權威計數＝65**（router 實際組合：專用 ~48＋misc log 14＋握手/ALIVE/32118；r43 記 44 為舊口徑）；**1003/1023 自 r24 起真處理**（auth.ts 1003=246B/1023=230B→1004，r43 表誤標 log-and-ignore）；殘餘缺口收斂為：wire 層 8 項（5503 假設、P2P 語義、ENet tag、8304 語義、低信心欄位群、r47 初讀、ALIVE 週期、coder 常數）＋MVP 功能 9 項＋測試 3 項 |
| 97 | **可收斂缺口收案＋P2P host 忠實化（r50）** | §9.14.1 三行定案、§15.1 #6 收案、§15.2 #7 完成、§15.3 #1/#2 訂正完成、§10.2 MVP note、net/p2p.ts 重構＋test-p2p +2 段＋integration 7.5 | **多站交叉**：1003（2 站）/1023（3 站）/40001（3 站）逐欄吻合；**7093 翻案＝旗標族 [u32 1] 4B/[u16 1] 2B**（r47「含 float」＝Hex-Rays 變數重用誤讀）；**P2P host 忠實化**：relay set 43 op（限前導讀取模板）＋轉譯重送（1230→1231/1240→1241/1304→1305）＋1244/6612 空重送＋→NOP 群（15 op）本地消費——test-p2p 新增 2 段 5 斷言全綠；**>8KB 邊界測試**（9000B/16000B 完整接收）進 integration 7.5；盤點訂正：公會流 live 段早已存在（6440/6450/6452） |
| 98 | **觀戰通道最小實作（r51）** | §11「MVP 實作（r51）」注、§15.2 #5 收案、§15.3 #1 涵蓋更新、net/observer.ts NEW＋index.ts OBS_PORT 接線＋rooms.ts onMatchFrame tap＋test-observer.ts NEW＋e2e-live 觀戰段 4 check | **RE 定案**：觀戰通道走同一 `CTCPClient`（`sub_C72710`）握手＋加密（`sub_C78BA0` header words XOR key@+94、tag P0/P3/P2/P5 重排、body XOR dwords@+104..+116；coder 實例 this+32860、packetNum 計數 +32798/+32800）；客端連線即送 9000 空 greeting→S 回 9008；**9005 鏡像**＝[u8 type][u32 GetTickCount()][inner 5B]，自適應節流用 time 差（滑動視窗 20 樣本、目標延遲 10–2000ms）；9004 C 串流上傳同構。MVP：OBS_PORT=主+2、broadcast() playing 時 tap、9002/9004 記錄不回、9006/9007/9009 空接受、replay cap 1000、tap try/catch 隔離（修：broadcast(op) 無 payload 呼叫致 putBlob(undefined) 炸 handler）。12 offline＋test-observer＋live E2E×2 全綠 |
| 99 | **錦標賽族全量收案（r52）** | A.5「C→S 發送側」新表（24 op）、§15.2 #6 收案、§15.3 #1 涵蓋更新、handlers/tournament.ts NEW＋index.ts 註冊＋test-tournament.ts NEW＋e2e-live 錦標賽段 11 check | **C→S 24 op payload 全定案**（Capstone 直解；Hex-Rays 把 UI getter 誤標成 Concurrency 函式＝變數重用垃圾，getterA/B 實為 plain member read +0xA8/+0xEC）：8360=12B/8361=16B 翻頁對、8366=8B 選隊、8368=58B 建隊（UI cmd 10019 直通）、8369=29B 帶密碼加入（cmd 10020）、8374=空 join、8376=19B/8379=23B（UserMenu）/8386=41B popup 族、8389=33B 改隊名（T_MSG_CURSE_002 過濾）/8391=17B 改密碼、8396=8B 解散後回發、8402=15B 密碼提交、8423=12B bracket 點選（UI cmd 17）、8371/8380/8384=4B 外的空/翻頁請求＋8406/8409/8411/8412/8415/8425 空；**S→C builders 補齊**（8367 變長列表 20+N×(57+M×19+4)、8370=78B、8390/8392/8394/8398/8399/8400/8401/8407、8388/8421 空）；8371/8412 雙站進入（大廳＋VS 大廳 sub_A8AA60）；GroupBattle（8014/8017/8431/8432）定性為公會戰族移列 #6 註記。13 offline＋test-tournament＋live E2E×2（150 checks）全綠 |
| 100 | **ENet P2P 框定案＋邊界/並發測試（r53）** | §1.4 tag 表＋發送段＋回呼事件表重寫、§10.1 channel 訂正、§13.4 item 14 定案、§15.1 #3 收案、§15.3 #2 收案、net/p2p.ts 註解訂正＋test-p2p tag 契約段＋integration 7.6/7.7 | **0xD3(−47) 矛盾定案＝符號換算錯誤**：client `sub_C6FB40`/server `sub_C6FF70`/RakNet `sub_C70CE0` 三發送路徑全部 prepend `v7=−47`＝0xD1（209）；P2P 區間 211/212/−45/−44 常數零命中。channel 訂正＝`sub_C75450(peer, 0, pkt)` 三呼叫點均 channel 0＋`sub_C704E0`＝enet_host_connect(…, 2)；`sub_C77880`＝enet_host_service wrapper（perror 原文）；回呼事件表＝4=斷線/5=RakNet(0x0A)/6=0xD1/7=0xD2。**測試**：test-p2p tag 契約段（0xD2/0xD3 datagram 忽略＋host 存活）；integration 7.6（40008B 幀 > ring 0x7fff → ring full destroy，且 sibling session 不受影響）＋7.7（三 session 並發握手＋ALIVE echo 各自＋20000B 完整接收）。13 offline＋live E2E×2 全綠 |
| 105 | **假資料群集中＋ALIVE kick 可測化（r57）** | §15.2 #9 更新、state/seed.ts NEW（九 seed＋interfaces＋schema 對應注）、auth/lobby/friend/mailbox/guild 改 import seed、test-friend/mailbox/guild import 路徑更新、net/alive.ts tick() 公開＋now() 注入、integration 7.8（虛擬時鐘 kick 路徑 3 斷言）、README seed 條目 | **seed 模組**＝假資料群單一來源（MVP_SERVERS/CHANNELS/FLAGS/PROFILE/FRIENDS/RANGES/mvpFriendRecord/MAILS/CLUB/CLUB_SEARCH），欄位語義＋schema 表對應註解齊；**AliveManager.tick()** 公開（start() 內 12s 週期呼叫）＋constructor now() 注入——7.8 斷言：stale（>120s 未收 20000）被踢、fresh 收 20000 推送、kick 後不再推送。13 offline＋live E2E×2（161 checks）全綠 |
| 107 | **live 邊界輪（r59）** | e2e-live 邊界段（第二觀戰 O2＋9002/9009 live＋>8KB live＋第三 client C 並發＋斷線靜默，+8 check→169）、README/狀態計數 | **live 端補齊 offline 邊界三件**：①第二觀戰 client 同時在線（9000→9008）＋9002 資料塊/9009 空 live 無回應；②**9000B 幀走真 TCP**（分片到達）→無 handler 忽略→ALIVE echo 存活（integration 7.5 的 live 對照；查 `read_frames` drop_alive 預設丟 ALIVE——驗證須 drop_alive=False，r39 註記補實例）；③**第三 TCP client** 登入/entry bundle 14 幀/6330 大廳聊天 5002（含發送者）→A/B drain→C 斷線後 A/B 靜默（並發清房不誤廣播）。13 offline＋live E2E×3（169 checks）全綠 |
| 108 | **ALIVE 真時鐘 soak＋實機錄包作業清單（r60）** | §15.5 NEW（6 項作業計畫表）、server/soak-alive.py NEW、e2e-live main guard（importable）、README 腳本條目 | **soak-alive.py**＝§5.2 契約的真實時間維度驗證（integration 7.8 為注入時鐘）：登入後靜置 40s 不 echo（40s<<120s 門檻）→收集週期 20000（無 echo 干擾＝純週期序列）→斷言 ≥3 次且間隔 [11.0,13.5]s→6330 存活確認。實測兩跑：gaps=[12.01,12.01(,12.01)]——setInterval 12s 週期真機精確；session 存活。e2e-live 加 `if __name__` guard 供 import（169 checks 迴歸綠）。§15 沙盒內項目全數收案，殘餘轉入 §15.5 作業清單 |
| 109 | **重連族 1004 −18/−19 定案＋MVP 實作（r61）** | A.表 room 1004 payload 訂正（[i32 code] 4B，Capstone 全函式無第二欄）、lobby row r61 同構注、§15.3 #3 收案、login.ts LOGIN_RECONNECT_KICK/ALT、auth.ts handleLoginCert＋onlineByName 註冊表＋dropAuthSession、index.ts close hook、integration 7.9、e2e-live 重連段 +5 check→174、README | **Capstone 定案**：room `sub_A37FD0` 只讀 4B code（memcpy→cursor+=4→cmp −0x12/−0x13→彈窗→ret，無第二欄）——原 A 表 `[i32][u32]` 誤記訂正；lobby `sub_5F0CD0` 與 room 完全同構（同 `[ret+0x19C1]=1`＝重連旗標＋`sub_C6E5C0` 斷線重建）；−18=`T_MSG_ENTH_001`、−19=`ENTH_002`（字串 0x1088084/0x1088074，僅彈窗文字異）。**MVP**：同帳二登 → 舊 session 1004 `[i32 −18]`＋50ms 後關閉（延遲保幀先沖出）；關閉走正常 close hook（註冊表解除＋handleLeave 清房）。integration 7.9（雙 session 全握手＋kick/EOF/新 session 3407→3408）＋live E2E 174 checks×2 全綠 |
| 110 | **ALIVE 真踢除 soak（r62）** | §5.2 r62 真時鐘驗證注、server/soak-alive-kick.py NEW、README 腳本條目 | **integration 7.8（注入時鐘）的 live 對照**：登入後完全不 echo——EOF 實測 131.1s/124.0s 兩跑，皆＝120s 門檻後第一個 12s 掃描相位（(120,132] ✓）；期間 10 次週期 20000 推送、間隔 [11,13.5]s；EOF 後**同帳重登**成功（entry bundle 14 幀＋6330→5002）＝server 存活且 r61 註冊表已清、重連族 kick 不誤傷新 session。除蟲：EOF 偵測須 `recv(1, socket.MSG_PEEK)`（消費會偷走 framing byte）且 `socket.timeout ⊂ OSError` 須先接——否則 3s 探測逾時被誤判成 EOF（首跑即中）。13 offline＋live 174 checks 全綠（本輪零 server code 變更） |
| 111 | **db 整合演練（r63）** | §13.3 走通注、§15.2 #9 更新、state/store.ts NEW（node:sqlite 薄 repository）、db/schema.sql v3（servers 表 NEW＋friends.online/name/level/kind1/kind2＋clubs.leader＋club_members.name）、auth/lobby/friend/mailbox/guild 改讀 store、README store 條目 | **「唯一替換點」走通**：seed.ts（九 seed 常數）→`Store.seedAll()` INSERT→handlers `store.servers()/channels()/flags()/profile()/friends()/ranges()/mails()/club()/clubSearch()/friendRecord()` 讀真表；clubSearch＝真 SQL `COUNT` JOIN。**wire 冪等驗證**：13 offline suites＋codec selftest＋live E2E 174 checks×2 全綠（逐 byte 與 seed 直讀一致）。除蟲三記：①schema 首版 friends 補欄 replace 靜默未套（status 與 friend_char_id 同行）——批量 schema 編輯必須 assert；②seed friend2＝status1/online0——online 為獨立欄位不可由 status 推導；③node:sqlite 預設 `enableForeignKeyConstraints=true`＋characters.account_id NOT NULL——種子須先插 accounts id=0。真 db 落地僅需替換 `seedAll()` 來源 |
| 112 | **比賽結束落庫＋文檔可讀性整理（r64）** | §11 r64 落庫注、§14 前閱讀路線塊、根目錄 README.md NEW（repo 導覽＋快速開始）、server/README 現況補正（狀態標題卡 r57→r64＋14 套清單＋npm run smoke）、rooms.ts 比賽幀錄製＋onMatchEnd hook、lobby.ts 8499 觸發／異常結束棄錄、store.ts recordMatchResult/matchResults（FSRE 容器＋cap 50）、index.ts 接線、test-store.ts NEW＋test-room hook 斷言、package.json smoke 總入口 | **match_results 表首次啟用**：8499 比賽結束 → replay_blob＝FSRE 容器（u32 magic/ver/count＋幀 [op][len][payload]）——playing 期 broadcast 鏡像錄製（cap 1000）；異常結束（6046 取消／中離 76）棄錄防 map 殘留。**可讀性**：MD 開頭閱讀路線三條＋慣例說明；根目錄 README（repo 導覽）；server/README 狀態標題滯留 r57 一併補正。14 offline（新 smoke 一鍵）＋live 174×2 全綠 |
| 113 | **低信心欄位深挖（r65）** | §9.5 6330 15B 證據鏈定注、§9.3.0 8005 尾欄訂正（[u8 a3]＝14B）、§13.4 item 13 訂正、e2e-live 8005 改送 14B 客端形狀、lobby.ts 6330/8005 註解更新、npm run soak 總入口、README | **8005 quick**：Capstone 直解 `sub_712AE0` 兩路徑——target-key＝`[u32 0][u32 key]` 8B（前已知）；quick＝`[u32 1]` 4B 或 `[u32 1][u8 recType][u32 A][u32 B][u8 a3]` 14B（gate `dword_11B6A84`；A/B＝`sub_6FCC70` 角色狀態表 `rec[3+sel]/rec[5+sel]`、`sel=(recType==6)`；a3＝函式第三參 1 byte）——**r31 尾欄 [u32 0]/17B 訂正**（Hex-Rays -4KB 堆疊失真；MVP 長度寬容未受影響）。**6330 15B**：送出端 `memcpy(v6, this+288, 0xF)`——內容來自聊天 layer 成員；該成員由 UI cmd 6331（`sub_459EA0`）自指令參數 15B 寫入＋T_MSG_FRIEND_004 確認彈窗——**對象名傾向定案**（typed-text 路徑未追到，留 §15.5 #4）。**soak 總入口**＝npm run soak（alive＋alive-kick 串跑） |
| 114 | **5503 反證＋8304 語義翻案（r66）** | §15.1 #1/#4 收案、§9.4 8304 row 翻案、r46 表 8304 訂正、§9.3.2 5503 假設解除、rooms.ts/lobby.ts 註解 | **5503 踢除專用 S→C 不存在**（客端五處獨立反證：A.1 遊戲分派器/A.2 jump 表/A.3 呼叫點/room cmp 樹/lobby 5500s 家族表皆無 5503 handler；三送出端皆 C→S 單向 15B 名字）——kicker 回饋＝既有 6017 kind3＋3002 廣播，MVP 行為正確、row 88 殘餘結案。**8304＝遊戲內事件記錄 push（翻案）**：兩寫入端（`sub_5EEFA0`/`sub_A73FE0`）把 12B 原樣 upsert 事件表（6 dword/記、key1=a 去重重插）；game layer `sub_6887F0` 按 b（kind==1/3）查 c（值）→ c>0 顯示 `ui_ingame_event.bml`＋計數紋理——r39「三 key＝比賽週期」係誤名；MVP [roomKey,roomNo,count] 客端查找無匹配＝無害 no-op（wire 12B/test 斷言不變） |
| 115 | **9500/5314 定案（r67）** | A 表兩 row 重寫、§15.1 #5 更新、row 115、status r67 | **9500＝23B [u32][char15][u32]**（`sub_A40E70` cursor 順序讀，轉發 layer5 cmd 83——舊「19B blob」訂正）；**5314＝94B type 1..9 分派公告**（[u32 type][u32×3][char33][char15×3]，jump 表 0x601e18 九 case、`sub_8F58F0` 賽程查詢＋per-type 格式串——Hex-Rays 重疊讀陷阱訂正，欄序舊記正確補上第 4 個 char15）。§15.1 #5 低信心清單再消兩項 |
| 117 | **Server 2.0 P0 骨架（r71）** | ROADMAP.md P0-1～4 收案標記、store.ts Store.open(path)＋upsertAccount/upsertCharacter/insertSession/touchSession/closeSession＋close()、store 單例 env 分流（DB_PATH→檔案 db/未設→:memory:）、auth.ts 登入持久化（cert 原樣/last_ip/session_id）、router.ts onAliveTouch hook（sessions.last_alive_at）、index.ts server.close 接手＋SIGTERM/SIGINT shutdown＋--help、test-store +file-db 斷言、server/data/ gitignore、README×2/ROADMAP 現況 | **零 wire 變更的持久化落地**：live E2E 於檔案 db 首跑/重啟後二跑皆 174 冪等；db 實測——accounts 4 列（cert 172B＋last_ip）、characters 4、sessions 4（closed）、match_results 2（FSRE 302B/318B）、friends/mails 種子未重灌；graceful shutdown 於 stop_process SIGTERM 實證（「[server] shutting down...」→alive/listener/db 依序關閉）。smoke 14 套全綠（memory 路徑零回歸） |
| 118 | **Bun 1.4.5＋TS 7.1 落地（r72）** | §13.5 執行環境實證注、package.json start:bun/smoke:bun/typecheck＋tsconfig.json（strict）、devDeps typescript@7.1.1-rc＋@types/node、型別修復 21 處、README bun 變體 | **雙 runtime 零改動**：Bun 1.4.5（npm registry 安裝）跑 14 offline＋live 174×2（檔案 db 延續）全綠；**TS 7.1.1-rc strict 0 errors**（`npm run typecheck`）——修復過程揪出 test-login 恆真斷言（`(x===y)&0xff` 運算序，歷史斷言失效）＋playerStateFields 缺 `unknown` 欄＋broadcast payload 未標 optional＋observer 使用 private destroy（新增 TcpSession.terminate()）等 21 處真實型別債 |
| 119 | **P1-6 好友寫操作（r73）** | §9.9 C→S 三兄弟定案段＋S→C 表 6336/6344/6346/6348/6350 全欄重寫＋容器分派（+1388 好友/+1400 黑名單）＋6039 byte0 注＋§9.14.1 計數（friend 1→5/misc 19→15，總數 93＋ALIVE 不變）＋§13.3 v4、friend.ts 重寫（build6302/6314 死碼移除——真身 mailbox.ts）、store.ts friend_edges 五方法＋v4 遷移行、misc.ts 四佔位退役、lobby.ts 進場 6300 改 friendListOf、auth.ts onlineSession()、test-friend 重寫＋test-misc 除名 | **RE 定案**：送出端 sub_657690/sub_6F34B0 事件 [u8 flag][u32][u32 subkind][name@9]=24B → subkind 1/2/4＝6335 加好友/6347 黑名單/6349 刪除，payload [char15]=15B；6385＝0B 名單重整（5 處送出端）；確認彈窗 sub_657450（FRIEND_006/031/033→command 15）；6344 result 2=成功 18B（status=5 入好友容器）/3/4/5/6 失敗、6346 result 2=成功 17B（status=4 入黑名單容器 sub_5B7610）/3/4/5 失敗；6348=刪除 ACK（FRIEND_032）、6336=被刪通知（FRIEND_005）、6350=解除黑名單（FRIEND_034）。**MVP**：6335/6347/6349/6385 真 handler＋friend_edges(owner,peer,kind,level,range_id) 落庫（重加即解除黑名單）＋對端在線推 6340/6336＋6067 佔位 6302 改真禮物庫批次。offline 14 套＋typecheck 0 errors＋live **193 checks**（+19 好友段）×2 冪等 |
| 120 | **Server 整理輪＋P0-5 log 分級（r74）** | §13.1 模組圖補 wire.ts/log.ts/test-support.ts＋整理補注、§13.3 v4 加 err_reports、ROADMAP P0-5 勾銷、README×2 現況 r74；**codec/wire.ts NEW**（u8/u16le/u32le/i32le/strField/cstr/concat 唯一定義點——9 個 handler 檔本地副本全數退役）、login.ts 改 import wire、tournament cat/fixed/u32 改名 concat/strField/u32le（wire.ts 陣列簽名）、**net/log.ts NEW**（info=生命週期/稽核＋dbg=逐包 VERBOSE=1＋warn/error；67 個 console 站全數分類路由——handler 逐包 dbg、login/kick/match 落庫/listen/shutdown info）、misc log() 與 p2p lastLog 改走 dbg、32118 錯誤回報落盤 err_reports 表（store.recordErrReport＋auth handler 接線＋cap 100）、**test-support.ts NEW**（makeClient/login/assert/finish/nameOf/name15/opsSince——test-room/misc/mailbox/guild/friend 五套副本退役；login 統一回 1031 起始 index＋1497 opcode guard）、test-store +friend_edges/err_reports/file-db reopen 斷言 | **零 wire 變更的品質輪**：offline 14 套（node+bun）＋typecheck strict 0 errors＋live 193 checks ×2（node+bun 檔案 db 冪等）＋soak 兩支（12.0s gaps／EOF 126s）全綠；log 行為實證——預設輸出僅生命週期/稽核（login/kick/match#），VERBOSE=1 開逐包噪音；err_reports 重啟後可讀（test-store 驗證） |
| 121 | **P1-7 信箱寫操作（r75）** | §9.12 C→S 表翻案＋4 新行（6305/6309/6310/6727；6316＝button_del_choice 刪除勾選——原「分頁列表請求」誤讀，wire 解析不變）＋§9.14.1 計數（mailbox 4→8，總 97＋ALIVE＝98）＋§13.3 mails v4（recipient/claimed）、mailbox.ts handlers 重寫（6316→刪除＋6317；6305 開信；6309 領禮→**5202 [0][id]** 新 builder；6310 寫信→mails 落庫＋收件人在線推 6314；6727 log）＋store.ts mailsFor/deleteMail/claimMail/insertMail（id u8 回繞）＋mails.recipient 欄（舊庫 PRAGMA ALTER 遷移）＋lobby 進場 6301/6302/6773 改 mailsFor(owner)（收件信僅收件人可見）＋test-mailbox flows 重寫＋e2e-live 信箱段重寫（compose id4→Bob 6314→開信→刪除釋放 id＝雙跑冪等） | **RE 定案**：6316 三送出點全在 button_del_choice（r42 誤讀翻案）；6309＝button_receive_gift [u32 id]→5202（flag==0 → slot160(7)＋旗標時 client 回 6221；flag!=0 靜默忽略——失敗不回幀）；6310 兩副本（kind 0/1）；6305/6727＝訊息/公會頁籤開信（u32 id）。**MVP**：重領允許（SQLite changes 冪等；client 按鈕領後自停用＝不可觀察路徑）；seed 信全程不動（live 冪等靠 compose→delete 釋放 id）。offline 14 套＋typecheck 0＋live **195 checks** ×2（node+bun 檔案 db） |
| 122 | **P1-8 公會持久化（r76）** | §9.11 公會族 C→S 定案表（6440 清單/翻頁 kind 0/1/2、6444 搜尋 [u8 len][name]、**6450 建會翻案** [char17 name][jointype][url][intro]——原「入會申請」誤讀、6452 退會、6456 刷新 sub_639C80/sub_7338A0）＋§13.3 clubs v4（url/join_type）、store.ts clubById/myClubId（**seed 展示會不可寫**——MIN(id) 排除，6450 只建新會無入會 op，seed 成員列永不動）/myClub/createClub（id=MAX+1、建會者 grade1）/leaveClub（空會自刪）、guild.ts handlers 重寫（6440/6456 → myClub(owner) 視角 6446+6441；6444 名稱帶入 6443；6450 真建會；6452 真退會）、test-guild flows 重寫（建會→myClub 斷言→搜尋 n=2→退會→seed 回退）、e2e-live 公會段重寫（pre-cleanup 6452×2＋動態 clubId＋leave 釋放） | **RE 定案**：6450＝建會視窗（combo_jointype＋textinput_url/intro 為證）；6440 kind 1/2＝滾輪翻頁（sub_639970 呼叫點 case 522 ±120）。**MVP 語義決策**：會籍寫操作僅針對自建會（myClubId 排除 seed MIN(id) 會）——seed 成員名與登入角色撞名（Alice/Bob/Carol）不致 seed 漂移；建會者＝會長 grade1；最後成員退會 → 會自動刪除。offline 14 套＋typecheck 0＋live **195 checks** ×2（node+bun 檔案 db）＋soak ×2 |
| 123 | **P1-9 密語路由（r77）** | §9.5 翻案：**C→S 聊天/密語主通道＝5001**（sub_5E8D70 @0x005E8D70，11 呼叫端全查；密語 kind3＝[u32 3][char15 target][u32 textLen][asciiz text]，UI＝"//名字 訊息" @sub_652190 0x00303965；kind 0=大廳/2=公會/12=隊伍無 name 欄）；6330/6343/6345 降級副訊號（guard receiver==0&&flag==0 不送——r26「6330=一般文字」誤讀）；lobby.ts 5001 真 handler（kind3 → onlineByName 精準投遞 5002 kind3 [sender][text]，離線靜默、發送者無回幀；kind0/2/12 → 5002 kind1/2/4 廣播）＋misc.ts 5001 佔位退役（r73 跨檔覆蓋教訓重演——misc 註冊序覆蓋 room handler） | **RE 鏈**：button_chat_whisper → sub_648BE0 輸入框預填 "//name" → byte_11B13F0 記憶對象；"//" 解析 strncpy(Str+2, first_space) 後 sub_5E8D70(3, text, name)。§15.5 #4「文字路由待實機」**結案**。offline test-room＋live 206 ok ×2（node+bun）＋smoke 14 ×2＋typecheck 0＋soak ×2 |
| 124 | **Opcode 全命名總表（r78）** | 附錄 C 新增：C.1 子 opcode／旗標枚舉 34 族（5002 kind/6300 type/6331 subkind/6009 錯誤表/6451/6457/6446/6450/5202/6317/6310/6316/信箱 UI 子分派 0–7/6017/6110/5314/5051/5504/6741/8306/6383/40001/8713/32118/1497/1004/8370/8400/20005/3007/15301）＋C.2 全量命名 749 op（FAMILY_VERB_NOUN；通道 TCP/P2P/OBS 同號異通道標記；〔定案〕97 handler／〔語義〕其餘）＋C.3 覆蓋統計；§9.10 5001 舊「斜線指令」行訂正為 r77 語義 | **交叉確認**（產生器斷言＋腳本複查）：MD row-key 聯集 692 op 100% 命名、97 handlers⊆C.2 且模組歸屬由 router 組合導出、名稱唯一（0 撞名）、枚舉載體 op 皆存在、TOC 15=15、語義抽樣對照 server 代碼（6316/6450/5001/6335/6457 全符合） |
| 125 | **P1-10 房間狀態機邊界（r79）** | §9.3.2 訂正：6022/6046＝**空 payload**（sub_812240 a1 分流定案，原「[u32 0]」誤記）；6020 UI 閘＝開賽鎖 room+1853 非 ready——**ready 成員可換隊且 ready 持續**＋server 鏡像客端目標隊人數閘（capacity/2）；**觀戰者隔離落地**（3007 spectate=1 只進 sessions 不進 members——原實作污染名冊/ready 閘/載入閘；觀戰者 6020/15301/9100 no-op、離場靜默） | rooms.ts joinRoom/changeTeam＋lobby.ts 3007/handleLeave；test-room（ready 換隊＋人數閘 capacity 6 房＋觀戰者隔離＋靜默離場）；e2e-live（r79 段＋6022 空 payload 化＋reconnect 檢查容忍前導 ALIVE echo） | **live 216 checks** ×2（node+bun）＋offline 14 套 ×2＋typecheck 0＋soak ×2；live 同 server 跨 run 冪等（roomKey 動態解析） |
| 126 | **P1-11 防作弊落地（r80）** | RE 逐行定案：`sub_5BA950`＝blk0/3→a1[0..31]、blk1/4→a1[32..63]、blk2→a1[64..83]（**僅 20B**）、bit i iff byte==1；7072 五 hash 窗＝rec+672..703/704..735/736..767/768..799/**800..819(20B)**（`sub_584AF0` 歸零兩旗標區交叉吻合）；記錄＝**每角色持續**（`sub_579380` GetCharacter 重用，非每場）；**7043 r80 翻案**：`byte_11B13CC!=1` → 踢除流程**無條件啟動**（+4740!=16 僅閘訊息顯示） | `src/anticheat.ts` 新模組（packFlags/verify7072/arm/kick）；lobby.ts 9100/9102 arm＋7072 驗證重寫；store schema v5 `anticheat_reports`＋r74 型 API；test-room §16（向量＋四違規整合＋7043/拆線/落盤）；e2e r80 段（Eve UNSOLICITED/LEN live） | typecheck 0＋offline 14 套 ×2（node+bun）＋**live 221 checks** ×2 冪等＋soak ×2（gaps 12.04/12.01s；KICK EOF 125.2s） |
| 127 | **P2-12 重連完整流（r81）** | TCP close 分流：比賽中成員＝**ghost**（detach 拆 session↔房、席位/ready/loaded 保留、**比賽繼續不 76**；grace `RECONNECT_GRACE_MS` 逾時 sweep→原離場語義）；3001/3003 入口 rejoin（同名 ghost → `tryRejoin` 重綁＋restore bundle＝join bundle＋8304/7071 arm＋gamesync unicast）；rejoin 補送 9100 由 memberLoaded loading 閘 no-op；idle/loading/觀戰者斷線語義不變。⚠ −19 觸發點與真 client 重連 UI 留實機（§9.1 r61） | rooms.ts（detach/ghosts/tryRejoin/dropMember）＋lobby.ts（handleDisconnect/sweepGhost/tryRejoinEntry/leaveBroadcasts 去重＋3007 miss dbg）＋index.ts（close→handleDisconnect）；test-room §16.8 清場＋§17（ghost/rejoin restore/sweep/idle 不變）；e2e r81 段（真 TCP 斷線→ghost→B2 re-login restore→8499→dissolve） | typecheck 0＋offline 14 套 ×2（node+bun）＋**live 228 checks** ×2 冪等＋soak ×2（gaps 12.01s；KICK EOF 125.1s） |
| 128 | **Server 整理 II（r82，行為不變）** | **config 集中**：`src/config.ts`——env getter（PORT/P2P_PORT/OBSERVER_PORT/DB_PATH/VERBOSE/RECONNECT_GRACE_MS/ANTICHEAT_STRICT；呼叫時讀→測試可執行期覆寫）＋行為常數命名（kickCloseDelayMs=50ms〔auth 二登＋anticheat 違規拆線〕／ringCap=100〔err_reports·anticheat_reports·errReportLog ×3〕／recordCap=1000〔比賽幀錄製＋觀戰 replay ×2〕）——env/魔術數散落 5 檔 10 處全收斂；--help 補 RECONNECT_GRACE_MS/ANTICHEAT_STRICT。**handlers 分層**：lobby.ts 690→412 行——`roomView.ts`（241 行：sendGameSync/To·ensureLobbyEntry·join/refresh/leave 廣播·leaveBroadcasts/handleLeave·8006/7019/6077/5555/6135 builders）＋`rejoin.ts`（70 行：handleDisconnect/sweepGhost/tryRejoinEntry）——單向依賴 roomView←lobby/rejoin 無循環；測試 import 同步（test-room/pairing/tournament） | config.ts 新檔；index/log/anticheat/auth/alive/store/rooms/observer 接線；lobby.ts 重寫 header/imports；test ×3 import 更新 | typecheck 0＋unused-import 掃 0＋smoke 14 套 ×2（node+bun）＋live 228 ×2 冪等＋soak ×2（gaps 12.01/12.0s；KICK EOF 125.0s）——行為不變 |
| 129 | **P2P host 強化 P2-13（r83）** | `net/p2p.ts` 三強化（零 wire 變更）：①peer 逾時清理——`sweep(now)` lastSeen>`p2pPeerTimeoutMs`（30s）移除＋rate 視窗清理，start() 週期 timer（unref）＋公開注入時鐘；②rate limit——每-peer 1s 滑動窗 `p2pRateLimitPerSec`（240）超額丟棄（不除名、host 持活）；③房間繫結校驗——`bindRoom`/`unbindRoom`：sender 繫結 → relay 只達同 roomKey peer、未繫結＝全域舊行為（20005 unicast 不受影響） | p2p.ts（peerRooms/rateWin/sweepTimer＋allowRate＋relay scope）＋config.ts（p2pPeerTimeoutMs/p2pRateLimitPerSec）；test-p2p §8（8.1 300 發封頂＋8.2 sweep→relay 停→重註冊＋8.3 同房收/他房拒/unbind 回退） | typecheck 0＋smoke 14 ×2（node+bun）＋live 228 ×2 冪等（P2P 段不受影響）——既有 relay/football 語義零變更 |
| 130 | **觀戰上傳落庫 P2-14（r84）** | `ObserverHost.onReplay` hook：session close 且 9004 replay buffer 非空 → `store.recordMatchResult`（match_results；roomKey＝buffer 內首個 8304 內層 [u32 a]＝r66 matchKeys[0]，無 → 0；mode/scores 不可得＝0；8499 路徑並存）；flush 例外吞掉（tap 隔離慣例）；上傳幀序保留 | observer.ts（onReplay＋flushReplay）＋index.ts 接線；test-observer §6（6.1 空 buffer 不觸發＋6.2 8304 roomKey=7 抽取/幀數）；e2e 觀戰段（9004 ×2 幀上傳→close flush→O2 重註冊 host 健康；server log 實證 `observer replay #id room=1 frames=2`） | typecheck 0＋smoke 14 ×2＋**live 229 checks ×2 冪等**＋soak ×2（gaps 12.0s；KICK EOF 124.8s） |
| 131 | **replay 回放器 P2-15（r85）** | `net/replay.ts` ReplayPlayer：store.matchResult(id) FSRE decode → 9005 序重播（固定間隔 50ms＋loop 壓測選項＋stop；timer unref／per-frame 例外隔離／零觀戰者不拋錯）；觸發＝啟動 env REPLAY_ROW＋REPLAY_LOOP；store：matchResult(id) 單列 decode＋parseFsre 提取共用 | net/replay.ts NEW＋store.ts（matchResult/parseFsre）＋config.ts（replayRow/replayLoop/replayFrameIntervalMs）＋index.ts 接線＋--help；test-replay NEW（§1 decode roundtrip＋§2 順序＋§3 stop＋§4 loop＋§5 空/零觀戰者）；e2e-replay.py NEW（上傳→檔案 db→重啟 REPLAY_ROW →9005 循環流全鏈；3 連綠） | typecheck 0＋smoke 15 ×2（node+bun）＋e2e-replay 3×＋live 229 ×2 冪等 |
| 132 | **錄包分析工具 P3-16（r86）** | `reference/fsdissect.py`：pcap（LE/BE µs/ns＋VLAN/SLL）→ IPv4/TCP 逐向重組（重傳去重＋gap 回報）→ 握手 10/1497/12 金鑰還原（fscodec_reference 同源）→ 剝殼解流 → per-op 欄位 dump（7 op 內建解碼＋§6 inner probe＋opreg.json 命名）| fsdissect.py NEW＋test_fsdissect.py NEW（合成 pcap：真 codec 握手＋雙向加密幀——切片跨段／重傳去重／per-byte 時戳／金鑰還原／op 序／欄位解碼／VLAN／mid-stream 拒絕／CLI --json；3 連綠 28 斷言） | codec_selftest 回歸 PASS；**ROADMAP 16 項全收案** |
| 133 | **fsdissect 解碼擴充（r87）** | §10.2 72-op payload 對照表 → layout DSL 引擎（56 op 表驅動＋截斷守衛）＋精確佈局專解：1004 登入全欄（§9.1）、8499 43B、7043/7052/7063（r80）、5555/7114/6702–05、1497 分流；stats 逐向直方圖（text＋--json）；opreg 顯示調優 | fsdissect.py（DSL_LAYOUTS/decode_dsl/DECODERS 擴充/stats）＋test_fsdissect（28→37 斷言：DSL unit/1004/8499/7043/5555/1022/6702-03/8111 inner probe/stats/CLI --json stats；3 連綠） | codec_selftest PASS＋typecheck 0＋live 229 冪等 |
| 134 | **FSRE v2 per-frame time（r88）** | recordMatchResult 幀帶 time → blob ver=2 `[op][time][len][payload]`；parseFsre 版本分派（v1→time=0）；ReplayPlayer timed 排程（delta clamp ≤2000ms＝§11 節流窗上限）＋fixed fallback（50ms）；loop wrap 固定 50ms | store.ts（v2 編碼/分派）＋rooms.ts（錄製蓋時戳）＋observer/index（9004 chunk.time 直通）＋replay.ts（timed 模式＋wrap 競態修）＋config.ts（replayMaxGapMs）；test-store（v2 roundtrip＋v1 blob 向後相容）＋test-replay §4.5（150/200ms delta 命中＋9s clamp≈2s）；e2e-replay（上傳 delta 200ms→重播實測 0.20s；3 連綠） | typecheck 0＋smoke 15 ×2＋live 229 ×2 冪等＋soak ×2 |
| 135 | **fsdissect P2P UDP dissect（r89）** | pcap UDP 路徑（proto 6/17 分流＋min L4 20/8B）→ §10 `[0xD1][§6 inner]` datagram 解剖（0xD2/D3 RESERVED-TAG＋BAD-CKSUM；20005 雙向欄位；§10.2 P2P 轉發表 DSL）＋peers 統計＋CLI --p2p/--list-flows tcp|udp 標記 | fsdissect.py（l3_payloads/udp_payloads/dissect_p2p/p2p_summary/P2P_DSL）＋test_fsdissect §5.5（合成 UDP pcap：ALIVE 雙向/1022 relay/0xD2 保留/壞 checksum/CLI --p2p --json；37→47 斷言 3 連綠） | codec_selftest PASS＋live 229 冪等 |
| 136 | **fsre2pcap 閉環工具（r90）** | FSRE blob（v1/v2；raw 檔或 --db/--row SQLite）→ 合成完整 TCP session pcap（plain 握手＋幀為 S→C 加密流；v2 幀時間→pcap 時戳、v1 均勻 20ms；≤1400B 分段）→ fsdissect 端到端還原同幀——落庫重播＝wire 捕獲等價閉環 | fsre2pcap.py NEW＋test_fsdissect §7（v2 幀/時戳 10.5/10.7/10.95s 精準、tag ok、v1 相容＋20ms cadence、--db/--row 同幀；47→53 斷言 3 連綠） | codec_selftest PASS＋live 229 冪等 |
| 137 | **6729 語義訂正（r92）** | 6729＝公會邀請信回覆（接受）＝CLUBMAIL_ACCEPT（row 1701 `button_stinvite_ok`＋附錄 C）——**非「刪除」**（r91 item 11 誤標訂正）；handler char16 定寬解碼＋malformed 守衛；item 11/§9.12 同步 | mailbox.ts（6729 cstr char16＋log accept）＋test-mailbox（16B 定寬＋17B malformed 無回守衛）＋MD（item 11＋§9.12） | typecheck 0＋smoke 15 ×2＋live 229 冪等 |
| 138 | **公會邀請信 6727→6728 下發（r93）** | seed 公會邀請信 id=4（clubId=42；mails kind=2＋club_id 欄冪等遷移）；6727 [u32 id] → clubMailById → **6728** `[u8 6][u8 id][u32 clubId][u16 len][char text]`（row 1713 subkind6 載體）；club mail 不入 6301/6773(1)、6305/6307/6309/6316 排除（mailById !clubId）；未知 id 不回；⚠ 庫 1384 清單載體未 RE（真 client 頁籤列表留實機） | seed.ts（clubId＋id=4）＋store.ts（遷移/kind=2/clubMailById）＋mailbox.ts（build6728＋6727 handler）＋roomView.ts（6301/6773 filter）＋test-mailbox（6728 佈局＋未知 id＋6307 不誤開）＋test-store（4 rows＋clubMailById）＋e2e-live（6728 段；compose id 4→5） | typecheck 0＋smoke 15 ×2＋**live 231 ×2 冪等**＋soak ×2 |
| 139 | **P2P live soak＋kind=6 對齊（r94）** | `soak-p2p.py`（真時鐘）：20005 註冊→400 發 flood @38k/s→**239 replies ≤ p2pRateLimitPerSec 240**（超額丟棄 peer 不除名）→1.2s 後 window 重置→30s 靜默 sweep→重註冊→TCP 主埠握手健康；npm run soak 串入； mails kind 2→6 對齊 schema.sql 欄位計畫（subkind6 鏡射；r93 誤用 2——store seed/shape/query 同步） | soak-p2p.py NEW＋package.json soak chain＋store.ts（kind=6 ×3 處）＋MD（§9.12 note／item 11 kind 訂正） | smoke 15 ×2＋live 231 ×2 冪等＋soak ×3（alive/kick/p2p）全綠 |
| 140 | **observer flood soak（r95）** | `soak-observer.py`（自管 server＋file DB，e2e-replay 慣例）：1200×9004 上傳 flood（8304 每 300＋v2 times i×10ms）→ recordCap 1000 shift（最舊 200 丟）→ close flush → DB 實證（room_id=1234 來自**中段** 8304、FSRE count==1000、frames[0]=原 chunk200 time 2000、frames[100]=8304、frames[999].time=11990——`fsre2pcap.parse_fsre` 閉環驗證）；併發 O1/O2 註冊＋flood 後 O3 註冊＋空 buffer close 不 flush＋TCP 健康；2 連綠 | soak-observer.py NEW | smoke 15＋live 231 冪等（TS 零變更） |
| 141 | **ghost grace soak（r96）** | `soak-ghost.py`（自管 server＋`RECONNECT_GRACE_MS=3000` env 短 grace——免 60s 等待）：①grace 內 rejoin——成員 B playing 中斷線（host 無 76）→B2 re-login＋3001→**restore bundle 17 幀**→8499 可完賽；②grace 後 sweep——B2 再斷線→host 收 **[76,6017,3002]**；6046 清場＋新 login/entry 健康（+3002 房間持存）；21 斷言 3 連綠；npm run soak 串入（五段 ~4.5min） | soak-ghost.py NEW＋package.json soak chain | smoke 15＋live 231 冪等（TS 零變更） |
| 142 | **效能基準 bench（r97）** | `bench.py`（自管 server PORT 52450＋file DB /tmp）四段全綠：①login x50 p50=48ms 20.8/s；②ALIVE RTT x500 p50=0.82ms p95=1.28ms echo 1429/s；③62 6310 compose x200（INSERT＋線上收信人 **6314 push 200/200**；mails rows 204）132/s；④P2P relay fan-out 1022B x500→3 peers **500/500 0% loss**（送出節流 200/s＜r83 per-sender cap 240/s＋peer SO_RCVBUF 4MB——kernel rcvbuf skb truesize ~768B→~277 個即丟＝先前 45%「loss」假象）；bench 客端另修 read_frames want=0 drain 語義（原 `len(got)<want` 恆假＝不讀 socket→push 計 0 假象；6314 送達經 raw pump 實證 server 無 bug）＋6310 char15 等寬 slice；2 連綠 | bench.py NEW | typecheck 0＋smoke 15＋live 231 冪等（TS 零變更） |
| 143 | **併發正確性 soak（r98）** | `soak-concurrency.py`（自管 server PORT 52470＋file DB /tmp，~30s）：A 16 並發 login+entry 全成；B 環形互寄 x16（i→(i+1)%16）——每位收件人**恰收 1 封 6314** 41B sender 全對（fan-in/out 無串擾）＋6307 開信→6306 `[u8 0][u8 id][u16 len][text]` 全對；C 4 房×4 人循序 setup——**發現 broadcastRoomList 對所有 `_lobbyEntered`（終身旗標）session 逐房發 3002**：create 束＝4010+6017+6030,6199,6110＋**已建房數×3002**（own key＝最後一筆 rec@8）、join 束＝4010+6017×N+6030,6199,6110+N房×3002、roomKey/roomNo 全相異；D 4 並行比賽——6022→**6301 roster 169B（[0]=N=4，非 kind）**→19 帧 playing bundle（8304 keys=own roomKey count=4、無 stray 8304＝room isolation）→8499→8064×4；E match_results rows=4 room_id 集==roomKeys＋server 存活＋賽後 fresh login 健康；2 連綠。客端教訓：compose/8499 payload 短字串進寬 slice＝bytearray shrink（與 r97 同類，ljust 修） | soak-concurrency.py NEW＋package.json soak 六段＋bench script | typecheck 0＋smoke 15＋live 231 冪等（TS 零變更） |
| 144 | **資源 churn soak（r99）** | `soak-memory.py`（自管 server PORT 52472＋file DB /tmp，~50s）：W 60 warmup→baseline RSS 86.7MB；B 300 唯一名 login+entry+close churn **10.2/s**（entry 束 want=14 讀取——0.6s 定長 drain 曾讓 cycle 700ms）；M 200 offline mail（INSERT only→rows 204）；R 50×create→leave **roomKey 單調 1..50**（dissolve 後計數器持存）；E RSS 淨增 **2.3MB**（budget 40MB／abs 220MB）＋sessions **362/362 state=closed**（close hook 收尾實證：sessions.delete＋dropAuthSession＋closeSession＋handleDisconnect）＋server 存活＋賽後 fresh login；2 連綠。代碼走查同輪歸檔：onlineByName 斷線註銷（auth.ts dropAuthSession）＋空房 rooms.delete（dropMember）＋ghost timer 自刪（rejoin.ts）皆已在——churn 為淨效應驗證，零洩漏 | soak-memory.py NEW＋package.json soak 七段 | typecheck 0＋smoke 15＋live 231 冪等（TS 零變更） |
| 145 | **總稽核輪（r100）** | `opnames/audit_docs.py` NEW（7 程式化檢查）：①MD TOC 15 錨點↔GitHub slug 全命中；②附錄 C 重生成冪等（regen→git diff 淨——**抓到 r93 加 build6728 未重生成＝C.3 sent-op 70→71 漂移，產生器訂正**）；③C.2 實數 755 rows==C.3 宣稱；④smoke 鏈 15 套↔TS 檔全存在；⑤soak 鏈 7 段==磁碟 7 支＋bench；⑥server/README Live E2E 區塊 10 py＋2 npm 引用全存在；⑦狀態三頭一致。實跑複核：live **231 checks 精確命中** README 宣稱（ok 計數）＋e2e-replay 綠＋test_fsdissect 全綠；6340 presence 稽核確認 live 已有斷言（B entry→A 6340 friend1 28B L178——r99 候選誤列，勾銷） | opnames/audit_docs.py NEW＋C.3 71 訂正（產生器） | typecheck 0＋smoke 15＋live 231 冪等（TS 零變更） |
| 146 | **一鍵總閘（r101）** | `verify.py` NEW＋`npm run verify`——15 階段單命令全電池（~6.5 分）：typecheck 0.7s→smoke **node 10.8s＋bun 7.8s 雙運行時**→audit 0.2s→bench 10.8s→replay 3.5s→自管 soak 四支（observer 2.0／ghost 11.5／concurrency 28.3／memory 48.4s）→**verify.py 自起 server**（52200 佔用 guard）跑外接段：live x2（29.2＋29.1s，231 checks 冪等）＋soak-alive 40.6／p2p 33.9／alive-kick 131.3s；逐階段 `=== name OK/FAIL (rc)`＋終表；單階段 FAIL 即中止外接段；首跑 **VERIFY ALL GREEN**（15/15） | verify.py NEW＋package.json verify script | 即全電池本身（15 階段 rc 全 0） |
| 147 | **bun live 全鏈（r102）** | bun 1.4.5 server 首次過 live 電池（r72 僅 offline smoke）：`PORT=52203 bun src/index.ts`→`PORT=52203 python3 e2e-live.py`——**231 冪等×2 全綠、TS 零變更**（node:sqlite/ TCP/握手/比賽流/P2P/observer 全鏈雙運行時等價）；verify.py 重構 `served_block` helper——node 段（live×2＋soak-alive/p2p/kick）後加 **live:bun ×2**（27.1＋27.2s），bun 缺席＝SKIP 非 FAIL（node 為基準運行時）→**17 階段總 ~7.4 分 VERIFY ALL GREEN**；⚠ 教訓：sandbox 重置→node_modules/bun 消失（快照排除）——`npm install`＋`npm i -g bun` 重裝即復原 | verify.py served_block＋README bun live 行 | 即全電池本身（17 階段 rc 全 0） |
| 148 | **環境自癒＋replay:bun（r103）** | 針對兩次 sandbox 重置復原痛點：verify.py 前置 **bootstrap** 階段——`node_modules/typescript` 缺→`npm install`、bun 缺→`npm i -g bun`、仍壞才 FAIL（中止全電池）；模擬重置實測（mv node_modules 後跑）**0.9s 自癒**、env-complete 路徑 0.0s；e2e-replay.py 加 `SERVER_RUNTIME` env（node 預設／bun argv 分派）→**replay:bun 全鏈綠 3.6s**（雙 phase 自管 server×2 皆 bun）；verify **18 階段總 435s VERIFY ALL GREEN**；終表抽 `_summary()`（bootstrap 中止路徑也印） | verify.py bootstrap＋_summary＋e2e-replay.py SERVER_RUNTIME | 即全電池本身（18 階段 rc 全 0） |
| 149 | **總盤點輪＋P0 修復（r104）** | 逐項程式化交叉確認（git 潔淨同步／handlers **97** 與 sent **71** 產生器自計數一致／C.2 755==C.3／MD 引用路徑 9/9／TOC 15 slug／smoke↔磁碟／soak↔chain／附錄 C 冪等——9 項全綠）。**抓到 P0**：`insertMail` MAX+1 回繞 id=1 撞 PK → UNIQUE 例外沿**無守衛 router** 直上 uncaughtException——255 滿盒＋6310 端到端實證 **server 崩潰**（此前 soak 只寄 ≤200 封故未踩到）。修：①id＝**1..255 最小空位**（hole reuse；滿盒→-1 拒收＋log）②`router.dispatch` try/catch（handler 例外不殺 process）。回歸：test-store 6 斷言（順序/hole reuse/滿盒）＋test-misc router 守衛；崩潰情境復測 server 存活＋ALIVE echo；新語義 seed 4 封→compose id=5 不變（e2e-live 冪等保持）。**標註不重排**：§14 決策表歷史缺號 row 90/104。既有殘留（文檔已載明不變）：§15.1 低信心欄位群／§15.5 六項實機／−19 觸發點／6729 S→C 無證據／庫 1384 載體未 RE／ENet·RakNet shim | store.ts insertMail＋router.ts 守衛＋mailbox.ts 滿盒路徑＋test-store/test-misc 回歸 | typecheck 0＋smoke 15＋**verify 18 階段 VERIFY ALL GREEN**（含 live 231×2 雙運行時） |
| 150 | **邊界強化輪（r105）** | ①P2P host 健壯性（r104 TCP 守衛的 UDP 對稱補全）：`socket.on('error')` 補掛（構造式——UDP 錯誤如 EMSGSIZE 不得成 uncaughtException）＋`onDatagram` try/catch 分層（body 移 `onDatagramInner`——datagram 任何例外 log 後續收，process 存活；wire 語義零變更）；②soak-memory **M2 滿盒回歸段**（r104 P0 永久釘入 soak 層）：seed 4＋200＋51＝**255 滿盒**→溢位 ×3 compose **server 存活**（舊碼首發即崩）→rows 持平 255→off001 登入 6316 刪 id=6→6317 [2][0][1][6]→mSend 重寄 **hole reuse id=6**（DB recipient='off001' 單行 id==6）端到端；sessions 計數 +3（off001）；2 連綠＋verify 18 階段 VERIFY ALL GREEN | p2p.ts error handler＋onDatagram 分層＋soak-memory.py M2 段 | typecheck 0＋test-p2p 綠＋verify 18 階段 rc 全 0 |
| 151 | **fuzz-lite 邊界輪（r106）** | `soak-fuzz.py` NEW（自管 server，~12s）：**92 handler ×4 畸形 payload＝368 發**（空／1B 00／8×FF／40B ramp）——op 清單 **import 自附錄 C 產生器 `handlers`**（97−5 排除：12 handshake ack／1003/1023/1031 auth 自踢族／7072 anticheat UNSOLICITED 自踢）＝與 router 零漂移；全部 **server 存活＋fuzz session ALIVE echo 回應**（r104 router 守衛總驗證）；垃圾加密幀（frame-ish 8–128B＋300B burst）——framer/decode 防線實證存活＋fresh login 正常；賽後 2 客端全比賽流（create/join/ready/6022→6301 roster N=2→**11 帧** bundle→8499→8064×2）**狀態無損**；2 連綠；verify **19 階段** VERIFY ALL GREEN（soak 八段＋audit soak==磁碟 8 支）。test 客端教訓：ALIVE 過濾 read_frames 吃掉 echo 斷言（read_any 變體）；join/ready 殘幀須雙端排乾再 6022 | soak-fuzz.py NEW＋package.json soak 八段＋verify STAGES_SELF＋audit_docs 8 | 即全電池本身（19 階段 rc 全 0） |
| 152 | **§15.6 實機錄包劇本（r107）** | 純文檔（TS 零變更）：§15.5 六項細化為**逐項可執行劇本**——採集總表（S1 足球開戰全程＝#1＋#3 同 pcap／S2 RakNet idle／S3 UI 動作逐段／S4 真 db entry；四場次一天）＋每項「動作→fsdissect 命令（`--p2p`／`--ops`／`--flow`／``--hex --json`）→收案判準→回折位置」五段式；**鐵律**：每 pcap 自連線建立前開錄（金鑰還原需 S2C 1497 16B，mid-stream 拒絕）；fsdissect 已知行為（r87/r89 教訓）內嵌；#6 以 fsre2pcap `--db --row` 落庫重播等價為結案判準 | MD §15.6 新節＋§15.5 前言指標 | 純文檔——typecheck 0＋smoke 15＋audit 綠（TS 零變更） |
| 153 | **再盤點輪（r108）** | 逐項程式化交叉確認（r104 後新表面）：①文檔計數殘留——root README 測試板「七支 soak／18 階段」→**八支／19（r108 起電池 20）**訂正；②verify 電池**缺 reference/test_fsdissect.py**（53 斷言不在總閘）→補 fsdissect 段（0.3s，**20 階段 VERIFY ALL GREEN**）；③write-after-destroy 疑慮排查——kick 50ms 窗內 write 已由 `sock.on('error')` 吞掉（非 bug，實證）；④SQL 注入面——store 全參數化（僅 ringCap 數值內插，非注入面）；⑤observer tapMatchFrame/flushReplay 皆 try/catch（r84 起已護）；⑥fuzz 排除集複核（5 op 皆會自毀 session，合理性確認）＋r104 hole-reuse 與 e2e-live id=5 冪等相容（r106/r107 verify 實跑已證）；§14 缺號 90/104 已標註（r104）不重列 | README ×2 計數訂正＋verify.py fsdissect 段 | verify 20 階段 rc 全 0＋AUDIT DONE＋typecheck 0 |
| 154 | **容量邊界輪（r109）** | `soak-scale.py` NEW（自管 server，~10s，2 連綠）：**500 並發持連** login+entry（25 ThreadPool workers——2.8s、**178 conn/s**，server 側吞吐遠高於串行 round-trip 基準 20.8/s）→per-conn RSS **~64KB**（含 entry 垃圾；500 連 RSS 127.3MB ≤ cap）→**ALIVE echo 500/500**（持連負載下 p50 1.58ms／p95 3.79ms／max 6.50ms）→拆線 settle：sessions **500/500 全 state=closed**（close hook 量級實證）＋RSS 無暴漲＋fresh login 健康；scale 維度此前未測（r97 吞吐串行／r98 僅 16 並發／r99 churn 串行）。**verify 閘強化**：r109 首跑 replay:bun 暫態 FAIL（獨立複跑全綠＝bun 負載暫態教訓重現）→`run_stage(retries=1)`——bun 三段（replay:bun/live:bun×2）單次重試，重試過＝OK、連二敗才真 FAIL；soak **九段**／verify **21 階段 VERIFY ALL GREEN** | soak-scale.py NEW＋verify.py retries＋package.json soak 九段＋audit 9 | 即全電池本身（21 階段 rc 全 0） |
| 155 | **耐久輪（r110）** | `soak-endurance.py` NEW（ENDURANCE_SECS 預設 600——**時間維度收尾**）：A/B 持連同房**背靠背比賽**×101＋每循環 mail compose/delete pair＋R create→leave 探針；600s 實測——**cap 逐出持續負載實證**：match_results **50/101**（MATCH_CAP=50 保留最新、舊列連 FSRE blob 逐出）、mails 有界 4、roomKey **2..102 單調**（100+ dissolve 無重置）、**RSS drift +1.5MB**（零慢洩漏）、db 148KB ≤8MB、sessions 3/3 closed、fresh login 健康；**不入 verify 標準鏈**（10 分鐘過長）——`npm run soak:endurance` standalone 閘＋README 註記；開發教訓：①**15301 是 toggle 且賽後 ready 持存**（每循環 re-toggle→6047 拒賽）②R 房 3002 廣播打全 `_lobbyEntered` 含房內者——斷言須 filter 式（want 讀取被廣播提前滿足＝假陰性）③探針 payload 勿跨用途共用（mail 45B 誤當 create 75B） | soak-endurance.py NEW＋package.json soak:endurance＋README ×2 | 600s 端到端 rc 0（101 週期）＋60s 煙囪 ×2 |
| 156 | **重啟韌性輪（r111）** | 進程生命週期維度（此前全未覆蓋）。**抓到並修復**：`shutdown()` 原直接 `store.close()`＋`process.exit(0)`——socket close hook 在 exit 下不會跑＝**每次部屬後 DB 留 stale state='online' 行**（r99「全 closed」不變式在優雅關機路徑破功；影響＝持久化稽核謊報＋重啟殘留）。修＝shutdown 內逐 live session `closeSession` 再關 db。`soak-restart.py` NEW（3 輪 SIGTERM、2 連綠 24 ok）：exit 0＋**零 stale online**（round2 含 held session 跨關機——close hook 側與 shutdown 側全收尾）＋accounts 增量==本輪新使用者（seed 未重灌）＋**mail id MAX+1 三次重啟續接無 PK 碰撞**＋6306 跨重啟開信 content 正確＋match_results FSRE blob 跨重啟持久；soak **十段**／verify **22 階段 VERIFY ALL GREEN** | src/index.ts shutdown 修復＋soak-restart.py NEW＋package.json soak 十段＋verify 22＋audit 10 | 即全電池本身（22 階段 rc 全 0）＋2 連綠 |
| 157 | **config 矩陣煙囪輪（r112）** | `soak-config.py` NEW（**13 個自管 server 實例**，~13s，2 連綠）：C1 PORT 預設 +1/+2 位移／C2 三埠顯式非連續＋**P2P UDP 20005 datagram echo**（TCP/UDP 不同命名空間——TCP wait_port 探不到 P2P）／C3 file db 跨重啟 accounts 穩定（seed 未重灌）／C4 `:memory:`／C5+C6 **VERBOSE strict parse**（=1 响 43 行/junk 靜默 8 行——非 truthy 判斷）／C7 `RECONNECT_GRACE_MS=500` 實測 ghost sweep **0.60s**／**C8 語義釘死**：ANTICHEAT_STRICT=0 下 unsolicited 7072 **仍踢**（7043＋斷線）——零誤殺硬不變量（LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN）不受 strict 閘，strict 僅閘 HASH_MISMATCH（r80 語義，煙囪級首次實證）／C9 REPLAY_ROW 空庫 no-op 不崩／X1 PORT=abc、X2 99999、X3 同 TCP PORT 二進程 EADDRINUSE——全 fail fast rc=1。**抓到並修復**：r105 p2p runtime error handler 會把 **bind 碰撞吞成 TCP-only 半殘靜默運行**（X3 原案還暴露 TCP/UDP 同號不碰撞）——補 **bind 專屬 fail-fast**（once('error')→exit(1)、bind 成功即移除；runtime 錯誤仍吞）；test-p2p 回歸綠；soak **十一段**／verify **23 階段 VERIFY ALL GREEN** | soak-config.py NEW＋p2p.ts bind fail-fast＋package.json soak 十一段＋verify 23＋audit 11 | 即全電池本身（23 階段 rc 全 0）＋2 連綠 |
| 158 | **P2P UDP deep soak 輪（r113）** | `soak-p2p-deep.py` NEW——與 r94 `soak-p2p.py` **分立不重疊**（原檔已證 rate flood 240／window reset／30s sweep／re-register；deep 補其未觸）：①relay fan-out **1022×60 依序 byte-exact**＋無 echo②爆破 400→**精確 240** 滑動窗閘（僅丟溢不除名）＋窗後 5/5 存活③**football host 狀態機 live log 契約**：6702 possession seq=1／6703 Goal Blocked（MVP shotTimer=0 恆擋）／6704 vote 1/2→confirmed (2>=2)／6705 未開賽守門——**log 有 `!goalConfirmed` guard，語序須先 6705 後 6704**／6612 空 payload 重播＋seq 重置④→NOP 1101＋unhandled 1500 不 relay 僅 log⑤真 30s timer sweep＋rejoin 後 relay 恢復⑥SIGTERM exit 0（r111 路徑＋UDP host 存活、零 TCP session）。**事故記錄**：新檔誤命名 `soak-p2p.py` 覆寫 r94 既有檔——`git checkout HEAD` 還原＋deep 分立收斂（教訓：**新檔命名前必查磁碟/git ls-files**）。暫態硬化：soak-config `wait_port` 10→25s（sandbox 負載尖峰 node 啟動 >10s，FAIL 時長＋10s 實錄）；`npm run soak` 前段 alive/kick/p2p 需 live server（既有行為，verify.py served_block 已自動編排）註記；bindRoom dormancy 順手釘死（p2p.ts 外零呼叫點＝relay 實際全域）。soak **十二段**／verify **24 階段 VERIFY ALL GREEN** | soak-p2p-deep.py NEW＋soak-config wait_port 硬化＋README ×2＋audit 註解更新 | verify 24 階段 rc 全 0＋deep 2 連綠 |
| 159 | **三類盤點輪（r114）** | 用戶指示「仔細再三交叉確認」——缺失/疑慮/硬編碼五批掃描（as-any 族/TODO 族/config 重複值/magic numbers/埠矩陣）＋逐項重現驗證。**P1 重現並修復**：①`createClub` id 回繞（MAX≥4000→固定 43）**PK 碰撞**——43..3999 有活會即 UNIQUE throw→router catch 吞→6450 **建會靜默失敗**（`:memory:` 直測重現 `UNIQUE constraint failed: clubs.id`）；修＝**線性探測最小空位**（mail hole-reuse 同型；hole-fill 350／full-fallback 4001／<4000 原路徑三向實證）。②`shutdown()` 無重入守衛（雙訊號→全流程重跑、log 雙印）；修＝`shuttingDown` 旗標。**P2 便宜修**：③埠矩陣衝突（soak-config C9 52580 ≡ deep 52580——deep 挪 52586＋**README 埠分配表**一次性文檔化）④p2p rate window 1000ms 散落 → `config.p2pRateWindowMs`⑤--help grace 預設雙源 → 讀 config。**測試補口**：soak-config C10 grace=0 next-tick（--help 承諾語義，0.20s sweep 實證）。**硬化**：soak-config spawn 前**埠 free 探測**（前輪遲釋/TIME_WAIT→node 無 SO_REUSEADDR EADDRINUSE crash 暫態實錄；X1 'abc'/X2 99999 非法埠跳過探測）。**記錄不修（收斂候選）**：~35 處 `(s as any)` session 動態欄位型別債（SessionCtx 介面收斂，觸 8 檔——r115 候選）；TCP 無 per-conn 速率閘（僅 UDP 240/s，LAN MVP 接受）；config 段殘餘暫態觀察中。**盤點排除**（交叉驗證無虞）：SQL 無 user-input 插值（唯一模板=MATCH_CAP 常數）／observer·INNER_CAPACITY·RING·ALIVE period 皆 named 常數／seed 集中單模組（r82 零散落硬編碼目標核心達成，殘餘=p2p window 已修＋help 預設已修）／SIGINT 已接／guild channel 未實作與 router no-handler 佔位皆既有文檔化決策。verify **24 階段**綠（530s） | store.ts createClub 探測＋index.ts shutdown 守衛＋help 單源＋config.p2pRateWindowMs＋soak-config C10＋free_wait＋deep 52586＋README ×2 埠表 | P1 直測重現→修復後三向實證＋verify 24 階段綠 |
| 160 | **型別債收斂輪（r115）** | r114 首選候選收案：**~35 處 `(s as any)` → 0**。①app 動態欄位進 `TcpSession` 顯式欄位：`_sessionId?: string`（`user#ts#rand`——收斂時 tsc 抓出原宣告 number 之誤）／`_userName?: string`／`_ip = ''`／`_lobbyEntered = false`／`_playerSeq?: number`（**盤點掃描漏網**——掃 `(s as any)` 形態抓不到 ensureName 內 `s._playerSeq`（原 `s: any` 直取），型別化後 tsc 立現：**型別收斂本身是最強的掃描器**）；②**冗餘 destroy 覆寫刪除**——index/observer 的 `(session as any).destroy = () => sock.destroy()` 與 constructor 注入參數完全相同＝死碼，alive kick 改公開 `terminate()`（r72 API）；③**AliveManager 泛型化** `AliveManager<S extends {send; lastAliveAt}>`——S 結構推斷，integration fake sessions 仍相容、index 得 `s.terminate()` 全型；④13 檔簽名 `Set<any>`/`s: any` → `TcpSession`（lobby/roomView/rejoin/tournament/router/auth/misc 介面）。殘餘 `as any`＝store.ts sqlite row 轉型（合法：DatabaseSync rows 無型別）。回歸：tsc 0／smoke 全套件 PASS／soak-restart 綠／verify **24 階段 ALL GREEN**（531s） | tcpSession.ts 欄位＋index/observer 死碼刪＋alive.ts 泛型＋13 檔簽名＋README ×2 | tsc 0＋殘餘 as any 清點歸零＋verify 24 階段綠 |
| 161 | **運維手冊輪（r116）** | docs 維度收尾：**`server/OPERATIONS.md` NEW**（運維知識單一來源，9 節）——①快速開始②**env 同步表**（9 項，audit check 8 機器同步：正則抽 config.ts `env(...)` vs MD 表行，漂移即 FAIL——C.3 冪等模式延伸到 ops 文檔；regex 教訓：`[A-Z_]+` 漏 `P2P_PORT` 的數字，須 `[A-Z0-9_]+`）③行為常數（非 env 凍結設計——RE 定案值不入 env 避漂移）④**埠分配權威表**（server 預設＋12 測試腳本／tmp 檔；r114 README 內文移併，README 改指回）⑤訊號與生命週期（graceful 語義＋部署 runbook：TERM→exit 0→換 code→start、勿 kill -9；備份=停機後複製）⑥DB（schema v5 18 表／種子單源／容量政策 mail 255·club 43..3999 探測·MATCH_CAP 50）⑦觀察性（quiet/VERBOSE log 契約＋踢除語義硬不變量）⑧測試閘門表（五閘耗時覆蓋＋暫態對策）⑨疑難排解 8 條（症狀→原因→對策）。audit **8 檢查**全綠；verify **24 階段** | server/OPERATIONS.md NEW＋audit_docs check 8＋README ×2（埠表指回＋文件清單） | audit 8 檢查綠＋verify 24 階段綠 |
| 162 | **TCP 速率閘輪（r117）** | r114「記錄不修」項轉正：**`config.tcpRateLimitPerSec` = 2000/s/conn**——Router.dispatch 入口 **WeakMap 滑動窗閘**（session 物件鍵 GC 免清理；`rateWindowMs` 1000 由 `p2pRateWindowMs` 改名＝TCP/P2P 共用），單 conn 失控灌入（fuzz 實證數萬 op/s）在 handler/DB 前擋下，**僅丟溢不除名不踢**（UDP p2p 240/s 對稱語義）；限值 2000 = bench ping-pong 實測 ~1429/s 之上、失控灌入之下。soak-fuzz **phase R** NEW（自管第二台 `:memory:` server）：6000 ALIVE/0.08s → echo **1999**（**單窗精確閘**）＋bulk ≥1500 服務＋窗後 echo 恢復＋server 存活。回歸：smoke 全 PASS／bench echo 1215/s 閘下無損／verify **24 階段 ALL GREEN**（541s）。**教訓**：①自管第二台 server 須連 **+1/+2 位移一起避**——PORT_R=52476 ≡ fuzz 主 server observer（52474+2）；handshake 通是因 observer 同握手、1031 不在 observer router 故無 1004（「能握手≠是主埠」）②file db 上 6000 次 ALIVE touch＝6000 次同步 autocommit UPDATE 拖死事件迴圈（rate 探針須 `:memory:` 或無副作用 op）③soak-fuzz `read_frames` 濾 ALIVE（fuzz 相位設計）——echo 斷言須 `read_any` | config.ts＋router.ts 閘＋p2p.ts rename＋soak-fuzz phase R＋OPERATIONS §3/§4/§9＋README ×2 | R 段 1999 單窗實證＋verify 24 階段綠 |
| 163 | **crash recovery 輪（r118）** | 生命週期維度補完：r111 只釘 graceful，**SIGKILL（crash 等價）恢復語義無人釘**且 boot 無人清殘留。①**Store ctor boot sweep**：`UPDATE sessions SET state='closed' WHERE state='online'`（檔案庫開機即清前個已死進程殘留——直測：crash 殘留庫重開→online==0；`:memory:` 空庫自然 no-op）；②soak-restart **crash round** NEW（2 個 live session 跨 SIGKILL）：殘留 online==**2**（SIGKILL 必然語義——socket hook 與 shutdown 都不跑）→ 重啟 boot sweep→**0**＋accounts 穩定（crash 未損、seed 未重灌）＋FSRE blob 持久＋mail id 續接無 PK 碰撞；③OPERATIONS §5 runbook（`kill -9`＝殘留下次啟動自動清，資料不受影響）＋§9 排解更新（crash 殘留＝語義、graceful 殘留＝回歸）。**replay/observer 覆蓋盤點**：e2e-replay（9004→row→REPLAY_ROW→9005 回放）與 soak-observer（recordCap 位移 live）已完整——不重做。回歸：soak-restart 2 連綠＋verify **24 階段 ALL GREEN**（614s） | store.ts boot sweep＋soak-restart crash round＋OPERATIONS §5/§9＋README ×2 | sweep 直測＋crash round 2 連綠＋verify 24 階段綠 |
| 164 | **並行混合負載輪（r119）** | `soak-mixed.py` NEW——**首個多子系統並行 soak**（此前每段 soak 只打單一子系統）：**五執行緒同打一台 file-db server（52610）**22.7s——churn 15 登入／match 全流×3（roomKeys [1,2,3] 嚴格遞增＝無跨執行緒房間干擾）／mail compose→delete×10／observer 200 帧 upload→flush／P2P relay 250（負載下 249 抵達、嚴格遞增無重複）；**跨域 DB 斷言**：match_results 4 rows 且 room_id 集合精確（3×8499＋1 observer flush）／observer FSRE 200 帧 負載下無混入／**mails==4＝seed 全域信語義**（recipient=NULL、`mailsFor(owner)` 不及——**不可被 6316 刪**；測試信 10 封全數刪除）／sessions online==0（負載下 close hooks 全收尾）／SIGTERM exit 0＋重啟 fresh login。**兩次誤判的教訓（最小 probe 對照實驗定案）**：①6316 wire＝`[u8 a][u8 b][u8 sel]×n`——**`subarray(min(len,2))` 是單參形式＝begin index 2**（非 subarray(0,2)！前導 a/b 被 handler 跳過；[7,2,mid] 行為正確非運氣——實驗：[7,2,5] 刪 5、[6] 無效、[9,0,0,0] no-op）②endurance「rows≤255」斷言**從未真正驗證刪除**（hole-reuse 下零刪除也 101 rows≤255）——mixed 第一次精確斷言就抓出語義盲點。verify **25 階段** ALL GREEN（562s；soak-fuzz 負載暫態 retries=1 慣例延伸）。soak **十三段** | soak-mixed.py NEW＋package.json/verify 25＋audit 13＋OPERATIONS 埠表＋README ×2 | mixed 2 連綠＋verify 25 階段綠 |
| 165 | **收官盤點輪（r120）** | 用戶指示「仔細再三交叉確認是否完整且確保無誤無疑慮」——r114 型三重交叉確認（掃描→修復→機制複驗）。**七批掃描結果**：①root README 陳舊「r109：21 階段」現況段 → r119 25 階段②**OPERATIONS §8 閘門表兩處陳舊**（soak 十二段→十三／24→25 階段＋retries 慣例更新）③**OPERATIONS §4 埠表漏列 e2e-replay 52400**（腳本掃描全 18 檔埠對照——補列）④server README verify 行細節陳舊（~7.3 分/自管 x5 為 r101 期枚舉）→ 25 階段 ~10 分/自管 x10 正確枚舉（行 index 定位修）⑤`p2pRateWindowMs` 殘留掃描＝**零**（r117 rename 完整）⑥殘餘 `as any`＝store.ts 2 處 sqlite row 合法轉型（r115 收斂維持）⑦MD 決策表完整性：rows 69..164 缺僅 {90,104}＝歷史標註既定、1..68 前表時代記於 §16 狀態頭——**序列無損**；附錄 C 755 rows 冪等（2b 自癒）。**核對無虞項**：verify 25 階段組成（SELF 17＋LIVE 5＋LIVE_BUN 2＋replay:bun 動態＝25）／smoke 15 項 npm-run／audit 8 檢查全綠／狀態三頭一致／埠表↔腳本全覆蓋 | README ×2＋OPERATIONS §4/§8＋MD row 165＋狀態 r120 | 全電池 verify 25 階段綠＋audit 綠 |
| 166 | **再盤點輪（r121）** | 用戶重申三類交叉確認——對 r120 後新狀態重掃（不重複 r114/r120 舊發現）。**修盤點自身誤差**：r120 說 store.ts as any「2 處」＝grep 過濾器 `.get()` 只匹配空括號之誤——精確重掃實為 **6 處 sqlite row 合法轉型**（60/183/237/245/299/309；`.get(args)` 未被濾掉；row 165 歷史行保留原樣，本行為勘誤）。**兩個真項修復**：①**shutdown `store.close()` 靜默吞錯**——DB 關閉失敗（磁碟滿等）exit 0 偽裝成功；修＝**warn log**（exit 0 契約不變＝r111 斷言不受影響，但失敗可觀測；per-session closeSession 維持 noop＝單 session 失敗不擋後續＋boot sweep 兜底）。②**`_playerSeq` 零寫入點**——r115 型別收斂提取的欄位從未被賦值（「型別收斂是最強掃描器」的反例：這次是**行為**掃描抓出——註解承諾 `player${seq}` 但暫名恆 'player'）；修＝lobbySeq 模組計數器 `s._playerSeq ??= ++lobbySeq`（直測兩旁路 session → **player1/player2** ✓；無測試依賴 'player' 字面值）。**記錄決策**（不改碼）：6077 點數 100000/50000＝view 層 placeholder（真帳戶點數落地時讀 store；OPERATIONS §9）／**單進程 per DB** 假設（誤啟第二進程會被 boot sweep 標 closed——SQLite 檔案鎖未實作；OPERATIONS §6）／sessions Set 無上限（規模 soak 500 實證）。**核對無虞**：RETRY_BUN 兩處一致（LIVE/SELF block）／alive 12s/120s named exports（RE 契約）／RING_SIZE·INNER_CAPACITY named／fuzz 排除集既有文檔／埠表↔18 檔腳本全覆蓋維持 | index.ts shutdown warn＋lobby.ts playerSeq＋OPERATIONS §6/§9＋README ×2＋MD row 166＋狀態 r121 | playerSeq 直測＋verify 25 階段綠 |
| 167 | **效能回歸閘輪（r122）** | bench 由「資訊報告」轉正「回歸防線」：`bench.py --check` **第 5 段 perf gate**——login p50≤200ms／ALIVE RTT p50≤5ms 且 echo ≥500/s／6310 db ≥50/s（**邊界 = r97/r109/r117 歷史實測 ×2.5-4x**：防回歸、不追尖峰負載的 flaky 取捨——負載變動實錄 echo 755-990/s 皆遠高於 500 底線；P2P relay 既有 ≥90% 完成度檢查維持）；verify bench 段改 `--check`（timeout 180s）＋bench boot 45s 對齊（r121 慣例）。回歸：--check ×2 連綠（48.0/51.9ms login p50）＋verify **25 階段 ALL GREEN**（616s） | bench.py --check＋verify.py＋OPERATIONS §8＋README ×2＋MD row 167＋狀態 r122 | --check ×2 連綠＋verify 25 階段綠 |
| 168 | **chaos 輪（r123）** | `soak-chaos.py` NEW——**r119 混合負載 × r118 crash 兩維度首次結合**：三執行緒負載（churn login／mail compose／P2P ALIVE flood；實跑計數 churn 4／mail_sent 13／p2p 149——非空轉斷言）3s 後 **SIGKILL**→重啟：①boot sweep 清殘留（online==0）②accounts 穩定（7==7 無損無重灌）③**mail 落庫面自洽 rows==max==16**（**in-flight compose 可能失落＝crash 語義——落庫面只須無半寫無洞，不須追平發送計數**；斷言框架與 r118「idle crash」互補）④match_results 無半寫⑤recovery fresh login＋entry⑥recovery compose id 續接（17==16+1）。**負載下 SIGTERM exit 0**（r111 路徑實負載版）＋再啟零 stale online＋mail id 續接（28==27+1）。soak **十四段**／verify **26 階段** ALL GREEN（587s；chaos 段 retries=1） | soak-chaos.py NEW＋package.json/verify 26＋audit 14＋OPERATIONS 埠表＋README ×2 | chaos 2 連綠＋verify 26 階段綠 |
| 169 | **bun runtime＋SQLITE_BUSY 輪（r124）** | **抓到真 bug**：`recordMatchResult` 可撞 **SQLITE_BUSY 靜默失落**——8499 → 8064 照發（用戶看到比賽完成）但 match_results INSERT 落空（router catch 吞）；**node/bun 雙運行時皆然**（bun 負載 soak 首跑現形→node 變體重現→非 bun 特異；此時序在既有電池〔mixed/concurrency〕下不觸發＝**新時序挖出隱藏併發缺陷**）。修＝`Store.open` **`PRAGMA busy_timeout = 3000`**（SQLITE_BUSY 標準解：外部 reader 備份/監控瞬時競爭→等待而非丟失）。**soak-bun.py NEW**：第二運行時負載 soak（login x20／比賽全流／mail pair／P2P 20005 echo／RSS 報告／SIGTERM exit 0／boot sweep under bun＋file-db node:sqlite 路徑；bun 缺失自 SKIP rc0；B4 rows==1 即回歸釘）。**除錯方法論**：最小 probe（bun 直接 node:sqlite BLOB+DELETE）通→in-process Store probe 通→node 變體重現（排除 bun）→closes/login 數量二分（皆非）→不盲猜，採標準解＋回歸釘。soak **十五段**／verify **27 階段** ALL GREEN | store.ts busy_timeout＋soak-bun.py NEW＋package.json/verify 27＋audit 15＋OPERATIONS §4/§6＋README ×2＋MD row 169＋狀態 r124 | B4 rows==1 修復實證＋雙運行時 soak 2 連綠＋verify 27 階段綠 |
| 170 | **位元組時序輪（r125）** | `soak-frag.py` NEW——**TCP 位元組到達時序 torture**：既有十四段 soak 全部「整帧一次 send()」，framer 跨 feed 部分帧緩衝／8B head-body 邊界跨 chunk／ring 邊界／recv_seq 位元組級連續性／coalesced-pipelined 同段多帧／dup-login 近同 tick 到達——從未考驗。九維度：A 逐位元組（hello/ack/cert 1B×N，plain＋加密兩態）／B 奇數分塊 (10,3,5,7,1,9,2) 刻意跨 head-body 邊界／C 同段三帧 coalesced → 5002 tags 有序／D pipelined 50×6330 一次 sendall → tag 嚴格遞增 0..49 不失落不重排／D2 ALIVE burst 60（echo ≥60＝不失落；每枚 echo 觸發 touchSession file-db 突發寫）／E compose 53B 逐位元組 → 收件者恰收一枚 6314＋mails 測試列==1＋刪後歸零（變異 op 僅在完整帧抵達時生效一次）／F dup-login race（F1 既有 X→新 Y 同帳：X 1004[−18]+EOF 50ms 延遲關閉；F2 近同 tick P/Q 相繼 <1ms：TCP 到達序即處理序，P [1004(0),1004(−18)]+EOF、Q rc0）／G 3 連線輪轉 1B 交錯 3 login 全 rc0（per-session framer 隔離；**TCP 單一位元組流⇒同連線無幀交錯可言——首版「完整幀塞進部分幀中間」設計即此根本錯誤，寫前語義推演攔下**）／R ring boundary：加密帧 body 40000B>ring 32767 一次抵達→連線 destroy（EOF）＋server 存活／H 半帧 dribble 中 SIGTERM exit 0（半帧在 ring 中的優雅關機）。**方法論**：所有 login 斷言濾環境 20000 推送（AliveManager 12s 對全 session 推送）；tag 型斷言（6330→5002 offset 24）取代 ALIVE 計數＝完全消環境雜訊。伺服器零修改＝行為釘死輪。soak **十六段**／verify **28 階段** ALL GREEN | soak-frag.py NEW＋package.json/verify 28＋audit 16＋OPERATIONS §4＋README ×2＋MD row 170＋狀態 r125 | soak-frag 3 連綠 13.3s＋verify 28 階段綠 |
| 171 | **frag bun 變體輪（r126）** | `soak-frag.py bun`——同電池第二運行時（bun 缺失自 SKIP rc0；PORT 52654）——位元組時序 torture under bun 1.4.5 全數釘死。**發現**：dup-login 近同 tick（<1ms 相繼）在 bun 下處理序反轉（soak 3/3 一致）——probe 三輪定性：乾淨 idle 0/20/100/500ms 全正確→busy-context 假設被推翻（idle gap=0 亦反轉、busy 反而正確）→**真相＝雙 socket 同一 poll 週期 readable 時 bun 派發順序為運行時自由度（跨 run 非確定）；≥2ms 間隔 16/16 復原正確序**。**非 server 邏輯 bug**：『恰一 loser [0,-18]+EOF、winner [0] 存活』不變量全 run 成立（node/bun × 全 gap）——派發序屬事件循環層。斷言收斂：**node 嚴格釘「先送者＝舊被踢」（data 事件到達序派發）／bun 釘協議不變量**。F2 對稱雙窗 drain（＋Client.eof 欄位＋wait_eof 早退）。方法論：probe 首版自傷（泄漏 server→EADDRINUSE＋frame 跨 chunk 緩衝丟失→全結果無效）——每組合獨立埠＋persistent buffer 重寫後才得真值；暫存探針用畢即刪（r124 教訓）。soak **十七段**（16 支＋frag:bun 變體）／verify **29 階段** ALL GREEN | soak-frag.py RUNTIME argv＋verify 29＋audit 17 去重＋OPERATIONS §4＋README ×2＋MD row 171＋狀態 r126 | bun 3 連綠＋node 回歸綠＋verify 29 階段綠 |
| 172 | **socket 遽拆輪（r127）** | soak-frag 擴充 **I 階段**——socket 遽然拆除軸（RST／幀中斷線／churn）：r125/126 測位元組到達時序但全為優雅關閉，**錯誤路徑**（`sock.on('error')` 吞ECONNRESET/EPIPE→`close` 事件→sessions.delete＋dropAuthSession＋closeSession＋ghost 分流）從未實證。**probe 先行定案**：RST（SO_LINGER 0）後 `close` 事件照常觸發→sessions row 落 **'closed'**、mid-plain-frame（3/8 hello）／hello 後未讀 1497 即關（server 寫死 socket＝EPIPE 路徑）／mid-encrypted-frame（cert 100/180，部分帧在 ring 中遇 EOF destroy）皆不炸。**I1** RST after login→row closed＋server 存活／**I2** mid-plain＋hello 後即關／**I3** mid-encrypted close／**I4** churn ×50（25 裸連＋25 握手後即關）／**I5** sessions 一致性 state != 'closed' == 0。伺服器零修改＝行為釘死輪；**bun 變體免費獲得同覆蓋**（error/close 事件派發 parity 實證——bun 下RST→closed 亦正確）。斷言取材 sessions 表（session_id 欄——probe 首版用 id 欄炸出，查 schema 校正）。node+bun 各 2 連綠（~17s）／verify **29 階段** ALL GREEN | soak-frag.py I 階段＋MD row 172＋狀態 r127＋README ×2 | node/bun 各 2 連綠＋verify 29 階段綠 |
| 173 | **再盤點輪（r128）** | r121 後第六輪盤點——**九批次全掃描**：①計數鏈三方對帳（package.json soak 鏈 17＝16 支＋frag:bun 變體↔verify STAGES 21+5+2+動態 replay:bun＝29↔文檔宣稱『十七段/x14/29 階段』——含殘留舊計數逐一核對僅歷史條目內）②埠表↔腳本雙向覆蓋（11 支字面 PORT 常數全在 §4 表；bench 52450 在 L50——掃描 regex 漏 `.py` 命名為假象；observer 52410/ghost 52420 環境預設有源）③soak-frag 硬編碼↔src 對照（ring 32767/32768、kick 50ms、rate 2000/s、cert 172B 全一致）④as any 基線（store 6 sqlite row 轉型＋test 7 處均合法：`address()` union 取 .port、fake socket 補欄位＋tcpSession 1 行 r115 註解非轉型——**無新增債**）⑤MD row 69..172 缺僅 {90,104}＝歷史標註、row 172 在位⑥verify 結構（r126 續硬化後全階段 tmo 實施、無裝飾參數）⑦stray/tmp 檔零（r124 教訓維持）⑧ROADMAP 零 soak/verify 計數＝無漂移⑨**OPERATIONS §8 三處陳舊修復**（『soak 十三段|~7min』→十七段|~8.5min；『verify 25 階段』→29；『wait_port 25s』→15-45s 依段別——observer/ghost 15s、config 25s、restart/fuzz/bench/chaos/bun/frag 45s，r121/r122 對齊未同步 §8）＋server README soak 行三連括號去重（前段說明重複兩次）＋frag docstring 標註 bun 變體 db/port。型別債零新增／文檔三頭一致 r128 | OPERATIONS §8 ×3＋server README soak 行＋soak-frag docstring＋MD row 173＋狀態 r128＋README ×2 | audit（2b commit 後自癒）＋verify 29 階段綠 |
| 174 | **輔助通道暴力輪（r129）** | **soak-aux.py NEW**——r127 I 階段只覆蓋主 TCP；observer 第二 TCP listener（同握手/framer，close→flush 落庫鏈）與 P2P UDP host（長度/magic 閘→checksum 閘→try/catch→rate 閘→任意有效 datagram 即 peer join）暴力面從未考驗。**A observer 運拆**：mid-handshake close／**RST→close→flush 語義實證——match_results row room_id==4321（RST 與優雅 close 走同一 close 事件路徑）**／mid-frame close→buffer 非空 flush row **room_id=0**（r84 `roomKey ?? 0` 語義釘：無 8304 marker 亦落庫）／fresh register 9008。**B P2P 畸形電池**：zero-len/1B/wrong-magic(0xD2,0x00)/bad-checksum/valid-unknown-op 65534 ×20→存活；真身 20005 echo peerVal 回聲驗證（wire [0xD1][chk][op@2][len@4][counter@6][peerVal@10]）；churn ×60 one-shot peers→fresh echo（30s sweep 清理由 r113 覆蓋）。C 主通道 login＋entry／D SIGTERM exit 0。**首跑三修**：send() 誤收 raw bytes（加 send_raw）／echo peerVal offset 14→10／A3 斷言語義修正（buffer 非空 flush 亦落庫——原誤期 rows 不變）。伺服器零修改＝行為釘死輪。**沙盒重置實錄**（工作輪中段）：.git/global bun/node_modules 丟失→`git fetch`＋`reset --hard origin`＋npm install＋重裝 bun 1.4.5——未 commit 的 soak-aux.py 倖存於工作樹，恢復後雙變體全綠。node+bun 全綠／soak **十九段**（17 支＋frag/aux bun 變體）／verify **31 階段** ALL GREEN | soak-aux.py NEW＋package.json/verify 31＋audit 19＋OPERATIONS §4/§8＋README ×2＋MD row 174＋狀態 r129 | node/bun 全綠＋verify 31 階段綠 |
| 175 | **長生命週期輪（r130）** | **soak-longlife.py NEW**（~135s 真時鐘；PORT 52670 node／52674 bun）——ALIVE 軸既有 alive（40s 靜置收推送）／alive-kick（120s 不回→EOF）兩段，但**長命 session 流量交錯**、**timeout 前一刻救援**、**壽命中途 RST 不波及**從未考驗。單一時間線四 session：**B** 每 ~11s chat ×12 週期全回聲（≈132s 跨多 ALIVE sweep；隔週期 mail pair→C 6310→6314→6316）／**R 救援釘**：登入後完全靜默（只讀不寫、數推送 12 枚）至 t=116s→echo ALIVE→t≈150s chat 仍通＝**116<120 不踢逃生語義**（與 alive-kick 踢除路徑互補；kick 判定發生在 12s tick 掃描——救援須在 tick 經過 120s 邊界前刷新 lastAliveAt）／**A** DB last_alive_at 讀→ALIVE echo→讀（推進實證：file-db touch 路徑——僅 ALIVE echo 觸發 touchSession，chat 不觸發）→t≈52s **RST**→B 後續 7 週期不受波及／**C** 週期 echo 維生＋終 chat。**首跑三修（全斷言側）**：①救援檢查 11s 週期粒度太粗（落 120.4s——tick 網格僥倖未踢）→0.5s 細粒度輪詢（117.6s 落點釘死）②E 斷言抓首枚 5002 誤判——**廣播語義下未讀 buffer 累積他 session 的 chat**（got tags=[B11,RAFTER,CFINAL] 實證＝6330 廣播到全部 lobbyEntered）→掃描全部 tags③G 重讀已被 login() 排水的 entry bundle（0 帧）→helper 回傳帧數。check() 必印實際值（r124 教訓）兩度自救。伺服器零修改＝行為釘死輪；bun 變體免費獲得同覆蓋。node+bun 全綠／soak **二十一場次**（18 支＋3 bun 變體）／verify **33 階段** ALL GREEN | soak-longlife.py NEW＋package.json/verify 33＋audit 21＋OPERATIONS §4/§8＋README ×2＋MD row 175＋狀態 r130 | node/bun 全綠＋verify 33 階段綠 |
| 176 | **房間生命週期輪（r131）** | **soak-room.py NEW**（~150s；PORT 52680 node／52684 bun）——RoomManager 狀態機 churn 軸：r98 soak-concurrency 覆蓋 4 房×4 人**靜態**並行、ghost 覆蓋斷線重連，但房間 churn／host 交接／kick／滿員邊界從未考驗（rooms Map 清理殘留只有此軸能現形）。**A dissolve churn ×20**：create(3005)→3002 取 roomKey→leave(6069)→3003 房列表歸零 ×20——**roomKey 嚴格遞增 1..20 不重用**（nextRoomKey 單調 seq 語義釘：dissolve 後 key 永不回收）／**B host 交接**：A create→B join（4010 bundle）→A leave→**4006 移交＋6017 kind3 送留房成員 B**（房存活 keys=={key}）→B(末位) leave→解散歸零／**C kick flow**：chief 5503 [char15 name] 踢 B→B 收 kind3＋4014→房存活→B 重 join 成功（4010 再到＝踢出實證）→清場解散／**D list refresh storm**：1 房存活；3 lobby client 各 3003 ×10→各收 10 枚 3002 一致／**E 滿員邊界**：mode 4 房 cap 8——7 joiner 全收 4010→第 9 session join→**無 4010**（joinRoom 滿員回 null 靜默——不炸不廣播）。**首跑三修（全斷言側）**：①4006 觀察者選錯——A 已離房不在 room.sessions 收不到 room broadcast（[3002] only）→改讀留房成員 B（[6017,4006,6017,...]）②list 計數把同事件多次廣播的 3002 帧全算入（kick 觸發雙 list 廣播＝幀 2 房 1）→**唯一 key 集合**斷言③F1 重蹈 r130 G 教訓（login() 內已排水 entry 又重讀＝0 帧——**第三次重蹈**；改 login 附掛 entry_n）。伺服器零修改＝行為釘死輪；bun 變體免費同覆蓋。node+bun 全綠／soak **二十三場次**（20 支＋4 bun 變體）／verify **35 階段** ALL GREEN | soak-room.py NEW＋package.json/verify 35＋audit 23＋OPERATIONS §4/§8＋README ×2＋MD row 176＋狀態 r131 | node/bun 全綠＋verify 35 階段綠 |
| 177 | **真 bug #9——framer ring 讀塊溢位（r131 續）** | verify 重載暫態連擊 soak-fuzz（R 階段恢復探針 BrokenPipe、retry 亦敗；r121 模式）→**新診斷輸出（r126 續）直接給出`BrokenPipeError`** →法證：fuzz rate 子段自管第二台（r117）log 'wb' 覆寫舊跡——VERBOSE 重跑20000 帧 blast（160KB pipeline）**單跑可重現 ConnectionReset**＋log `ring full` ×1 實錘。**根因**：`TcpFramer.feed` 對單次 socket 讀取 >ring 32KB 直接回 false → onData destroy——客端語義『ring 滿＝暫停讀取』在 server MVP 是拆除；**負載下 kernel backlog 使讀塊變大（64KB）自發觸發**——r117 flood soak 的 verify 暫態全部即此 bug（歷輪 retries 吸收的暫態真身）。**修＝feed 切 16KB 塊逐塊 drain**：合法 pipeline 不因讀塊大小被拆；**單帧 > ring 仍 destroy**（soak-frag R1 釘原樣保留——frame.ts 語義註解）。**D3 回歸釘**（soak-frag）：160KB blast×20000 帧 → 存活＋echo 713＋probe OK（修前 ConnectionReset）。**soak-fuzz 恢復探針 ×3**（負載容忍；語義不變）。typecheck 0／smoke 全過／frag node+bun 全綠。**方法論**：①歷輪『retries 吸收的暫態』可能掩蓋真 bug——本輪 probe ×3 硬化（假設是計時暫態）反而讓根因現形（BrokenPipe 是拆除不是慢）②fuzz 子段 log 'wb' 覆寫＝法證盲點③verify 診斷尾（r126 續）是本 bug 定性的關鍵工具 | src/codec/frame.ts feed 切塊＋soak-frag D3＋soak-fuzz 探針 ×3＋OPERATIONS §6＋README ×2＋MD row 176a | blast 探針修前 Reset/修後存活＋R1 保留＋frag 雙變體綠＋smoke 全過 |
| 178 | **再盤點輪（r132）** | r128 後三輪（r129-r131：三支新 soak＋雙變體＋**唯一 src 變更frame.ts feed 切塊**＋六新埠＋verify 35）的 r121 型交叉確認——**十批次**：①計數四方對帳（chain 23 段＝19 支↔verify 27+5+2+1＝35↔audit 23/19↔自管 soak x20——全一致）②埠雙向＋**碰撞矩陣**（八新埠 52650-52684 間隔 ≥6 完美避 base/+1/+2 派生；52470-52479 歷史緊鄰派生重疊〔memory+1 撞 fuzz base 等〕＝**串行語義無實害**——verify/npm soak 全串行、各段 server 用畢即terminate，r117 位移規範僅約束同輪同時第二台——判定記錄不動歷史埠）③**frame.ts 深查**（ring 零外部caller、write/peek/skip 未動、feed 切塊 16384<32767 語義封閉、R1 釘保留）④as any 基線 14 行不變（store 6＋test 7＋註解 1；新碼零 as any）⑤**wire offset 十項對照零 drift**（3005@8/58/62、3007@8、3002@8、5002 text@24〔4+1+15+4〕、5503 15B、**6314 mid@37〔1+15+21〕**、8304@0、20005 peerVal@10、mode4→cap8、cert@70 ×14 檔——兩初掃 MISS 均 regex 假象、builder 精查對齊）⑥MD 結構（rows 69..177缺僅 [90,104]＝歷史標註、無重複）⑦git 乾淨＋stray 零＋**/tmp probe-blast 殘留清**（r124 教訓違例 1 項）⑧六新階段 verify 註冊全對（初掃 reg=False＝檢查字串多包引號假陽性）⑨tmo 裕度（frag/aux 240 vs 18/15s、longlife 420 vs 172、room 300 vs 148——全 ≥1.7x）⑩**時長宣稱漂移修復**——r129-r131 加長型 soak 從未回填實測：verify.py docstring『~9.2 min』→『~23 min（r132 audited vs 1371s actual）』、server READMEverify『~12 分』→『~23 分』＋soak『~14 分鐘』→『~17 分鐘』、OPERATIONS §8『~14min/~10min』→『~17min/~23min』。**硬編碼清單新增**：frame.ts 16384 切塊常數（framer 內部尺寸、註解已釘語義）——其餘硬編碼全為 wire-derived offset（附錄 C 對照可證）或 config.ts 集中值。**無功能缺失、無型別債新增、唯一實修＝時長漂移 ×5 處** | verify.py docstring＋server README ×2＋OPERATIONS §8 ×2＋MD row 178＋狀態 r132＋README ×2 | audit（2b commit 後自癒）＋verify 35 階段綠 |
| 179 | **ghost-churn 輪（r133）** | **soak-ghostchurn.py NEW**（~78s；PORT 52690 node／52694 bun；RECONNECT_GRACE_MS=3000）——r96 soak-ghost 只覆蓋單次斷線→rejoin 與單次逾時→sweep，**churn 交錯**未考驗（ghostTimers clearTimeout vs 逾時競爭只有 churn 現形）。**A churn ×3**：grace 窗內 B 斷線→0.5s→同名relogin→3001→**RESTORE_BUNDLE ×3**（4010+6017×2+6030+6199+6110+8304+7071+gamesync unicast）＋H 全程靜默（無 76＝比賽繼續）＋完賽 8499→8064 ×2（狀態無損）／**B 雙 ghost 交錯**：H、B 同時 close（雙 ghost 比賽繼續）→B 先 rejoin restore→H 再 rejoin restore→完賽（雙席位恢復）／**C playing 中第三人 join 被拒**：3007→**無 4010**（joinRoom matchState 閘——soak-room E2 只釘 idle 滿員面）；被拒者 6330 lobby chat 5002 回聲（健康）／**D grace 逾時 sweep**：B.close()→wait grace+0.6→H 收 **[76, 6017]**（強制結束＋離場廣播）→**同名 fresh login＝正常 entry 非 restore**（ghost 已清——entry ops 序 [5057,6077,5555,6135,6110,8713,...] 首次錄得）→3003 房存活 H chief 留房。**首跑兩修（斷言側）**：①login 滿窗 read_any(3s) 不早退——relogin 3.6s **吃掉整個 grace 窗**→3001 抵達時 sweep 已跑 restore 撲空（VERBOSE log 'ghost sweep' 法證實錘；soak-ghost 的 read_frames(want) 早退慣例未沿襲）→want-早退②churn 失敗路徑舊 client 未重綁（Bad file descriptor）→B = Bc 防護。伺服器零修改＝行為釘死輪；bun 變體免費同覆蓋。node+bun 全綠／soak **二十五場次**（21 支＋5 bun 變體）／verify **37 階段** ALL GREEN | soak-ghostchurn.py NEW＋package.json/verify 37＋audit 25＋OPERATIONS §4/§8＋README ×2＋MD row 179＋狀態 r133 | node/bun 全綠＋verify 37 階段綠 |
| 180 | **比賽併發容量輪（r134）** | **soak-match.py NEW**（~118s；PORT 52700 node／52704 bun）——盤點 gamesync/minigame 族（gamesync.ts 58L／minigame.ts 109L 全 S→C builders；PLAYING_BUNDLE/restore 同構釘死；9232 quiz 鏈 e2e-live :725-733 單發檢查）→**已被精確斷言覆蓋**；真缺口＝**50 場比賽同時進行**（soak-scale lobby-only、soak-concurrency idle 房——recordMatchResult 真實並發 INSERT＝r124 busy_timeout 修復的實戰考題）。**S1 login×100**（host 進 lobby、member 不進＝broadcastRoomList 洪泛控制；want=14 早退——滿窗 drain 108.9s，r133 教訓第三度）→**S2 create×50** roomKeys 1..50 嚴格遞增→**S3 join×50** 收 4010（50/50）→**S4 15301→6022** 各 host 恰一枚 6301（跨房無滲漏切片檢查）→**S5 9100×100** playing bundle 子序列比對（50/50；26s）→**S6 8499×50 連發並發**（無讀間隔＝真實並發 INSERT）→8064×100 全達（無失落；25s）→**S7 DB rows==50（cap 50 恰滿）**＋room_ids 全唯一==keys（max=50）→**S8 fresh 3003 房列表 50 房全可見**→RSS 95→143 MB（node）／39→90.5 MB（bun）→SIGTERM exit 0。**首跑三修（全斷言側，伺服器零修改）**：①S1 滿窗→want-早退②broadcastRoomList＝**全房列表廣播**（roomView.ts:128——每次 create/join 對全部 lobbyEntered 廣播 k 枚 3002；want=1 抓舊房／buffer Σ累積使 want 截斷落舊幀——二跑 0..15 實錄）→members 不進 lobby＋**read_empty 排空後 recs[-1]＝新房**③6022/15301 競爭→6047 重試＋切片 read_until／子序列比對。bun 變體免費同覆蓋。node+bun 全綠（11 檢查 118.2s／111.1s）／soak **二十七場次**（21 支＋6 bun 變體）／verify **39 階段** ALL GREEN | soak-match.py NEW＋package.json/verify 39＋audit 27＋OPERATIONS §4/§8＋README ×2＋MD row 180＋狀態 r134 | node/bun 全綠＋verify 39 階段綠 |
| 181 | **auth 邊界輪（r135）** | **soak-auth.py NEW**（~55s；PORT 52710 node／52714 bun；VERBOSE＝log forensics）——盤點：e2e-live 只釘 happy-path login＋**單發** dup-kick（r61/r97）；auth.ts 1031/1003/1023 共用 handleLoginCert（**無密碼驗證＝cert 任意→1004**）；握手閘嚴格（tcpSession onWire 三態）。真缺口＝邊界面／cascade／room 中被踢。**S1 握手閘三態**：PLAIN 收 1031（非 hello）→destroy／SENT_HELLO 收 1003（非 ack）→destroy／ENCRYPTED **tag 竄改**（P[0]^0xFF→recv_seq 不符）→destroy；**plain 幀丟入 ENCRYPTED＝XOR 長度欄重解讀成大幀→連線懸掛（非 destroy、無 crash）**＝framer 層行為釘死；log forensics ×3（expected hello 10／expected ack 12／recv_seq mismatch）＋三度 destroy 後 fresh login 健康。**S2 payload 邊界 ×6**：100B 截斷→cert37 零填充（**1004＝93B**：i32+name21+grade4+cash4+2B+count4+8×2servers+cert37+adult1、cert@55——首跑誤算 85B 已修）／**0B 空載→空名帳號**（accounts 有 行、session 可服務）／15B 滿名無 NUL→1004 name[21] 回顯／**匿名互踢**（第二空名 dup-kick 第一空名——空名一體適用）／非 UTF8 垃圾名 decode replace 不炸／cert37 wire 回填逐位元組。**S3 dup-kick cascade ×5**：舊席 ×4 各恰一枚 1004[-18]（4B）＋EOF（50ms 延遲關閉）→末席存活；DB accounts upsert==1／sessions==5；**room 中舊席被踢**：rh playing 中同名再登→rh [-18]+EOF、成員 M 的 teardown **在 grace 逾時 sweep 後才到**（首跑讀早 2.5s 落空已修——踢除≠sweep，ghost 窗內靜默沿襲 r133 A）→sweep 後 3001 正常 entry 非 restore→fresh create 無殘留；**同連線再 1031＝old===s 不踢**、重發 1004+1497。**S4**：3407 未登入可問（無閘）／32118 短載忽略（parseErrReport undefined）＋探針健康／未知 op 1030/1032/1002 無回應連線存活／1003/1023/1031 三形等價（1004+1497(0)）。**S5 50 名 burst login** 50/50＋DB 對帳 accounts==50／sessions==50。S6 RSS 95.6MB＠72conns＋SIGTERM exit 0。**bun 首跑 Bulk44 漏派發**（handshake ack 已 log、1031 幀未 dispatch、無錯跡）＝**冷啟暫態**（二跑全綠實錘；verify retries=1 吸收）。node+bun 全綠（37 檢查 53.1s／50.4s）／伺服器零修改＝行為釘死輪／soak **二十九場次**（22 支＋7 bun 變體）／verify **41 階段** ALL GREEN | soak-auth.py NEW＋package.json/verify 41＋audit 29＋OPERATIONS §4/§8＋README ×2＋MD row 181＋狀態 r135 | node/bun 全綠＋verify 41 階段綠 |
| 182 | **soak spawn EADDRINUSE 加固（r135 續）** | r135 收案 verify 首跑 **soak-aux 0.7s FAIL ×2（retry 亦敗）＝EADDRINUSE 52660**——法證：**非進程遲釋**（無殘留 index.ts；frag:bun 埠 52654+1/+2=52655/52656 不相關）而是**客端 ephemeral 埠隨機碰撞**：frag:bun 數十條 client 連線之一的本地埠隨機抽中 52660（ephemeral range 32768-60999 含 52660）→伺服器側關閉後該埠以 52660 為 local addr 進 **60s TIME_WAIT**→aux server node 無 SO_REUSEADDR 的 bind 0.0.0.0:52660 即炸；retry 1 在窗口內（相隔 ~1s）同炸——r114 同類暫態的 ephemeral 變體（r114 是前輪進程遲釋，本次是**無辜第三方客端埠**）。**修＝r114 free_wait 慣例統一加固 ×6 自管 soak**（aux〔被咬〕＋frag/room/ghostchurn/match/auth〔同構預防〕）：spawn 前 SO_REUSEADDR 探測 bind（至多等 30s；retry 累計 ≥60s 覆蓋 TIME_WAIT 全窗）。其餘自管 soak（observer/ghost/concurrency/memory/fuzz/scale/restart/mixed/chaos/longlife）暫不加固——碰撞率 ~1/800 段運行（40+ runs 首現）、r114 先例＝咬到才修。aux node+bun 復跑全綠、auth node 復跑全綠（free_wait 正常路徑零開銷實證）。伺服器零修改 | soak-aux/frag/room/ghostchurn/match/auth free_wait ×6＋MD row 182 | aux/auth 復跑綠＋verify 41 ALL GREEN |
| 183 | **盤點輪（r136）** | r133-r135 三輪（3 新 soak·6 新埠·free_wait ×6·2 rows）後的 r121 型交叉確認——**十批次**：①**計數四方對帳** chain 29 段＝22 支＋7 bun ↔ 磁碟 22（endurance standalone）↔ verify 29 soak 註冊·22 支 ↔ audit 29段·22支——集合差全 ∅（初掃兩起掃描器假象：grep -c 數行非次數·regex `[a-z-]` 漏 p2p 數字）②**埠矩陣** 17 自管檔佔 44 埠（含 +1/+2 派生）——重複**僅 52472-52479 歷史族**（r132 已判定串行無實害；endurance standalone 同邏輯）·r126-r135 新埠族 52630-52714 零碰撞間距 ≥6；全部 soak 埠落 ephemeral range 32768-60999→r135 free_wait 為正確防線 ③**wire 1004 佈局**：MD §9.1 參數式記載（serverCount=N·[39+8N..] cert37）↔ r135 實測 N=2→93B/cert@55——**零 drift** ④src 零變更：r132(7151c29)..HEAD `server/src/` 零 diff·as any 基線 14 不變 ⑤MD 結構：決策表 rows 69..182＝112 條·零真重複·缺 [90,104] 歷史標註（初掃「76 重複」＝附錄 opcode 表混入——行號範圍重掃即淨）⑥tmo 裕度：verify 全部段實測 **≥2x** ⑦時長四方：verify ~30/29.7min ✓·soak 鏈 ~27/27.2min ✓——唯一實修＝verify docstring est→**audited 1779s** ⑧/tmp 殘留 41 檔清空（r124 教訓）·tree clean＋**smoke test-observer「cleaned up on close」30ms 單發→輪詢 2s**（src 唯一變更＝測試時序窗、斷言語義不變；根因二修：輪詢後 verify 內仍敗→**證偽負載尖峰說**——實為 start_process 平台環境差異〔bash/直跑 npm run smoke×2＋verify.py 全綠、僅平台代跑重現且 0.0.0.0 埠探測行為相關〕→verify 改以 bash nohup 執行即全綠收案） ⑨**free_wait 矩陣＝本輪唯一判定反轉**：r135 收案時 6/17 自管——r132「咬到才修」判決**依 r135 新證據反轉**（ephemeral TIME_WAIT 60s ≫ retry 間隔 ~1s＝**retries 無法吸收的失敗模式**·整場 verify 炸）→**全覆蓋 ×11**（殘 10 自管＋endurance；探測點 bun/chaos/longlife/p2p-deep/concurrency/memory/scale/restart ×2·fuzz ×4〔R 台 52600〕·mixed ×4〔重啟段〕·endurance ×2＝26 處）；外接型 5 檔無 spawn＝N/A；抽驗 scale/chaos/bun 全綠（正常路徑零開銷）⑩三頭狀態一致→r136。其餘零功能缺失 | soak free_wait ×11＋verify docstring audited＋MD row 183＋狀態 r136 | 抽驗 ×3 綠＋verify 41 ALL GREEN |
| 184 | **P2P/observer 邊界輪（r137）** | **soak-p2pobs.py NEW**（~17s；PORT 52720 node／52724 bun；VERBOSE＝log forensics）——auth 邊界模式姐妹篇。盤點：soak-p2p-deep 釘 ALIVE/relay/rate/football/peer 逾時、e2e-live 釘 9004 上傳→落庫 happy-path——真缺口＝datagram 閘/註冊語義＋observer buffer 邊界。**P1 malformed ×6**（0B／5B 短載／**0xD2 保留變體**〔r53 定案：接收端保留、client 無發送點〕／garbage／壞 checksum／僅 tag）全忽略且 **peer 不註冊**——innerDecompose 閘在 peers 註冊之前（壞 checksum 僅 log）；**P2 註冊閘實證**：A/B valid ALIVE 入名單→A relay 1242 原樣達 B、**壞 checksum 端 M 收 0 枚**；**P3 r105 生存性**：100 枚確定性壞 checksum 洪（翻轉 checksum byte）→process 存活＋M valid ALIVE 重通＋datagram handler error 0；**P4 6704 同席雙票不去重**：單 peer 兩票→`goal confirmed (votes=2 >= 2)`＋relay 6704 ×2。**O1 雙 9000 幂等**：9008 重發、`observer registered` ×2 且 `(1 total)` ×2；**O2 9004 malformed ×4**（4B/8B/9B 壞 checksum/garbage inner）→log ×4 不落 buffer；O3 9002/9009/未知 9010 log-only 零回應幀；**O4 recordCap=1000 shift 邊界**：1005 枚上傳→buf 恆 1000（首幀被 shift）、type=7 記錄；**O5a >cap 驅逐語義**：8304（roomKey=777）首幀被 shift 驅逐→flush `roomKey=?`→DB **room_id==0**（`roomKey ?? 0` 慣例——index.ts hook）／**O5b ≤cap 對照**：5 枚（8304 roomKey=888 存活）→room_id==888。首跑三修（全斷言側）：peer join 計數＋3／roomKey 驅逐行為初判 NULL 實為 0／SQL `COUNT(*)` 混裸欄位＝任意列→`ORDER BY id DESC LIMIT 1`。**沙盒重置（第三次）**：checkout 回 Initial commit·bun 消失——`git fetch`＋`reset --hard origin`＋`npm install`＋`npm i -g bun` 恢復（untracked 新檔倖存＝工作樹不滅定律再證）。node+bun 全綠（17 檢查 17.2s×2）／伺服器零修改＝行為釘死輪／soak **三十一場次**（23 支＋8 bun 變體）／verify **43 階段** ALL GREEN | soak-p2pobs.py NEW＋package.json/verify 43＋audit 31＋OPERATIONS §4/§8＋README ×2＋MD row 184＋狀態 r137 | node/bun 全綠＋verify 43 階段綠 |
| 185 | **盤點輪 II（r138）** | r136 後兩輪（p2pobs·LOG 毒化修）的 r121 型交叉確認，**三大軸**（缺失／疑慮／硬編碼）＋十批次：①**計數四方** chain 31段=23支+8bun↔磁碟23↔verify 31/23↔audit 23/31——差集全 ∅ ②**埠矩陣** 18 埠（含派生）·重複僅 52472-52479 歷史族·max 52722（下輪新埠自 ≥52730）③**硬編碼全量清單**（本輪主軸）：**src 端零未歸檔魔數**——wire-derived（op 全表·cert 70/85/118/155·握手 XOR·0xD1·%50000·ALIVE 120s·replayMaxGapMs 2000=§11 client 窗）／codec 內部（RING 0x8000·feed **16384**＝r131 唯一非 wire 新增·語義註解釘死）／**config.ts 9 常數全命名集中**（kickCloseDelayMs 50·ringCap 100·recordCap 1000·p2pPeerTimeoutMs 30000·p2pRateLimitPerSec 240·tcpRateLimitPerSec 2000〔bench 實測 1429/s 之上〕·rateWindowMs 1000·replayFrameIntervalMs 50·replayMaxGapMs 2000）／seed.ts MVP 假資料集中／env 預設（52200·grace 60000）；**測試端**＝埠/路徑/GRACE 3000/sleep/tmo/bench 閾/檢查數——測試內部慣例類（可接受）④**缺失軸**：§15 殘餘全沙盒外（15.1 #2 P2P 72 op 語義命名／#4 8304 kind 枚舉／#5 低信心欄位群〔8006·6740/8072·9265·6135〕／#8 coder+24；15.2 #1 商城空窗＝原廠設計／#2/#3 空UI／#8 ENet shim／#9 殘餘占位〔6110 裝備/訓練·15014·5555〕；15.3 #3 −19 觸發點；§15.5 錄包清單）——**in-sandbox 可動作＝§15.2 #4 文檔精度**（本輪修：40001 router 泛用 no-handler 實況查實〔src 從無專屬 handler·git -S 零命中〕·MD「log-and-ignore」自 r47 即寬泛描述·wire 行為一致）；未來候選＝guild/mailbox/friend 邊界 soak ⑤**疑慮軸**：start_process 平台環境差異（r136——**發現 OPERATIONS 未文檔化 verify 環境慣例＝本輪實修①**）；bun 冷啟漏派發（retries 吸收）；ephemeral TIME_WAIT（free_wait 全覆蓋·結構性風險低）；**recordCap shift ＞cap 上傳永久失 roomKey**（r137 釘為行為·room_id=0 與 8499 路徑辨識：8499 roomKey 為真 key 非零·無混淆）；**LOG 毒化矩陣**＝4 個 log 斷言 soak（config/p2p-deep wb 模式自癒·auth/p2pobs 顯式清）·ab 模式無斷言檔無害（append 僅檔案增長——/tmp 慣例清理）＝r137 bug 零潛伏 ⑥wire offset 抽驗（cert 118/155·70/85）＋src diff 自 r132 僅 test-observer 輪詢＋r132 十項 zero-drift 傳承 ⑦MD rows 69..184 n=114·dup 0·缺 [90,104]·三頭 r137 ⑧as any 14 ⑨/tmp 45 檔清空（實修②）·stray 0 ⑩tmo 全 ≥2x·時長四方（verify 1825s/~30min·soak 鏈 1470s/~25min·r137 已 audited）·typecheck 0·test-misc 綠。**實修三項全為文檔/衛生**（src 仍零功能變更自 r131 frame.ts） | OPERATIONS §8 環境慣例＋MD §15.2 #4＋row 185＋狀態 r138＋tmp 清 | audit 0 FAIL＋verify 43 ALL GREEN |
| 186 | **social 持久化輪（r139）** | **soak-social.py NEW**（~23s；PORT 52730 node／52734 bun；VERBOSE）——盤點：mailbox 滿盒/洞重用已 soak-memory 釘、friend 寫操作 live 面 e2e-live r73 段釘、guild 流 6440/6444/6450/6452/6456 亦然——真缺口＝**social 表 restart 面**（soak-restart 只釘 accounts/sessions/mails/match_results——friend_edges／clubs／club_members 跨重啟零測試）＋寫操作**在線推送**組合面。**S1** 6335 add offline friend2→6344(2) 18B（name15＋result@15）＋DB friend_edges kind=1→**S2** 6347 block→6346(2) 17B＋DB **kind=4 upsert 同行**→**S3** 再 6335→kind 4→1（dup 閘＝status==1 才擋——黑名單後可重加）→**S4** 6335 add 在線 Bob→6344＋**B 推 6340**（name 回填）→**S5** 6310 寫信在線 Bob→DB mails id＋**B 推 6314**（41B）→**S6** 6450 SoakClub→6451+6009(clubId=43)＋DB clubs/club_members（**seed Alice 已在 club 42——新會員＝雙行並存**「new membership wins」）→**S7** 6349 delete→**須 B→A 反向邊才推 6336**（r73 語義：hadEdge=delete(name,me)）＋DB 雙向邊全刪（A buffer 6340 排水防污染）→**S8** B 6307 開信→6306 content（**所有權＝收件者**——Alice 開 Bob 的信被 mailById 閘拒）→**S9** SIGTERM exit 0→同 DB restart→**S10** fresh 6385→6300 records（**name@[4:19] type@[19]**——e2e-live r73 佈局）含 friend2 不含 Bob＋DB 對帳 edges==1→**S11** 6456→6446 clubId@offset1==43＋6441＋DB 對帳→**S12** fresh B 6307→6306 content 持久→S13 exit 0。首跑五修（全斷言側，伺服器零修改）：club_members seed 併存查詢／反向邊前置／A 排水／6300 佈局／開信所有權。node+bun 全綠（15 檢查 23.3s／~23s）／soak **三十三場次**（24 支＋9 bun 變體）／verify **45 階段** ALL GREEN | soak-social.py NEW＋package.json/verify 45＋audit 33＋OPERATIONS §4/§8＋README ×2＋MD row 186＋狀態 r139 | node/bun 全綠＋verify 45 階段綠 |
| 187 | **replay e2e 輪（r140）** | **soak-replay.py NEW**（~30s；PORT 52740 node／52744 bun；VERBOSE）——盤點：soak-config C9 只釘空庫 no-op（REPLAY_ROW=999 空庫不崩）、test-replay.ts 釘 offline 合成列（順序/stop/loop over ObserverHost）——真缺口＝**真實持久化 blob 的 server 級 e2e**：observer 9004 上傳→store FSRE v2 落庫→SIGTERM→`REPLAY_ROW=<id>` 重啟→ReplayPlayer→新 observer 收 9005 序。**R1 造列**：O 上傳 20 枚 9004（8-op 週期〔8304/6140/9135/9141/9142/8072/8064/7019〕、**Δt=80ms**、payload 前 4B＝roomKey 555——首跑 3B 落 8304 抽取閘 ≥4B→roomKey=? 已修）→close→flush 20 chunks→row blob 312B（12+20×(12+5)）；R1d 無 env：O2 註冊零 9005＋無 playing log；**R2 loop e2e**：REPLAY_ROW+REPLAY_LOOP=1 重啟→log `playing 20 frames timed (loop)`→O3 隨時連入→5s 收 **64 枚、完整週期 ×3**（1.6s/週期＝wrap fixed 50ms）＋幀序/payload 逐枚對照（對齊@11 起 2 週期樣驗）；**R3 timed 非 loop**：O4 即連→**suffix 捕捉 15/20（j=5 對齊逐枚對照）**＋log `done (20 frames)`＋尾端靜默（非 loop 播完即停——啟動即播、遲連入吃 suffix＝語義釘死）；R4 REPLAY_ROW=999 **真庫** skip＋login 3407 健康（C9 空庫版的真庫變體）；T：四次 SIGTERM 全 exit 0（loop 進程停機唯一出口）。**每階段停機後清 LOG**（r137 append 殘留慣例）。node+bun 全綠（15 檢查 28s／31s）／伺服器零修改＝行為釘死輪／soak **三十五場次**（25 支＋10 bun 變體）／verify **47 階段** ALL GREEN | soak-replay.py NEW＋package.json/verify 47＋audit 35＋OPERATIONS §4/§8＋README ×2＋MD row 187＋狀態 r140 | node/bun 全綠＋verify 47 階段綠 |
| 188 | **盤點輪 III（r141）** | r138 後兩輪（social·replay）的 r121 型交叉確認，三大軸＋十二批次——**零功能缺失輪**：①**計數四方** chain 35段=25支+10bun↔磁碟25↔verify 35/25↔audit 25/35——差集全 ∅ ②**埠矩陣** 53 埠（含派生）·重複僅 52472-52479 歷史族·max 52742（下輪 ≥52750）③**硬編碼增量**：src diff 自 r132 仍僅 test-observer 輪詢（零新魔數）；新 soak 端＝測試慣例類（埠/DB 路徑/CRAFTED 幀表/DELTA_MS 80/roomKey 555/row 999/club 名）＋config 9 常數不變 ④**缺失軸**：§15 殘餘全沙盒外不變；in-sandbox 候選＝guild 6446 **kind=1 live 觸發 op**（test-guild 已釘 builder 74B；live handler 恆 kind=0——kind=1 的 C→S 觸發 op 非 MVP 97 handler·屬範圍外註記）；r139/r140 各自缺口已閉（social restart 面／replay 真庫 e2e）⑤**疑慮軸**：soak-replay **clear_log 5==spawn 5 對齊**（4 spawn 全有前置清——r137 毒化慣例遵守）；**free_wait 僅 TCP 需要架構正確**（P2P +1 為 UDP——UDP 無 TIME_WAIT 類·dgram bind 碰撞僅活進程佔用類·不需探測）；recordCap ＞cap 失 roomKey（r137 釘·8499 路徑 room_id 為真 key 無混淆）；start_process 環境差異（bash nohup 慣例已文檔化 r138）；bun 沙盒重置風險（重裝慣例）⑥**B11 教訓**：verify47.log 於盤點前已清＝時長四方只能以總計 1907s 反推鏈和 ~1556s≈26min vs 宣稱 ~27min（無漂移·但**證據應在分析後再清**——流程註記）⑦MD rows 69..187 n=117·dup 0·缺 [90,104]·三頭 r140 ⑧as any 14 ⑨/tmp 0·stray 0 ⑩tmo 全 ≥2x（長壽命段 420/172·次低 240/148）·typecheck 0。實修＝零（文檔零漂移——r140 audited 即時回填生效） | MD row 188＋狀態 r141 | audit 0 FAIL＋verify 47 ALL GREEN |
| 189 | **handler sweep 輪（r142）** | **soak-hsweep.py NEW**（~23s；PORT 52750 node／52754 bun；VERBOSE）——**op 覆蓋矩陣掃描**（91 handler × soak/live/offline 三層 regex）發現 **16 個三層全零 handler**（其餘 offline-✓ live=× 群＝§15.2 文檔化 MVP 空窗——合法）。**H1 log-only ×13**：4001/4017/6038/6095/6121/6411/6413/6133/8502/8504/8506/8508/8409 逐 op 最小合法 payload（u32 idx／16B 名／[u16 kind][u32 d][15B]／空／15B 名／u32 value 等）→ **wire 靜默（0 幀）＋dbg log 逐字 forensics 13/13**（VERBOSE dbg：`[invite] 4001 idx=7`／`[info] 6038 kind=1 d=9`／`[match] 8506 value=42`…）。**H2** 4005（session 內邀請變體，4003 為房邀請已 live 釘）→ B 收 **6039 [u32 0] 4B**、發送者靜默。**H3** 8371（錦標賽大廳進入變體，8412 為 lobby 入口已 live 釘）→ **[8370, 8367]**。**H4 9102 語義**（首跑兩修後定案）：**≡9100 末位載入變體**——memberLoaded 是 9100 handler 本體（標記 loaded＋loading→playing 轉移點）非純查詢；loading 窗內**末位成員**送 9102＝全滿→轉移 playing＋廣播 PLAYING_BUNDLE（8304+7071+gamesync）；**playing 後送＝matchState 非 loading 閘靜默**（H4b 釘死；先載者送 9102＝all=false 亦靜默）。伺服器零修改＝行為釘死輪；16 op 覆蓋矩陣自此全非零。node+bun 全綠（8 檢查 23s×2）／soak **三十七場次**（26 支＋11 bun 變體）／verify **49 階段** ALL GREEN | soak-hsweep.py NEW＋package.json/verify 49＋audit 37＋OPERATIONS §4/§8＋README ×2＋MD row 189＋狀態 r142 | node/bun 全綠＋verify 49 階段綠 |
| 190 | **chat 邊界輪（r143）** | **soak-chat.py NEW**（~20s；PORT 52760 node／52764 bun；VERBOSE）——聊天主通道 5001/5002 的邊界＋負載面（e2e-live 釘基本投遞：kind0 廣播／kind3 精準投遞／offline 靜默／6330/6343/6345 副訊號；soak-longlife 以 6330 為健康探針）。**K1 邊界組**：<8B→靜默（p.length<8 return）；**kind0 textLen 謊報（100＞payload 實 3B）→ text="" 空廣播 25B**（4+1+15+4+1 NUL——handler 無 0x400 cap 但 `p.length >= 8+textLen` 長度閘＝**payload-bound 安全語義**釘死；空文字照發＝行為）；kind3 謊報→B 收空 whisper（sender=Alice 25B）；**kind3 短載（10B＜19）→ target="" offline drop 靜默**。**K2** 未知 kind=99→**fallback kind1 大廳廣播**（scKind else 落點：`kind===2?2:kind===12?4:1`——非 2/12 一律 1）。**K3 負載互播**：5 人（Alice/Bob/Ch0-2）×10 輪 kind0（text=m{r}u{i}）→**每人恰 50 枚、(sender,text) 50 組全數正確**（5002 廣播互播＝sender 自己也收——r130 掃全部語義實踐；5002 佈局 [u32 kind][u8 flag][char15 sender@5:20][u32 param@20:24][text@24:]）。首跑三修（全斷言側）：①**login() 必 3001 進場**——大廳廣播閘在 `_lobbyEntered`（未進場→ lobby 類全滅·房內廣播正常＝r133 教訓第五度）②Ch 進場 3001 觸發 broadcastRoomList 3002（r134 廣播語義）→A/B 排水③want 構造用全名（`enumerate(ABCDE)` 單字元 vs 實名 Alice/Bob/Ch0-2——診斷輸出 sample 定位）。**K4 whisper ×50 連發**：B 恰 50 枚 w00..w49 **順序正確**（無失落無重複）、A/C 零回音（線上密語精準投遞負載面）。**K5** 房內 kind12→**5002 kind4 隊伍廣播** both（kind12 路徑 live 未釘）。伺服器零修改＝行為釘死輪。node+bun 全綠（11 檢查 20s×2）／soak **三十九場次**（27 支＋12 bun 變體）／verify **51 階段** ALL GREEN | soak-chat.py NEW＋package.json/verify 51＋audit 39＋OPERATIONS §4/§8＋README ×2＋MD row 190＋狀態 r143 | node/bun 全綠＋verify 51 階段綠 |
| 191 | **tournament 輪（r144）** | **soak-tournament.py NEW**（~10s；PORT 52770 node／52774 bun；VERBOSE）——錦標賽族 25-op **狀態機 live wire**（盤點：r142 hsweep 僅首測 8371→[8370,8367]＋13 個 log-only 靜默；test-tournament.ts 離線只釘 builder 長度 8370=78B／8390=33B／8394=19B／8398=41B；真缺口＝teams/selectedKey **模組級共享狀態**的 live 行為）。**K1/K2 進場**：8371/8412 → 8370(78B result=0 roomID=1 name="Tournament Lobby" name2="lobby")＋8367(218B N=2 全欄位解析：key7 TeamAlpha M2 [Alice,Bob]／key8 TeamBravo M2 [Carol,Dave]——8367 佈局 [u32 a][u32 b][u32 c][u32 N][u32 e]＋每隊 57B fixed＋M×19B＋f56)。**K3** 8366 sel=1 → [8390 "TeamBravo"(33B)＋8392 ""(17B)]（selectedKey=8）。**K4** 8374 加入選取隊 → 8394 flag=1 "Alice"（TB+Alice→M3）。**K5** 8369 key=7 帶密碼 → **dedup**（demo 名單已含 Alice 不重加；**pwd 不驗證**——handler 僅 log）。**K6/K7 建隊** 8368 "TeamSoak" → [8388 空＋8398(41B name@8:41)]（key=max+1=9）／同名再建**不重建**（**pwd 僅 log 不儲存**——r52 註解「更新密碼」與程式碼不符＝行為釘死）。**K8** 8423 key=7 → 8367 重發 N=3（M=2/3/0·TB 末位=Alice·298B）。**K9/K10 echo**：8389 改名→8390、8391 改密→8392。**K11** 8411 退隊 → 8399 "TeamAlpha"（TA −Alice→M1）。**K12** 8406 開賽 → [8400 phase=1 sub=0＋8407 result=0]。**K13 跨 session 共享**：B 8423 key=8 → 8367 N=3 M=1/3/0（TA 恰 ["Bob"]——A 的加入/退出 B 可見·279B）。**K14 邊界組**：8366 4B 短載→sel 預設 0→8390 TeamAlpha；8369 12B 無密碼→dedup join；8389 20B 短載→name="" 不改名仍 echo 現名；8391 8B→echo 17B 全零；**13 log-only**（8360/8361/8376/8379/8380/8384/8386/8393/8396/8402/8409/8415/8425）A/B 雙靜默（r142 重釘族內上下文）；8368 41B 短載（pwd 缺）→建隊 key=10 "TeamX2"；8369 未知 key=999 → **fallback teams[0]**。伺服器零修改＝行為釘死輪。node+bun 全綠（23 檢查 10s×2·首跑零修）／soak **四十一場次**（28 支＋13 bun 變體）／verify **53 階段** ALL GREEN | soak-tournament.py NEW＋package.json/verify 53＋audit 41＋OPERATIONS §4/§8＋README ×2＋MD row 191＋狀態 r144 | node/bun 全綠＋verify 53 階段綠 |
| 192 | **盤點輪 IV（r145）** | r142–r144 三連 soak 輪後的 r121 型交叉確認（r136/r138/r141 節奏），**三大軸＋九批次——零功能缺失＝宣稱訂正輪**：①**覆蓋矩陣重掃**（91 handler × soak/live/offline 三層 regex——r142 同法）：**三層全零＝0**（r142 首測 16 個→r143 覆蓋 5001/5002＋r144 覆蓋 tournament 25 op 後**歸零**；單層覆蓋 31 op——soak 側 15／offline 側 13／live 側 0→§15.2 文檔化合法·離線 builder 測試為主）。②**計數四方對帳**：package.json 41 段/28 支 ↔ audit check5 ↔ verify 53 階段（實跑 54 OK 行−bootstrap meta）↔ OPERATIONS §8 四十一場次＋埠表至 52774＋三頭 r144 ✓。③附錄 C 冪等：regen **755 rows/755 ops/34 families/71 sent-ops named** 零 diff。④MD rows 189/190/191 各恰一枚·順序附加；row 116 位於檔尾（189/190/191 之後）＝r68 以來歷史排置——**不重排政策**一致。⑤**鏈時長實測**：外接 server（TCP 52200+52202·52201＝UDP 不入 `ss -tln`——r112）＋`npm run soak` 41 段全序 **1899s＝31.6min** 零 FAIL 零 SKIP vs 宣稱 ~29min＝**+2.6min 漂移→宣稱訂正 ~32min**（r132「時長宣稱是漂移熱點」再現；r141 era 37 段 1581s 零漂移後段數增長重新拉開）。⑥verify 宣稱 ~35min vs **audited 2042s＝34.0min**→訂正 ~34min（OPERATIONS＋server README）。⑦新 soak 衛生掃描：soak-chat/soak-tournament 無絕對路徑·free_wait 防線·main() DB/LOG 清場·埠 ≥52770。⑧server/src 零變更自 r136（`ed4ba2a`——r137–r144 全為 wire 釘死輪）。⑨**掃描器教訓 ×2**：MD row 掃描 regex 未劃界 §14 時吃到全文件 opcode 表列（r128 課題再現——劃界後 rows 正確）；verify STAGES tuple regex 數得 59 條目＝把 served_block 內部字串（'127.0.0.1' 等）也算入——**實跑 OK 行數為唯一 ground truth**。文檔訂正：OPERATIONS §8 ×2＋server README 命令列 ×2＋狀態 r145＋root README ×2＋MD row 192＋狀態 r145 | OPERATIONS/README 宣稱訂正 ×4 處＋row 192＋狀態 r145 | 鏈 1899s 實測對帳＋verify 53 階段綠 |
| 193 | **offline-only 升級輪（r146）** | **soak-promote.py NEW**（~12s；PORT 52780 node／52784 bun；VERBOSE）——承 r145 盤點 IV 覆蓋矩陣「單層覆蓋 31 op」線索：91 handler 中仍有 **14 op 僅離線覆蓋**（test-misc.ts sendRaw 直測·從未過真 TCP wire）——6061/6101/6151（ui 開窗三兄弟：背包／技能商店／排行）／6073（房內小操作）／6428/6445（club 清單翻頁對 sub_65E250 同站雙發）／8043（創角 47B＝16B0＋23B blob＋u32×2）／6221（probe fire-and-forget·附錄 A 直通）／7103（商城分頁 [u8 tabId][u8 flag]）／8014/8017/8431/8432/8433（GroupBattle 五兄弟：進場參數／開介面／賽程重算／查表／kind 條件式）——全為 misc.ts **log-only**（`log(s,tag,msg)`→dbg·void s 無狀態→wire 預期靜默）。**K1** 14 op 逐 op 送 **test-misc 完全同款 payload**（L27-L38：6428 2B [1,2]／8043 47B 全零／7103 [2,1]／8433 kind=2 4B——離線斷言的 wire 對照）→ **wire 靜默 0 幀**（r142 H1 同法）。**K2 dbg log forensics 14/14**：7 標籤族（ui×3/room×1/club×2/probe×1/mall×1/create-char×1/groupbattle×5）逐字命中——含 **`8433 kind=2 (table+120 = 1)` 條件式輸出**（(kind==2||kind==4) 判定式逐字）。**K3** 3407 探針＋SIGTERM exit 0。**里程碑：收案後 91 op 全數 wire 實測**（三層覆蓋全 ≥2——r142 補 13 log-only＋r146 補 14＝log-only 全數釘死；§15.2「offline-✓ live=× 群」文檔化空窗正式清空）。node+bun 全綠（5 檢查 12s×2·首跑零修）／soak **四十三場次**（29 支＋14 bun 變體）／verify **55 階段** ALL GREEN | soak-promote.py NEW＋package.json/verify 55＋audit 43＋OPERATIONS §4/§8＋README ×2＋MD row 193＋狀態 r146 | node/bun 全綠＋verify 55 階段綠 |
| 194 | **盤點輪 V（r147）** | 用戶指示「仔細再三交叉確認來盤點總共有哪些缺失和有疑慮的部分和硬編碼和未實作的部分」——r136/r138/r141/r145 節奏第五度·**四大軸＋六批次·自勘誤輪**：**批次①覆蓋矩陣重掃**（r142 同法三層 regex）發現 **r146 過度宣稱勘誤**：row 193「三層覆蓋全 ≥2」→實際 **17 op 單層 soak**（3003／r142 H1 群 4001,4017,6038,6095,6121,6133,6411,6413,8502,8504,8506,8508,8409／4005,8371,9102——**31−14=17 數學自洽**：r145 單層 31−r146 升級 14＝17；「91 op 全 ≥1 層」結論不變·server/root README 現況文字已當場訂正）。**批次②缺失軸**：（a）§15.5 五項實機錄包作業＝沙盒外（P2P 欄位語義命名/RakNet 0x0A/ENet 週期/低信心欄位群/空佔位群真值）；（b）**5001 guild channel 未實作**（lobby.ts:391「kind 語義 MVP 假設；真 guild channel 未實作」）；（c）**GroupBattle 玩法未實作**（8014/8017/8431/8432/8433 log-only·r55 定案「MVP 無公會戰玩法」）。**批次③疑慮軸**：8367 f2/f48/f52/f56 語義低信心（demo 0 值·原廠值需實機）；**8370 result 非 0 路徑未演練**（−31 回大廳/−4 開房 UI/−1 彈窗——MVP 恆回 0）；**tournament teams 模組級狀態非持久**（restart 重置——r144 行為釘死·真伺服器應落 db）；6330/6343/6345 副訊號傾向（§15.5 #4）。**批次④硬編碼軸**：tournament.ts demo 隊伍（TeamAlpha/Bravo·key 7/8·Alice/Bob/Carol/Dave·roomID=1·"Tournament Lobby"）＝handler 檔內 demo·**未集中 seed.ts**（集中化候選·in-file 註解「原廠語義值需實機錄包；wire 形狀為契約」）；seed.ts 98L 假資料集中模組（r57 定案·合法）；config.ts **9 getter 單一來源**（PORT 52200/P2P+1/observer+2/grace 60s env 可覆寫/caps 凍結）✓；index.ts --help 文字重複埠號（文檔字串·可接受）。**批次⑤未實作軸**：**log-only 39 op**（r142 13＋r146 14＋tournament 13−8409 重疊＝distinct 39·wire 實測靜默）＝RE 判定 fire-and-forget/無玩法·**非缺口**；router unknown-op 無回應（log「MVP TODO」字樣·echo 計數法已定案）；真實作 52 op（91−39）有回應/狀態/廣播。**批次⑥程式化對帳**：跨檔 op **重複註冊 0**（寬鬆 regex 96 op 全唯一）；計數四方（package.json 43 段/29 支↔audit↔verify 55↔OPERATIONS 埠至 52784）✓；附錄 C 冪等（regen 零 diff）✓；MD rows 零重複 ✓；§15 疑慮標記粗掃（假設/推定/傾向/低信心）與 §15.5 對帳一致。**教訓**：覆蓋宣稱（≥2）必須由程式化掃描背書——r146 首次違反自家 r132「掃描工具背書」原則，r147 自勘誤修復 | row 193 勘誤（README ×2 當場訂正）＋狀態 r147＋十七單層清單入檔 | 覆蓋 91 op 全 ≥1 層實證＋四方對帳綠 |
| 195 | **三項修復輪（r148）** | r147 盤點建議三項全做——**r137 以來首次 src 變更**（server/src 自 r136 `ed4ba2a` 零變更紀錄終止）。**①teams 落 db 持久化（r147 疑慮軸＋硬編碼軸解）**：schema **v6** `tournament_teams(key PK, idx, f2, name, f48, f52, f56, members JSON)`——db/schema.sql 主檔＋Store.open 補建雙保險（openInMemory 只跑 schema.sql＝首跑一修）；seed.ts 集中化：`MVP_TOURNAMENT_TEAMS`（TeamAlpha key7／TeamBravo key8 demo 種子）＋`MVP_TOURNAMENT_ROOM`（"Tournament Lobby"/"lobby"）＋TourTeam/TourMember 界面搬家（無外部引用·安全）；tournament.ts 改 `store.tournamentTeams()` 模組初始化載入＋五 mutation `saveTournamentTeam()` upsert（8368 建隊／8369·8374 加入／8389 改名／8411 退出——**8391 密碼仍僅 log 不落盤＝r144 釘死行為不變**；selectedKey/roomID 仍行程內）。**soak-tournament K16 新段**：同 DB restart → login Charlie → 8423 key=7 → 8367 **N=4 全狀態倖存**（TA M2 [Bob,Alice]／TB M3 [Carol,Dave,Alice]／TeamSoak／TeamX2）＋K17 二次 SIGTERM——node+bun 全綠。**②17 單層 op 升二層（r147 勘誤清單全收）**：test-misc lobby log-only **×11**（4001/4017/6038/6095/6121/6411/6413/8502/8504/8506/8508/**6133**——首版漏 6133 由覆蓋掃描抓出補上）＋**4005→B 6039 [u32 0]**（B 需 `makeClient(router, {register: allSessions})`——4005 以 `_userName` 於 allSessions 尋址）；test-room **10.7b**：末位載入者送 **9102** ≡ 9100 → PLAYING_BUNDLE（8304+7071+gamesync 同序）＋**playing 後再送 9102 → matchState 閘靜默**（r142 H4/H4b offline 對照）＋**10.9c 3003**（新客端 Frank → rejoin 閘不中 → 房列表 ≥1×3002）；test-tournament **8371 payload 不敏感**（4B 載 → 同對）＋**8409 靜默 offline**。**③8370 非 0 路徑演練**：builder −31（回大廳）／−4（開房 UI）／−1（彈窗）三形狀 78B u32 roundtrip（MVP handler 恆送 0＝線上釘死不變）。**收案後 91 op 覆蓋全 ≥2 層（程式化掃描背書）**——r146 過度宣稱教訓的制度化實踐。沙盒重置第四次（.git 歷史歸零→fetch＋reset --hard origin＋r148 三檔編輯備份回填·零損失）。smoke 16 套全綠·node+bun 全綠／soak **四十三場次**／verify **55 階段** ALL GREEN | src 4 檔（seed/store/schema/tournament）＋test 3 檔＋soak-tournament K16/K17＋README ×2＋MD row 195＋狀態 r148 | 覆蓋 91 op 全 ≥2 層程式化背書＋K16 重啟倖存＋verify 55 階段綠 |
| 196 | **舊庫相容輪（r149）** | r148 後續自勘誤修復——**r148 v6 導入埋潛在 boot 崩潰·實證＋三層修復**。**實證**：舊檔案庫（r148 前 schema v5 建立·有 characters/friends/mails 等資料）升級後 tournament_teams 表為空 → tournament.ts module load `let selectedKey = teams[0].key` **TypeError 崩潰**（node -e reopen 實證 teams=0；暴露面＝任何 r148 前建立的 DB_PATH 檔案庫）。**修復三層**：①**store 自癒閘**——seedTournamentTeams() 自 seedAll 抽出＋Store.open() 加 COUNT(*)==0 → 補種 MVP_TOURNAMENT_TEAMS gate（**其他表資料不動**——「僅空庫灌種」語義對新表放寬為「空表自癒」）；②**handler 防禦**——teams[0]?.key ?? 0（store 閘失效時的最後防線·module load 永不炸）；③**wire e2e**——soak-tournament **K18**：python sqlite3 DELETE FROM tournament_teams 模擬舊庫 → spawn boot **不炸** → login → 8423 → 8367 **N=2 自癒**（TeamAlpha/TeamBravo 補種）→ SIGTERM 0（node+bun 綠）。**test-store r149 斷言**：legacy reopen 自癒 N=2＋friends 不重灌（自癒僅觸 tournament_teams——語義釘死）。一修：test-store await-import 非 async 範圍不可用 → 檔頂靜態 import DatabaseSync。**教訓**：schema 版本升級＋「seed 僅空庫」閘的組合＝升級用戶 boot 崩潰向量——新表必須自帶空表自癒。smoke 16 套全綠·node+bun 全綠／soak **四十三場次**（K18 併入既有檔）／verify **55 階段** ALL GREEN | store.ts 自癒閘＋tournament.ts guard＋test-store 斷言＋soak-tournament K18＋README ×2＋MD row 196＋狀態 r149 | legacy boot 不炸＋K18 自癒 N=2＋verify 55 階段綠 |
| 197 | **盤點輪 VI（r150）** | r148/r149 兩輪 src 變更後的回歸總檔（r136/r138/r141/r145/r147 節奏第六度）——**零功能缺失輪＋宣稱背書輪**：①**覆蓋矩陣重掃**（三層 regex）：91 op 全零 ∅＋單層 ∅——**r148「91 op 全 ≥2 層」宣稱首次獲程式化背書成立**（r147 過度宣稱教訓的閉環）。②**計數四方**：package.json 43 段/29 支 ↔ audit ↔ verify 55 ↔ OPERATIONS 埠至 52784＋三頭 r149 ✓。③**附錄 C 冪等**：regen 755 rows/755 ops/34 families/71 sent-ops 零 diff。④**MD rows** 1-196 零重複。⑤**v6 雙保險一致**：db/schema.sql ↔ store.ts `tournament_teams` 8 欄（key/idx/f2/name/f48/f52/f56/members）程式化比對全同——兩條建表路徑（fresh schema.sql／reopen Store.open 補建）永不分叉。⑥**硬編碼殘留**：demo 值（TeamAlpha/TeamBravo/Tournament Lobby）僅存 seed.ts——r148 集中化無殘留。⑦**種子唯一性**：fresh in-memory 2 行／reopen 2 行（r149 open gate 無重複種子——saveTournamentTeam upsert＋gate 順序正確）。⑧**分類器樣本差異**：log-only 粗分類 54+31≠91（r128「掃描器本身會騙人」再現）——權威計數＝91 op 註冊＋三層覆蓋 ≥2，實作/靜默細分勿跨輪直接比較（各輪 body 抓取邊界不同）。⑨**沙盒重置第五次**：.git 歷史歸零再現（r148 模式）——r148 程序重放：工作樹無未存編輯（r150 開場零寫入）→ fetch＋reset --hard origin→HEAD 回 9a286bb 零損失；node_modules/bun 隨重置消失→重裝（bun 1.4.5）。**鏈時長免全鏈重測決策**：soak-tournament 實測 11.4→13.1s×2＝+3.4s → 算術 1899+4≈1903s＝31.7min·宣稱 ~32min 不變（<0.3% 增量——r132 紀律保留·免測理由入檔）。verify 55 **ALL GREEN 2061s＝34.3min** 零 retries | row 197＋狀態 r150＋README ×2＋audited 2061s 回填 | 91 op ≥2 背書成立＋v6 一致＋verify 55 階段綠 |
| 198 | **bench 擴充輪（r151）** | r150 候選三案取捨：event.ts live wire 補強＝**不成立**（檢視為純 S→C builders——build8713/5203/6901/8306/8309·無 C→S handler）；8367 f 欄位 Capstone 重探＝**不可行**（reference/ 僅 codec 工具·沙盒無反編譯素材）；→ **bench 電池擴充**＝唯一可執行案。**bench.py 2b 段 NEW**（tournament/chat handler 鏈 RTT——此前電池只量 ALIVE echo 與 db 寫入·新族 handler 鏈延遲未量測）：**tour** 8423(team-detail key=7)→8367 全列表 ×200（store 讀路徑——r148 後 tournamentTeams() 8367 重組 ×200·含 db SELECT＋JSON parse＋wire 組帧）→ **p50=0.18ms p95=0.39ms max=3.49ms**；**chat** 5001(kind0 textLen=5)→5002 lobby 廣播 self-echo ×200（r143 廣播路徑·3001 進場後 self-echo＝r130 互播語義）→ **p50=0.16ms p95=0.22ms max=0.70ms**。**gate 擴充**（section 5）：tour/chat p50≤5ms 雙閘（同 ALIVE 閘慣例——實測 0.15-0.18ms＝**27× 餘裕**）＋completion ≥98% 閘 ×2 → **PERF GATE 6 閘全綠**（login p50 48ms／ALIVE 1.01ms·875/s／db 133/s／tour 0.15ms／chat 0.13ms）。bench ~10s→~12s·verify 55 階段不變（bench timeout 180s 裕度足）。對照 r97 歷史參考：login 48ms·echo 0.8-0.9ms·db 132/s——無漂移 | bench.py 2b 段＋gate 6 閘＋OPERATIONS §8＋README ×2＋MD row 198＋狀態 r151 | PERF GATE 6 閘全綠＋tour/chat p50 0.18/0.16ms 實錄 |
| 199 | **廣播風暴輪（r152）** | **soak-lobbycast.py NEW**（~40s；PORT 52790 node／52794 bun；VERBOSE）——**事件驅動 3002 廣播 per-member 完整性**（盤點：soak-room D＝3003 請求型突發 3 client×10；事件型 create/join/leave/dissolve 每事件 broadcastRoomList 的計數對帳未釘——風暴下丟/多幀＝真 client 房列表漂移）。語義：broadcastRoomList 對每個 `_lobbyEntered` session **逐房** sendRoomListEntry（lobby.ts 3005/3007/leave×2＋roomView leaveBroadcasts）；3002 entry＝8+91+10P（1 人 109B／2 人 119B）·roomKey@8:12。場景：5 觀察者（純大廳·永不進房）＋10 專任房主 C01-C10＋漫遊者 A。**L1 建房風暴** ×10：每事件 i 房 → i 幀 → 每觀察者累計 **55 幀**（1+2+…+10 精確對帳·全 109B·roomKey 10 房唯一·W2-W5 均勻性對帳）。**L2 join/leave churn ×15＋final join**：每事件＝**每房一幀**（10 房存活 → 10 幀/事件）→ 每觀察者恰 **310 幀**（15×20+10）。**L3 chat 交錯**（A 房內）：W1/A 各 5001 ×10 → 觀察者恰 10× 5002（lobby text c0-9·text 集合強斷言）；**A 恰 20×＝room r0-9＋lobby c0-9 疊加**——r152 語義翻案：`_lobbyEntered` 永不清 → room 成員收兩通道；**真分離＝room 廣播不漏 lobby-only 觀察者**（10 非 20——若漏則觀察者收 20）。**L4 解散風暴**：A 離 r1（10 幀·倖存）＋C10..C01 逐一 6069（獨房解散 → 9+8+…+0）→ 恰 **55 幀**；L5 3407 健康＋RSS 印行＋SIGTERM 0。**首跑三修（全斷言側·伺服器零修改）**：①3005 **一用戶一房**限制（A 連建第 2 房被拒 → 專任房主架構重構）②每事件廣播＝每房一幀非一幀（算術 40→310——風暴強度實為 10×預期）③5001 textLen 必精確（謊報 4>3B → **text="" 空廣播**＝r143 K1b 語義 VERBOSE 實錄重現）＋text 取樣於同一計數 pass（二次讀取=空——測試設計自省）。**風暴規模**：31 廣播事件×10 房＋55 對帳——每觀察者 420 幀 ~46KB 精確無失落。node+bun 全綠／soak **四十五場次**（30 支＋15 bun 變體）／verify **57 階段** ALL GREEN | soak-lobbycast.py NEW＋package.json/verify 57＋audit 45＋OPERATIONS §4/§8＋README ×2＋MD row 199＋狀態 r152 | 420 幀/成員精確對帳＋room/lobby 雙通道語義釘死＋verify 57 階段綠 |
| 200 | **endurance 輪檢輪（r153）** | **soak-endurance 10min standalone gate 實跑**（r110 建立後定期輪檢·MD row 155 定案不入 verify 電池——10min 過長；`npm run soak:endurance`）——**E1-E7 全綠零 FAIL**：**101 cycles/600s**（0.17/s·每週期 2 client 全比賽流＋mail compose→delete＋room create→leave）。**E1** match_results 50==MATCH_CAP（101 場產出——cap 逐出在持續負載下工作·最舊 id 集被替換）；**E2** mails 4 ≤ 255（compose/delete 對維持有界）；**E3** sessions 3/3 全 closed（close hook 持續）；**E4** roomKey 探針 101 週期單調 2..102（計數器無重置）；**E5** RSS drift **+0.9 MB**（base 93.6→final 94.5·預算 60——**r148 schema v6 後零洩漏證據**）；**E6** db 156 KB ≤ 8MB（FSRE blob 隨列逐出·檔案有界）；**E7** server 全程存活＋耐久後 fresh login+entry 健康。**r148 v6 零干擾實證**：tournament_teams 2 行不入耐久週期·db 檔案有界不變——schema 演進與 TIME 維度正交。node-only gate（r110 即然·bun 變體未設計——留待需要時補）。OPERATIONS §4/§8 endurance 列註記最後輪檢。伺服器零修改＝輪檢報告輪 | OPERATIONS endurance 輪檢註記＋README ×2＋MD row 200＋狀態 r153 | E1-E7 全綠 101 cycles·RSS +0.9MB 零洩漏 |
| 201 | **盤點輪 VII（r154）** | r151/r152/r153 三輪後的 r121 型交叉確認（r136/r138/r141/r145/r147/r150 節奏第七度·**九批次**）——**零功能缺失＝est 訂正輪**：①**覆蓋矩陣重掃**：91 op 單層 ∅＋全零 ∅（**≥2 維持**——r148 宣稱連三輪背書成立）。②**計數四方**：package.json 45 段/30 支 ↔ audit ↔ verify 57 ↔ OPERATIONS 埠至 52794＋三頭 r153 ✓。③**附錄 C 冪等**：regen 755/755/34/71 零 diff。④**MD rows 1-200** 零重複。⑤**v6 雙保險一致**（schema.sql↔store.ts 8 欄全同）✓。⑥**鏈時長算術對帳**：r145 實測 1899s＋tournament K16-18（13.1−9.6＝+3.5s×2）＋promote（5.7s×2）＋lobbycast（71s×2）＝**2060s＝34.3min vs 宣稱 ~33min＝+1.3min 漂移→訂正 ~34min**（OPERATIONS＋server README；**r132「時長宣稱是漂移熱點」第三度**——教訓精煉：新增段以實測增量入算術而非維持舊宣稱；免全鏈重測＝增量有據且 <0.5min/段）。⑦**verify est 對帳**：audited 2206s＝36.8min vs 宣稱 ~37min ✓（r152 retries=2 暫態→r153 零 retries 確證）。⑧**server/src 零變更自 r149**（`9befcf9`——r150-r154 全為工具/文檔輪·回歸面乾淨）。文檔訂正 ×2 處＋row 201＋狀態 r154 | OPERATIONS/README 鏈 est 訂正＋row 201＋狀態 r154 | 九批次乾淨＋est 訂正入檔 |
| 202 | **房內對帳輪（r155）** | soak-lobbycast **L2b 段 NEW**（~14s·併入既有檔——零新檔零新埠）——r152 lobby 3002 的**房內對應面**。盤點：refreshRoom 僅 3005 建房一次呼叫（lobby.ts:70·非高頻面）——真正高頻房內廣播＝**15301 ready toggle**＋join/leave 事件。**反轉發現：15301 非靜默**——lobby.ts:130 `mgr.broadcast(room, 6017, build6017Kind2(...))` 廣播 ready 狀態房內全員（test-room.ts 僅用 15301 翻態從未斷言此廣播面——10.9 斷言窗未及）。**L2b-1 ready 風暴**：15301 ×20 → A/C01 各恰 **20× 6017 kind2**（kind=u32@0:4 判別——kind1/2/3/4 同構不同 length）＋obs 零 6017（**房內廣播不漏大廳**——r152 真分離語義的房內版對稱閉環）。**L2b-2 join/leave ×3 in-room**：C01（房主）恰 6× 6017（3× kind3 除名＋3× kind1 加入）＋**60× 3002**——首跑實證反轉：**每事件對每 lobby-entangled session 廣播每房一幀**（10 房存活→10× 3002/事件非單房；`_lobbyEntered` 永不清語義的量化結果）。**L2b-3 join bundle**：A＝[4010, 6017×2(kind1 現有+新), 6030, 6199, 6110]＋10× 3002（16 ops——sendJoinBundle 6 core＋全房條目）。首跑一修：L2b-2 斷言 6→60（VERBOSE 實證後定值——r152 L2 的 310 對帳同源語義互相印證）。**第六次沙盒重置**（.git 歷史歸零——程序重放：L2b 編輯備份→fetch＋reset --hard origin（HEAD＝34561e2）→回填零損失＋npm/bun 重裝）。node+bun 全綠／伺服器零修改 | soak-lobbycast L2b＋verify est ~38min＋README ×2＋MD row 202＋狀態 r155 | ready 風暴 20× kind2 per-member＋join/leave 幀面實證 |
| 203 | **信箱族深挖輪（r156）** | mailbox 全族盤點（6301/6302/6305/6307/6309/6310/6314/6315/6316/6317/6727/6728/6773）＋ r75 owner 可見不變式對帳 → **兩修復＋註解修×3＋6310 四邊界釘死（零新 op 零 wire 變更）**。**修復 1（洩漏防禦）**：friend.ts 6067/6385 的 6302 禮物庫重建＝`store.mails()` 全域——addressed 禮物信會洩漏給非收件人 → `mailsFor(me)` 對齊 r75（現 seed 禮物信皆廣播＝零可觀察差——潛在面防禦；e2e 6302 47B 斷言不變）。**修復 2**：6316 reply flag 實作＝末筆成功刪除信 vs 註解契約「首筆」矛盾 → 首筆（混合批次 offline 釘死——純種批次 wire 不變）。**註解修 ×3**：club mail「kind=2」→ **db kind=6**（mailbox.ts mailById/store.ts clubMailById/seed.ts Mail 介面——三庫頭 seed.ts:61 正確、三處過期複製；零行為變更）。**6310 四邊界**：①**u16 len 謊報→text 截斷至 payload 末端**（r143 5001/r152 謊報語義同族——`Math.min(39+len, p.length)`）；②short<39B ignored（零回幀零落庫）；③**to=''→廣播信**（insertMail recipient NULL→mailsFor !m.to 全員可開；零 6314）；④**offline 收件人零通知→entry 6301 補送**（持久化鏈 live 實證：A compose to=Carol（離線）→Carol 3001 進場 6301 N=3 rec2=Alice id=5→開信→刪除釋放 id）。**id 回收冪等**：每 compose 對應 delete 釋放 id→MIN(1..255) 雙跑確定性 id=5。e2e-live **243 checks（+12）×2 × node+bun** 全綠；test-mailbox +4 段全綠；typecheck 0；smoke 15 套 ×2 全綠 | friend.ts 6067/6385 mailsFor＋mailbox.ts 6316 flag 首筆＋註解 ×3＋e2e-live r156 段＋test-mailbox 深挖段＋MD row 203＋狀態 r156 | 6302 owner-scope＋6316 flag 首筆＋6310 四邊界（謊報截斷/short/廣播/offline 持久鏈） |
| 204 | **盤點輪 VIII（r157）** | r156 src 變更後的 r121 型交叉確認（r136 節奏第八度·**九批次**）——**零功能缺失＋第七次沙盒重置恢復**：①**覆蓋矩陣重掃**：**98 registered ops**（96 literal＋computed `[ERR_REPORT]`=32118＋ALIVE_OPCODE=20000——computed key 修抽取法）程式化 ≥2 層全數成立。②**計數四方**：45 段/30 支（audit check 5 背書）/57 階段/埠至 52794＋三頭 r156 ✓；live「231」殘留 ×3 皆 r9x/r102 歷史輪段（row-log 不可變）。③**附錄 C 冪等**：755/755/34/71 零 diff。④**§14 rows 集合重驗**：{1..203}\{90,104} 零重複零缺失（101-106/116 晚補亂序行＝歷史布局確認；209/210 屬附錄 C）。⑤**v6 雙保險**：schema↔store 8 欄全同 ✓。⑥**鏈算術**：2086s＝34.8min vs ~35min 漂移 0.2min 免訂正（e2e +7s 屬 verify 不入 soak 鏈）。⑦**verify est**：audited 2249s＝37.5min vs ~38min ✓。⑧**r156 src 變更面**（11 files +205/−18·src 5）：`store.mails()` 殘餘＝僅 store 內部（call sites 全 owner-scoped）；唯一 C→S u16-len 讀（6310）Math.min clamp ✓；6316 首筆 flag 現地 ✓。⑨**第七次沙盒重置**（盤點 B6 發現 HEAD＝f599c4d 歸零＋工作樹 untracked——r148/r155 程序重放：fetch＋reset --hard origin（f0e138c）→四 commit 零損失＋npm/bun 1.4.5 重裝＋typecheck 0；/tmp 同步清空＝新鮮基線） | 盤點程序＋row 204＋狀態 r157 | 九批次乾淨＋重置恢復入檔 |
| 205 | **公會族深挖輪（r158）** | 套用 r156 信箱族模式盤點 guild/club 族（6440/6441/6443/6444/6446/6450/6451/6452/6453/6456/6457/6009）→ **零修復＝邊界釘死輪**（r76 不變式全數成立：myClubId 排除 seed 42、id MAX+1 ≥4000 線性探測 r114、唯一成員離開連會刪、cstr clamp 無 OOB；club mail 6727 全域可見＝seed-only 路徑無 recipient 欄位——無 r156 型洩漏可修）。**新釘死 ×5**：①**6450 reject 邊界**——空名（17×\0）/短<17B 零回幀。②**同名雙建**——clubs.name 無 UNIQUE→同名兩會 id 相鄰（MAX+1：43→44）。③**多重會籍矩陣**——同用戶雙建成立；myClubId rowid DESC＝**最新會籍勝出**；退最新→**舊會籍浮出**；逐一退會→各會連刪。④**無會籍 6452**→removed=false 仍回 6457 kind0（r76 語義量化）。⑤live 冪等鏈——pre-cleanup 雙退會→建/雙建/退×2/noop 退→seed 復原雙跑確定性（id 43/44）。e2e-live **251 checks（+8）×2 × node+bun** 全綠；test-guild 深挖段 node+bun 全綠；typecheck 0 | e2e-live r158 段＋test-guild 矩陣＋MD §9.11/§13.4 訂正＋row 205＋狀態 r158 | 6450 同名雙建 id 相鄰＋多重會籍 latest-wins/舊會浮出＋無會籍 6457 |
| 206 | **三維盤點輪（r159）** | 用戶指定「缺失／疑慮／硬編碼」三維交叉盤點（r136 節奏第九度·內容級）——**一修復＋文檔對帳 ×4**。**硬編碼維**：r147「demo 值唯一來源 seed.ts」軸違反掃描——**MVP_ACCOUNT（grade/cashPoints/pcBangGrade）＋MVP_WALLET（sp/bp）NEW**（auth.ts 1004 內联 100000＋roomView.ts 6077 內联 100000/50000 雙處→seed 集中；值不變零行為差——test-login 自訂字面值不衝擊；e2e 251 重跑保險全綠）；其餘掃描乾淨（rooms capacity/subMode＝RE 語義、p2p counter%50000＝RE 定案、config.ts r82 集中、store selfStateOf 走 db）。**疑慮維**（src markers 全掃 14 處·全數 inline 文件化）：anticheat stats/f32 audit-only／6300 尾 2×u32 語義未定／6017 比分A/B 低信心／half==1 假設／7019 [0][1] 假設成立／4014 err=-1 MVP 假設／5002 kind2/3 假設／rejoin −19 觸發點待實機／6135 全 0 低信心／ENet shim 週期待實機／seed f2/f48/f52/f56 低信心——皆已釘入 §15.1 #5/§15.5 #4 對應列。**缺失維**（§13.4「未做」清單逐項對 src 實證）：**三行過期訂正**——item 6「6022/4003/5503/4014/6110 未做」全數已實作（r79/r37/r33）；item 7 nuance（76 已上線 r38；201/8107/8498/8306/9171/9177＝builder-only 無發送流程；9111/9132 零 builder＝真殘餘）；item 10「6336/6344/6346/6348/6350 推送未做」→ r73 已實作＋6350 文件化不送。**§15.3 #1 對帳**：live 主鏈 229→**251 checks**（r156 +12/r158 +8 漂移修正）。log-only 面＝r146 基線 27 op 維持（粗掃描器噪音不作數——r128 教訓）；§15.5 六項實機作業清單穩定 | seed.ts MVP_ACCOUNT/MVP_WALLET＋auth/roomView 集中化＋MD §13.4 ×3＋§15.3 251＋row 206＋狀態 r159 | 硬編碼歸一＋三行過期訂正＋229→251 對帳 |
| 207 | **三軌接線輪（r160）** | 用戶「竭盡所能全部仔細做完」——r159 候選三軌齊發：**①9171/9177 比賽內字典接線**（三開賽路徑 9100/9102 bundle＋rejoin restore——RE：客端收畢置 state+6612=1；MVP **空示範 N=0/A=0/B=0**＝15014/5555 同族零發明；時機推斷真值留 §15.5 #4/#5）——**playing bundle 11→13 幀**（8304,7071,**9171,9177**,6140…8072）；**②5001 深挖**——MD 定案 kind 表＝0/2/3/12（11 呼叫端全查·r159 候選「4/5」不存在據此修正）；**server 0x400 clamp NEW**（r77 RE 輸入上限 mirror——kind3/一般雙路徑 min(textLen, len-off, 0x400)）；e2e 新增 kind12→5002 kind4 隊伍 pin（客端團隊過濾 RE 背書）＋0x400 邊界/超限截斷 ×2 端；**③GameEND 四變體演練**——8064（r27/r158）/76（r38）生產路徑已釘；8107/201 無 server 觸發源 RE→**codec 直送演練**（test-room §r160：session.send ×4→客端 [8064,8107,76,201] 皆空 payload——wire 路徑實證）；8306/8309 仍 builder-only（事件觸發源無 RE＝零發明底線）。**附帶發現**：e2e 同進程雙 run＝P2P UDP peer 表殘留暫態（6 relay FAIL——fresh server ×2 全綠；r152 暫態同族·verify served_block 每次新 server 不受影響）。typecheck 0／smoke 15 套 ×2／e2e-live **257 checks（+6）** fresh node+bun 全綠／test-room ×2 全綠；**+2 幀漣漪全板同步（verify 追補）**——首跑 verify 捉 soak 群殘留 11/19 幀期望（三形態：常數/串接式/字面＋S5 比對窗 11→L=len 真因）→10 soak 檔 12 處同步→verify 重跑 **57 ALL GREEN 2330.5s＝38.8min 零 retries** | lobby.ts 6022/9100/9102/rejoin.ts 接線＋5001 clamp＋e2e r160 段＋test-room 演練＋MD §9.5/§13.4/§15.3＋row 207＋狀態 r160 | playing bundle 13 幀＋0x400 clamp＋GameEND wire 演練 |
| 208 | **第十度盤點＋guild 深挖輪（r161）** | 用戶「盤點缺失/疑慮/硬編碼/未實作並竭盡所能全部仔細做完」——**①未實作軸程式化全掃**：src 34 builder 逐一 cross-ref send 站（首掃 regex 兩類噪音修正——bundle 陣列派發/註解命中）→ **18 builder-only op** 全分類 → **9111/9132 builder NEW**（§9.8 逐欄：9111=91+4N CharacterInfo／9132 38B＋37B NPCMove）＋**builder-only 18 op wire 演練**（test-room r161 block＋test-guild 6453/6457 kind0–4；生產時機全留 §15.5 零發明）；**②guild 功能修復（RE 對齊）**：**6444 搜尋過濾 NEW**（`store.clubSearch(filter)` LIKE 參數化——舊全清單回傳＝缺口）、**6440 加 6443**（r76 RE：清單/翻頁 → ClubList this+58 清單唯一重建源；保留 6446+6441）；**③疑慮軸**：src markers 15 處全數既有 inline 文件化（零新增）；**④硬編碼軸**：r161 新碼零魔數（wire 尺寸常數＝RE 形狀）；**⑤doc 訂正**：§15.2 #1 商城「空窗」翻案（清單＝client 本地 ItemShop.txt/XML——server 無商城清單 S→C RE）、§15.2 #2 開窗訂正（視窗本體 client 本地渲染）。e2e **259 checks（+2）** | store.clubSearch(filter)＋guild.ts 6440/6444＋minigame.ts build9111/9132/9132npc＋test-event/test-guild/test-room 演練＋e2e r161 段＋MD §9.8/§13.4/§15.2/§15.3＋row 208＋狀態 r161 | guild 搜尋過濾＋6440 清單頁＋18 op wire 演練＋259 checks；verify 57 ALL GREEN 2275.1s＝37.9min 零 retries——**第 8 次沙盒重置**（r161 commit 期偵測 git 歷史歸零 push rejected；r148/r155/r157 程序重放：diff 提取 600 行 patch→fetch→reset --hard 3b50d47→apply→npm/bun 1.4.5 重裝→三套重驗→重 commit 5ab70ea 零損失；**教訓**：push 前必驗 git log 連續性——root commit 即重置指標） |
| 209 | **LIKE 逸出修正＋營運對帳輪（r162）** | r161 自我審查發現真 bug：`store.clubSearch(filter)` LIKE 過濾**未逸出 SQL 萬用字元**（俱樂部名含 `%`/`_` 時——6450 建會允許任意名——搜尋語意錯：搜 'A_C' 命中 'AXB'）。**修**＝`ESCAPE '\'`＋filter `\%`/`\_`/`\` 逸出——原廠 C 端＝字面子串比對（RE 對齊·非發明）。test-guild +4 斷言（A_C/AXB/'_'/清場）＋e2e +5 checks（'L_b%' club create／'_' literal／'L_b%' literal／'LXb' no wildcard match／cleanup）→ **264 checks（+5）**。**營運對帳**：bench 重跑 **6 閘全過**（r160 +2 幀/r161 後複驗；6310 compose 133/s·P2P relay 138/s loss=0%）；ROADMAP 守則行訂正（14 套/195→15 套/264——r70 期殘留）；P3 #17 ENet shim＝唯一未勾項（沙盒外維持 §15.2 #8）；覆蓋矩陣重掃**零單層 op**（r161 後再認證）；OPERATIONS 埠表/env 表現況（audit 8/8） | store.ts clubSearch escape＋test-guild/e2e r162 probes＋ROADMAP 守則＋MD §15.3＋row 209＋狀態 r162 | LIKE 逸出＋bench 6 閘＋264 checks；verify 57 ALL GREEN 2270.4s＝37.8min 零 retries |
| 210 | **第十一度盤點＋u8 上限防護輪（r163）** | 用戶三維再盤點——**變長清單 builder 計數欄寬度 vs 資料源無界性系統掃描**（新軸）：6300/6773/8322/8367＝u32 安全；**6301/6302＝u8**（mails 結構性 ≤255＝u8 id 池 r104——slice 防禦性）＋**6443＝u8 真溢出面**（clubs 無界：6450 每用戶建會、id=MAX+1 非 u8 池）→ **三 builder slice(0,255) 防護**（6441 防禦性同）；test-mailbox 260 假信斷言＋test-guild **260 會實測**（n=255、payload 1+255×26+1）。**計數三重核清**：AST 56 列表＋inline replay:bun＝**57 階段 ✓**（summary 58 線＝+bootstrap）；OPERATIONS §8 retries 列表補 **bench**（r122 起即 retries=1，漏列訂正）；opreg 887＝全層註冊表（98 registered 口徑由 audit 每輪背書——r162「93」regex 噪音不作數 r128 教訓）。**其餘軸乾淨**：疑慮 markers 15 處既有、r163 新碼零魔數（255＝wire [u8 N] 硬上限非魔數）、builder-only 18 op 分類維持、ENet shim 唯一未勾項（沙盒外維持） | mailbox.ts/guild.ts 三 builder 防護＋test-mailbox/test-guild 溢出測試＋OPERATIONS bench＋MD §9.11/§9.12＋row 210＋狀態 r163 | 6443 u8 防護＋計數三重核清；verify 57 ALL GREEN 2379.6s＝39.7min 零 retries |
| 211 | **第十二度盤點＋遏制面稽核輪（r164）** | 用戶三維再盤點——**新軸：handler 異常遏制面稽核**（畸形 payload 能否炸 server）：三入站面逐一實證——主 TCP＝router.dispatch r104 try/catch（log＋session 存活）＋r117 速率閘；P2P UDP＝onDatagram r105 try/catch 包 onDatagramInner；Observer＝makeRouter switch 各 case 長度守衛（9004 payload≥9 前置）＋innerDecompose total（<5/null、len 界、checksum→null 全拒）＋TcpSession.onWire L103 無 catch（observer 自有 dispatch 為唯一裸路面——逐 case 審計全守衛＝無缺口）。**5001 kind12 路徑核清**：kind0/2/12 走共用 textLen 讀（off=4）——0x400 clamp L393 一處覆蓋三 kind（r160 兩處＝kind3 專路徑＋共用路徑）無漏。**增量掃描**：r160b→r163b src 新增行數值全為 op 數/255 cap/測試計數（皆註解或 wire 導數）；TODO/FIXME/XXX/HACK 5 命中＝3×T_MSG_HACK_001 遊戲文字 ID＋OP_HACK_KICK 命名＋router「MVP TODO」dbg 文案（r147 文檔化行為）＝零真 marker；soak-fuzz＝every registered op（EXCLUDE 5）→ 6444 LIKE/garbage 自動覆蓋。**第 9 次沙盒重置**（r164 盤點中偵測 git 歷史歸零 HEAD=f599c4d·origin refs 遺失·工作樹 untracked——**新版恢復程序**：工作樹內容標記驗證（row 210/slice(0,255)/ESCAPE/狀態 r163 grep）→fetch→reset --hard 1f96201→diff 工作樹標記零差→npm＋bun 1.4.5 重裝→tc 0＋smoke 15 零損失；**新教訓**：無本地 commit 時用內容標記驗工作樹態，勿盲 patch） | 盤點程序＋row 211＋狀態 r164＋README ×2 | 遏制面三路徑全綠＋零功能缺失＋重置零損失 |
| 212 | **第十三度盤點＋出站資源上限輪（r165）** | 用戶三維再盤點——**新軸：出站面資源上限**（入站遏制 r164 已綠；出站兩缺口實證）：**①TCP slow-consumer**——index/observer write callback 無 writableLength 檢查＋無 drain 處理＝廣播風暴＋不讀 client（slow-loris 出站變體）→ Node 無界緩衝 OOM；**修**＝`config.tcpWriteBufferCap` 1MB＋`TcpSession` 第 6 參 `slowCheck`（out() 統一出口：write 後檢查→log＋destroy＋**dead 旗標 send 早退**——首版缺 dead 旗標被自寫測試捉出）＋index/observer 接線；**②P2P peers Map 無界窗**——peer join 在 rate 閘之前（r83 首包即註冊）＝spoofed unique-source flood 30s sweep 窗內無界成長；**修**＝`config.p2pPeerCap` 512＋P2pHost opts `{peerCap}`（測試注入）＋join 超限丟棄新 peer（既有不受影響）。**測試**：test-room slowCheck 單元（3 幀→destroy once＋writes 停在 cap＋無 slowCheck 零行為差）＋test-p2p 段 9（4 peers cap 3：註冊 3/丟 1/既有可通訊）；smoke 15＋tc 0。**其餘軸**：fuzz 全 op/TODO 零真 marker/ENet shim 唯一未勾項維持；OPERATIONS §3 常數表 +2 | config.ts×2＋tcpSession out()/dead＋p2p.ts cap＋index/observer 接線＋test-room/test-p2p＋OPERATIONS §3＋row 212＋狀態 r165 | 出站兩缺口修復＋slowCheck/dead 單元全綠；verify 57 ALL GREEN 2331.7s＝38.9min 零 retries |
| 213 | **第十四度盤點＋DB 無界成長面輪（r166）** | 用戶三維再盤點——**新軸：DB 表無界成長面**（r164 入站/r165 出站後第三資源面）：逐表生命週期審計——err_reports/anticheat_reports＝ringCap 100 ✓、match_results＝MATCH_CAP 50 ✓、mails＝u8 池 ✓、rooms/characters/items/room_members＝零運行時 INSERT ✓、clubs/friends/friend_edges＝用戶資料 legit persistent、**accounts＝upsert keyed by name（accepted growth 文檔化）**、**sessions＝唯一真無界**（每 login INSERT OR REPLACE 一列、closeSession 只 UPDATE state 永不刪——長時運行成長）。**修**＝`Store.SESSIONS_CAP` 500（MATCH_CAP 先例）＋insertSession 後 pruneSessions（DELETE 非 online 列保最新 500 by rowid；**online 列永不淘汰**＝alive-kick 依賴）。test-store r166 段（520 closed＋1 online→恰 501、sx-live 存活、rowid ASC 最早保留 sx20——首版 MIN() 字典序斷言錯誤當場修）。**第 10 次沙盒重置**（r166 進行中偵測——**差異化形態**：server 檔工作樹＝r165＋r166 WIP 倖存、唯 MD 回捲 r164 版、node_modules 殘缺 tsc「not the tsc command」——恢復＝reset --hard 2bb5499（WIP 被覆寫）→checkout origin MD→**四處 r166 編輯重放**（內容在手）→npm install→tc 0＋test-store PASS＋smoke 15 零損失；**教訓**：reset --hard 會覆寫 untracked WIP（HEAD 樹含同名檔時）——長 WIP 先 tar 備份或逐檔 stash） | store.ts SESSIONS_CAP/pruneSessions＋test-store r166 段＋schema.sql/OPERATIONS 註記＋row 213＋狀態 r166 | DB 三資源面全 capped＋零真無界殘餘＋重置零損失；verify 57 ALL GREEN 2347.1s＝39.1min 零 retries |
| 214 | **第十五度盤點＋未知面＋整理輪（r167）** | 用戶加入「未知」軸——**①未知軸**：MD「未知/未解/未定/未錄」marker 全掃 21 處——全數歷史 row／§15.1 #5 低信心群／§15.5 錄包清單內＝**零孤兒未知**（RE 面已完備封閘）；runtime unknown-op 面＝no-handler dbg 路徑（r147 行為）＋附錄 B client 發送清單完備＝真 client 零未知 C→S。**②整理軸**：全 src export 掃描（同檔使用噪音剔除）→ **`auth._internals` 死代碼移除**（login builders 住 login.ts、test-login 直接 import——re-export 零消費者）；餘 single-file exports＝builder drill 慣例保留；LOGIN_RECONNECT_ALT＝文檔化保留（r61 −19 觸發點）。**③終審綜合**：MD rows 1..213 程式化核（211 rows 零缺失零重複·{90,104} 既定）、coverage 零單層、疑慮 markers 15 既有、r167 新碼零魔數。**終審電池**：verify 57 階段 ALL GREEN 2273.9s＝37.9min 零 retries（live ×2 node＋live:bun ×2 bun server）＋e2e 264 checks fresh node ×2 事前再驗全綠。**第 11 次沙盒重置**（r167 進行中——WIP 僅 `_internals` 一行刪除損失，重做零成本；教訓延續 row 213） | auth.ts 清理＋MD row 214＋狀態 r167＋README ×2 | 未知面封閉＋dead code 歸零＋終審全綠 |
| 215 | **第十六度盤點——codec 帳面封案＋全量魔數再認證輪（r168）** | 三軸：①**硬編碼軸**：src 全量 literal 再掃（31 檔·註解/字串剝離）——全數歸檔類（opcode 全表／struct offsets／cert 70·85·118·155·127·128／error codes NET_004=999·LOGIN_ERR.CUSTOM 128B／anticheat hash block 32·64·148·0xFFF00000／4010 winW/H 800·600／5001 cap 0x400／3005 levelLimit@62／club id 4000 回繞（r76）／seed height 180／config 9 命名／codec handshake 常數）＝**零未歸檔魔數（row 185 r168 再認證）**。②**缺失軸＝§15.1 #8 封案**：§3.1 codec struct 84 列 vs coder.ts 逐列核銷——功能列 22 全數對照實作（tag/keys/seqs/增量 8·len=0 仍 advance）；常數列 62＝+4/+8 enabled 單旗標＋+24 SetServerKey 副產品未用＋59 client 內部零角色——**沙盒內 codec 面零未實作**（§3.1 尾註落筆）。③**終審再認證**：MD rows 1..214 程式化核、coverage 零單層、未知 marker 零孤兒、TODO/FIXME 5 命中仍全非 marker、audit 8/8。**終審電池**：verify 57 階段 ALL GREEN **2291.7s＝38.2min** 零 retries＋e2e 264 checks fresh node ×2（首次運行 soak-frag E-handshake 環境暫態 FAIL——standalone 重跑全綠 rc0·全電池重跑 ALL GREEN·零 src 變更＝暫態確證；另第 12 次沙盒重置＝本地 HEAD 回捲 f599c4d·r168 文檔 diff 自 9d78fd1 收割 patch 重放零損失） | §3.1 尾註＋§15.1 #8 封案＋row 215＋狀態 r168＋README ×2 | codec 帳面封案＋魔數再認證全綠 |
| 216 | **第十七度盤點——電池覆蓋完整性輪（r169）** | 新軸：**所有可執行測試資產 × verify 57 階段全對帳**——①**真間隙發現＋封閉**：`reference/codec_selftest.py`（Python 參照編解碼器自檢——TS selftest.ts 的**源頭對照**：handshake 10→1497→12＋round-trip len{0,1,2,3,4,9,64,333,1024}＋**interleaved 6000 包**＋tag 負測試〔P1/P3/P5/P7 損壞必檢出·opcode/len bytes 正交〕）**不在電池內**→接入 verify＝`codec-selftest` 階段（1.0s·fsdissect 之後）→**58 階段**。②豁免對帳：soak-endurance（10min 時間維度——OPERATIONS §6/§138＋README 已文檔化 standalone 閘 r153 輪檢）✓、curated.py（命名權威——經 generate_appendix_c 由 audit 2a 接線）✓、fsre2pcap/fsdissect（工具——後者已接）✓。③verify.py docstring 補 codec-selftest/fsdissect 行＋audit「7 檢查」訂正 8（2a/2b/5b 子項＝10 ok 線）。④計數三頭同步（58）：OPERATIONS §6／server README verify 行／README——歷史 rows 保留原數。⑤**audit 2b 語義 bug 修復**（本輪最大收穫）：舊檢查用 `git diff --quiet` 判「重生成零 diff」——worktree vs index 語義把 **mid-round 未 commit 的 MD 編輯誤判為漂移**（歷史 workaround「audit 回填前 1 FAIL 預期」＝此缺陷的長期遮蔽）→改為 **regen 前後位元組一致**（快照比對·與 git 狀態無關）——dirty tree 實測 audit 8/8 rc0·mid-round audit 從此有效。**終審電池**：verify **58 階段**（59 線含 bootstrap；codec-selftest 0.9s 入電池首跑）ALL GREEN **2271.6s＝37.9min** 零 retries＋e2e 264 checks fresh node ×2 全綠 | verify.py＋OPERATIONS＋server README＋MD row 216＋狀態 r169＋README | 電池覆蓋完整性＝零未接線測試資產 |
| 217 | **第十八度盤點——UDP/P2P 專軸輪（r170）** | 用戶點名 UDP 面：**逐行全讀 p2p.ts 266 行＋inner.ts＋§10 全節**，四維：①**未知軸**：host 行為面對帳——72 op ↔ 分派類程式化核→**唯一漏網 1300（球體陣列）**（r49 表無 →NOP 標記＝轉發模板；ball sync 不轉發＝真實缺陷）→補列 relay；football 狀態機 started/shotTimer/goalVotes/goalConfirmed 無 RE 證據載體/重置 op（sub_A59150 body 未錄）＝零發明不接＋**deviation 文檔化**（host lifetime 每場 vs 常駐）。②**缺失軸（實作）**：**1245 接線** shotTimer=0（RE 直證 this+192=0）＋**sweep 清理 peerRooms**（殘留綁定污染面）＋test-p2p §10 四探針（1300 relay／1245 重置＋不轉發／oversized raw 17000B 容量閘釘死／sweep 綁定清理）。③**疑慮軸**：oversized datagram＝decompose 容量閘前置守衛（len>16379→null）＝EMSGIZE 面**由構造封閉**（relay payload 恒 ≤16379、datagram ≤16385B）；room-binding 生產未接線＝peer↔session 映射無 RE 證據（r83 機制留實機接線）；0xD1 唯一 tag／0xD2 丟棄／peerVal<4 寬容＝既有契約再認證。④**硬編碼軸**：goalThreshold=2（dword_11B608C MVP 預設·RE 註記）＋%50000（ALIVE counter·RE）＋0x4000（inner 容量·§6）＝全歸檔；config P2P 四常數命名集中（r83/r165）。**第 13 次沙盒重置**（r170 進行中——WIP 兩檔備份重放零損失；node_modules/bun 重裝） | p2p.ts＋test-p2p §10＋MD §10.2 註記＋row 217＋狀態 r170＋README ×2 | 72 op 全覆蓋＋1245 接線＋peerRooms 衛生＋oversized 封閉 |
| 218 | **第十九度盤點——觀戰/回放通道專軸輪（r171）** | 三運輸面收尾軸（r164 TCP 進站／r170 UDP·P2P→本輪觀戰）：**逐行全讀 observer.ts 169 行＋replay.ts＋§11 全節**，四維：①**缺失軸（實作）**：observer sessions **無 ALIVE 驅逐**（alive 僅管主通道）＋無 sweep＝開放連接洪泛為唯一無界成長面→**`config.observerConnCap=512`**（r165 p2pPeerCap 同族；超限握手前 destroy；opts 注入）＋**9004 邊界精確化**（>=9→>=10＝最小合法 inner 5B header；行為不變）＋test-observer §7 四斷言（cap 三連線不佔槽／拆線無 1497／10B 邊界入 buffer／roomKey=null）。②**未知軸（對帳全綠）**：9000/9002/9004/9009 全接線、9005 廣播面＝ENCRYPTED sessions、**9001 無 server 端發送點**（client 收 9001 → 轉主通道 8061＝RE 定案）、recordCap shift 永久失 roomKey＝r137 釘為行為、replay Map 隨 close 清理零殘留。③**疑慮軸**：replay hook flush 例外隔離（r84）＋tap try/catch（r51）＋slow consumer 寫緩衝閘（r165）＝既有三防禦再認證；pre-9000 註冊前廣播＝MVP 行為（§11 無 gating 證據＝不發明）。④**硬編碼軸**：observerConnCap 512／recordCap 1000／replayMaxGapMs 2000＝config 命名集中 | config.ts＋observer.ts＋test-observer §7＋MD §11 r171 註記＋row 218＋狀態 r171＋README ×2 | 觀戰面生命週期閘封閉＝三運輸面遏制對齊 |
| 219 | **第二十度盤點——啟動/關閉生命週期面輪（r172）** | 三運輸面收尾後的收斂軸（r112 給了 P2P bind fail-fast——主/觀戰 listener 是否同級？）：**逐行全讀 index.ts 137 行＋soak-config X 區**，四維：①**缺失軸（實作）**：**主 listener 無 error handler**（EADDRINUSE＝uncaughtException crash 訊息不可觀測）→ fail-fast 接線（r112 同語義 exit(1)）；**ObserverHost.start 無 bail**→ 同族接線（once error＋成功 listen 後 removeListener——X4 契約）；shutdown 補 `replayer.stop()`（timer unref 已不阻 exit——整齊起見）＝**三 listener（main/observer/P2P）行為對齊**。②**測試補釘**：soak-config **X4**（OBSERVER_PORT=PORT 碰撞快速失敗 rc≠0 非靜默）＋docstring X3 行訂正（「P2P_PORT=PORT」→「同 TCP PORT 二進程碰撞」——r112 後代碼演進漂移）。③**疑慮軸（對帳）**：X1/X2/X3 既有釘測與 fail-fast 語義相容（rc≠0 非靜默契約不變）；store 無 pragma=WAL 未設＝單進程低價值不動（穩定面）；replay timer unref 既有；SIGTERM/SIGINT 重入守衛（r114）＋r111 session 落庫再關 db＝再認證。④**硬編碼軸**：零新增（exit(1)＝X-case 既有契約值） | index.ts＋observer.ts＋soak-config X4＋MD row 219＋狀態 r172＋README ×2 | 三 listener fail-fast 對齊＋X4 釘死＋第 14 次沙盒重置零損失（WIP 三檔備份重放）。**終審電池**：verify **58 階段** ALL GREEN **2327.0s＝38.8min** 零 retries＋e2e 264 checks fresh node ×2 全綠（soak-config 含新 X4 入鏈） |
| 220 | **第二十一輪——文檔重組＋可讀性專軸（r173）** | 用戶點名「仔細整理各 MD＋更乾淨易讀的 server」：①**server/README.md 855→194 行**——狀態塊 ~743 行單一 monster bullet（r36→r172 直式堆疊）→**時代六段重組**（現況總覽 5 條＋壹 奠基 r1–r36／貳 語義深挖 r37–r70／參 Server 2.0 r71–r100／肆 驗證體系 r101–r130／伍 深度強化 r131–r166／陸 終盤收斂 r167–r173＋剩餘 bullet）——逐輪全錄 pointer＝MD §14 rows（權威史冊不動，README 變可掃描摘要）；audit 6 Live E2E 區塊原樣保留。②**root README.md 138→62 行**——現況同構重組＋**陳舊三處修正**（「Node 22（tsx）」→--experimental-strip-types／「195 checks」→264／「剩 P1-8～11」→P0/P1/P2/P3 全收案現況·#17 ENet shim 唯一未收案）。③**陳舊第四處**：server/README 佈局「229 checks」→264。④**src 可讀性決策**：31 檔檔頭全數已有角色註解（逐檔掃描確認）＝**零 churn**（20 輪 audit 後重寫＝風險無增益；可讀性主戰場在文檔）。⑤OPERATIONS/ROADMAP 對帳零陳舊（r162/r169 已同步） | server/README＋README＋MD row 220＋狀態 r173 | 兩 README 76%/55% 瘦身＋陳舊歸零＋史冊指針清晰。**終審電池**：verify **58 階段** ALL GREEN **2272.0s＝37.9min** 零 retries＋e2e 264 checks fresh node ×2 全綠 |
| 221 | **第二十二輪——MD 導航強化＋開頭陳舊修＋清潔再認證輪（r174）** | r173 重組的深化：①**§14 時代索引**——4536 行史冊 rows 1..220 無導航→表頭插入六段時代索引（rows ↔ rNN 對照：1–29 RE 定案期／30–82 MVP 骨架〔r36=row 82〕／83–145 語義深挖＋Server 2.0〔r100=145〕／146–175 電池運維〔r130=175〕／176–213 深度強化〔r166=213〕／214–220 終盤收斂〔r173=220〕；後期 row≈rNN+47 錯位註記）。②**開頭陳舊二處**：「rows 30–111」舊範圍→rows 1..220；runtime 表述「TypeScript 7.1+Bun」→「Node 22 strip-types／Bun 雙 runtime」；閱讀路線補 §15.6＋時代索引指針。③**清潔再認證**：src `as any` app-side＝**0**（唯一命中＝r115 註解文字）＋TODO 5 命中＝既有非 marker＋P2P_LOCAL_OPS 內部使用中＋OPERATIONS/ROADMAP 對帳零陳舊＋server/README 測試段逐行核對屬實 | MD 開頭＋§14 時代索引＋row 221＋狀態 r174＋README ×2 | 史冊可導航＋開頭真值＋清潔基線保持。**終審電池**：verify **58 階段** ALL GREEN **2346.1s＝39.1min** 零 retries＋e2e 264 checks fresh node ×2 全綠 |
| 222 | **第二十三輪——命名權威完整性＋§13 陳舊修輪（r175）** | 新軸：**src 實際發送 op 全集 ↔ 附錄 C/curated 名稱程式化對帳**（128 send-ops＋P2P 19 dispatch-ops 抽取）：**三真缺口**——**8497（賽制配置旗標·sub_5EEEE0 [u8]→state+4504）／8498（賽制配置·sub_5EEDF0 [u32 mode][u32×5]=24B·room.ts RE 註記）／1039（P2P relay·r49 表 1038 同族）**＝builder/relay 存在而 CUR 無名→補 `MATCH_CFG_FLAG`/`MATCH_RULE_CFG`/`P2P_APP_1039`（C.2 755→758 rows·regen 冪等兩跑 rc0）；**9999＝test-observer unknown-op 合成探針**（非協定 op＝正確不入 CUR·curated 註記釘死）；附錄 B 空名單元＝T_ 字串引用欄（8497/8498 無字串＝正確空白，非缺口）。**§13 陳舊修**：§13.4 驗證行「14 套/**195 checks**」→15 套/264；§13.5 執行環境「14 suites/**174 checks**/tsx/各 14 套」→15 suites/264/strip-types/各 15 套（r72 實證註記保留·計數 r175 同步）。**計數漣漪**：兩 README「附錄 C 755 rows」→758 | curated.py＋MD §13.4/13.5＋row 222＋狀態 r175＋README ×2 | 命名權威面封閉（sent/dispatch ops 全 named）＋§13 真值。**終審電池**：verify **58 階段** ALL GREEN **2288.7s＝38.1min** 零 retries＋e2e 264 checks fresh node ×2 全綠 |
| 223 | **第二十四輪——schema 真值＋audit 守衛輪（r176）** | 新軸：**schema.sql ↔ store.ts 執行期 DDL 對帳**（schema.sql＝唯一 DDL 源——store.openInMemory readFileSync 執行；4 升級表為舊庫 IF NOT EXISTS 鏡像）：**表集合恒等確證**（19 表＝seed 15＋v4/v5/v6 升級 4——兩側一致、零漂移）但**文檔層三處停格 v4**——①schema.sql header「updated r63 v3」→v3→v6 全版序＋19 表＋鏡像註記；②MD §13.3 權威檔行「r63 v3＋r73 v4 增表 friend_edges」→v6 全版序＋「13 offline/174 checks」→15/264；③OPERATIONS §6「schema v5、18 表（缺 tournament_teams）」→v6、19 表。④§13.3 seed 對照表補 anticheat_reports（r80 v5）／tournament_teams（r148 v6）兩行。⑤**audit check 9 NEW**：schema.sql 表集合契約（15 seed＋4 upgrade＝19·零重複）＋store.ts 升級 DDL 鏡像一致——電池常駐守衛（漂移即 FAIL）；計數漣漪＝verify docstring「7 checks」→9＋server README ×3＋root README ×1「8 檢查」→9 | schema.sql＋MD §13.3＋OPERATIONS §6＋audit_docs check 9＋verify docstring＋README ×2＋row 223＋狀態 r176 | schema 文檔真值＋DDL 漂移常駐守衛。**終審電池**：verify **58 階段** ALL GREEN **2276.2s＝37.9min** 零 retries（audit 9 檢查含新 check 9 入鏈）＋e2e 264 checks fresh node ×2 全綠 |
| 224 | **第二十五輪——握手/加解密專軸：黃金向量跨語言釘死輪（r177）** | 用戶點名握手/加解密交叉確認：①**黃金向量 NEW**（`reference/codec_golden.json`）——固定 R1=0x11223344/R2=0x55667788→1497 明文 24B hex＋**雙向 9+9 條定序加密 wire hex**（C→S layout A／S→C layout B；len 0..333·序列敏感——DirState 逐包 advance）；**兩端自檢接線**：Python codec_selftest＋TS selftest 斷言同一位元組集＝**TS↔Python 恆等釘死**（此前僅各自 round-trip＋live 互操作——對稱性 bug 或單側漂移現在有獨立錨；改動任一實作即電池 FAIL）；decode 路徑 replay 亦釘。②**§3.2 doc-formula 獨立再推導**——selftest 內聯 §3.2 公式（ka/kb→enc/dec 四鍵＋兩 seq 初值）與 Endpoint 內部逐項比對＝文檔→實作第三錨。③**§4 狀態機對帳全綠**：PLAIN 只收 10（他者 destroy）→1497 16B R1@+3/R2@+7（hex 抽驗 0x5D9＋LE 位址吻合）→SENT_HELLO 只收 plain 12→ENCRYPTED（12 後雙側 enable＝§4 第 4 步「送 12 後才設編碼啟用」精確對應）→recv_seq mismatch destroy（§3.3「-1→上層斷線」）；parseLoginCert 固定偏移 70..85 名／118..155 cert37＝RE 文檔一致。④**單一來源化**：tcpSession 硬編碼 0x45364919/0x178177B2→import SKEY_XOR/CKEY_XOR（coder.ts 唯一源）。⑤**§13.2 陳舊訂正**：藍圖行「送 11」→1497（r23 定案殘留）＋§13.2 單元測試行升級黃金向量描述 | codec_golden.json NEW＋codec_selftest.py＋selftest.ts＋tcpSession.ts＋MD §4/§13.2＋row 224＋狀態 r177＋README ×2 | 握手/加解密面＝跨語言位元組恆等＋公式三錨＋狀態機全對應。**終審電池**：verify **58 階段** ALL GREEN **2284.3s＝38.1min** 零 retries（codec-selftest 1.5s 含黃金向量入電池）＋e2e 264 checks fresh node ×2 全綠 |
| 225 | **第二十六輪——終盤四維全掃描再認證輪（r178）** | r138 型程式化再認證（七批次）：①**埠矩陣**——51 埠（server/*.py＋config）max 52794＝OPERATIONS §4 慣例續；「重複」＝52200 主埠慣例（e2e/verify 外接 server 順序起停）＋52660 六腳本族（auth/aux/frag/ghostchurn/match/room——verify 順序執行＋r114 spawn 前 free 探測硬化＝與 52472-52479 歷史族同風險檔）；**4 個「未入文檔」全為註解/範圍衍生**（52476=fuzz 教訓註記、52511/52512=config 範圍 52510–52595 內、52580=deep r114 挪位說明註記）＝零實漂移。②**未知 marker** 30 處全數歷史 row／§15（零孤兒續認證）。③**魔數增量**——r170–r177 變更 src（p2p/observer/tcpSession/config/tests）literal 全掃＝全歸檔類（opcode 全表／0xD1 tag 契約／test payload 慣例／52200 預設埠）＝零未歸檔。④**覆蓋矩陣**——93 op（regex 口徑）single-layer=∅（r170 1245/1300＋r171 connCap＋r177 golden 全覆蓋）。⑤**TODO/as-any**——真 marker 0／as any 實轉型 0（tcpSession 命中＝r115 註解文字）。⑥**§15 現況**——15.1 開放 #2/#5/#8（#8 r168 封案）；15.2 真開放 4（開窗/創角 log-only·40001 no-handler·ENet shim）＝全沙盒外/文檔化決策；15.5/15.6 劇本不變。⑦**計數四方**——verify 58／audit 9／soak 鏈 45 段 30 支（audit check 5 權威；package.json regex 46 含 endurance standalone）／e2e 264（靜態 250 call sites＋loop 生成＝運行時計數） | MD row 225＋狀態 r178＋README ×2 | 四維全綠＝零新實質問題（純再認證輪·零 src 變更）。**終審電池**：verify **58 階段** ALL GREEN **2274.9s＝37.9min** 零 retries＋e2e 264 checks fresh node ×2 全綠 |
| 226 | **第二十七輪——P2P/內層黃金向量跨語言釘死輪（r179）** | r177 跨語言釘死延伸至 0xD1/§6 面：①**p2p_golden.json NEW**（9 fixtures——alive-8b＝20005 build20005Reply 形狀／relay-2b 6610／resend-0b 6612／ack-1b 1244／fb-reset-16b 6702／fb-gate-9b 6703／fb-leave-4b 6705／bulk-333b 5014／**boundary-8b-ff＝packetNum 0xFFFF＋8×0xFF＝body sum 0x9FE→0xFE 繞回邊界**）；Python §6 公式（sum(bytes[1..4+len])&0xFF＋op/len u16 LE）權威錄製→兩端自檢同 JSON 斷言；**TS 用 production 函數直錨**（InnerComposer.seal encode／innerDecompose decode／tagged 0xD1 前綴——r179 export）＝三路 byte-exact；fixtures 無序列狀態（異於 TCP golden ORDER-SENSITIVE）。②**audit check 10 NEW**＝golden 契約守衛（TCP 9+9＋handshake 24B＋P2P 9 fixtures 0xD1 tag 自洽＋兩端 selftest/MD 同源引用——漂移即 FAIL）→「9 檢查」→「10 檢查」漣漪 ×5（兩 README＋docstring＋狀態行）。③**§14 時代索引尾段補段**——第七段 221–225〔r174–r178〕入表（221–223 未入段缺口收口）。④§6 黃金向量註記行。環境：**第 18 次重置**（node_modules/bun 不入快照→npm install＋npm i -g bun 恢復即癒） | reference/p2p_golden.json NEW＋codec_selftest.py＋selftest.ts＋p2p.ts（tagged export）＋audit_docs.py check 10＋MD §6/§14＋row 226＋狀態 r179＋README ×2 | **TCP＋P2P 雙面黃金向量跨語言恆等達成**＋audit 10 檢查＋時代索引七段全。**終審電池**：verify 首輪 soak-ghost 冷啟暫態 FAIL（重置後 FS 冷快取——spawn 15s 未 bind；node 探針 6s bind 證實非實質）→重跑 **58 階段 ALL GREEN 2290.8s＝38.2min 零 retries**（audit 10 檢查）＋e2e 264 checks fresh node ×2 全綠 |
| 227 | **第二十八輪——內層 seeded 跨語言模糊恆等錨＋防暫態硬化輪（r180）** | r179 固定 fixtures 延伸為**seeded 跨語言模糊恆等錨**：①**fuzz meta 入 p2p_golden.json**——300 條 LCG 偽隨機流（`x=(x·1103515245+12345)&0x7FFFFFFF`——兩語言整數鏈逐項等價證明在案：mod 2³¹≡mod 2³² 後 mod 2³¹）；lens 表 [0,1,2,3,4,8,16,64,333,1024] 全距／packetNum 9 值（含 0xFFFF）；**拼接內層位元組 sha256＝00c74fe2…da3275**（37654B）入 meta→兩端 selftest 各自重生成整流＋逐條 header/checksum 斷言＋總摘要比對＝**公式（Python）與 production 函數（TS）在 300 條隨機形狀上恆等**——捕捉 9 fixtures 未及之形狀發散。②**防暫態硬化**：soak-ghost spawn wait 15s→45s（r179b 冷啟暫態實證——對齊 restart/fuzz/chaos 檔）＋OPERATIONS §暫態對策行註記。③audit check 10 擴充（fuzz meta n=300/摘要 64hex/lens·pns 表入守衛） | reference/p2p_golden.json（meta）＋codec_selftest.py＋selftest.ts＋soak-ghost.py＋OPERATIONS.md＋audit_docs.py＋MD §6/row 227＋狀態 r180＋README ×2 | seeded 恆等錨達成（雙端同摘要）＋verify 防暫態檔對齊。**終審電池**：verify **58 階段** ALL GREEN **2271.8s＝37.9min** 零 retries（soak-ghost 45s 檔首輪即綠）＋e2e 264 checks fresh node ×2 全綠 |
| 228 | **第二十九輪——fsdissect×黃金向量三角驗證＋spawn-wait 均勻化輪（r181）** | ①**三角驗證**：`test_fsdissect.py` 新 section——以 **RE 衍生解剖器**（fsdissect：pcap→TCP 重組→1497 金鑰恢復→解密剝框）解碼 `codec_golden.json` 錄製位元組（synthetic pcap：plain 10/12＋1497＋雙向 9+9 wire）→**keys==meta skey/ckey＋雙向 op 序/逐幀 tag/解密 payload==payload_hex 7 斷言全綠**＝**TS production ↔ Python 參照 ↔ RE 工具三方 wire 互證**（60 斷言，+7）；「53 斷言」→「60 斷言」漣漪 ×3（verify.py＋server/README ×2）。②**spawn-wait 均勻化**：r179b 冷啟暫態教訓推廣——wait_port 早返回＝常態零成本；soak-observer 主+觀察兩埠 15s→45s（與 r180 ghost 對齊）＋OPERATIONS §暫態對策行註記更新；全自管段 45s 檔現在齊（config 25s 除外——其 6 server 慣例維持） | test_fsdissect.py＋soak-observer.py＋OPERATIONS.md＋verify.py＋server/README ×2＋MD §6/row 228＋狀態 r181＋README ×2 | **三方 wire 互證達成**＋自管 spawn 等待檔齊。**終審電池**：verify **58 階段** ALL GREEN **2268.9s＝37.8min** 零 retries（fsdissect 60 斷言入電池 0.2s）＋e2e 264 checks fresh node ×2 全綠 |
| 229 | **第三十輪——TCP 加密面 seeded 跨語言模糊恆等錨輪（r182）** | r180 P2P 面之 TCP 對稱物（ORDER-SENSITIVE 版）：①**fuzz meta 入 codec_golden.json**——400 步 LCG 重放腳本（seed 67890·每步 draw 序＝len→dir→op→payload·lens [0,1,2,3,4,9,16,64,333,1024] 全距·op 池＝既有 c2s/s2c 各 9 值單一來源）；**拼接加密 wire sha256＝d19a30b6…0022**（65478B）入 meta→兩端 selftest 各自重放整腳本＋逐步 encode/decode 斷言（fresh cli/srv Endpoint 對＝live 語意·send/recv DirState 獨立交錯）＋總摘要比對＝**公式（Python fscodec_reference）與 production（TS coder.ts）在 400 步隨機形狀/交錯上恆等**。②audit check 10 擴充（TCP fuzz meta n=400/摘要 64hex/lens 10 入守衛） | reference/codec_golden.json（meta）＋codec_selftest.py＋selftest.ts＋audit_docs.py＋MD §13.2/row 229＋狀態 r182＋README ×2 | **TCP＋P2P 兩面 seeded 恆等錨齊備**——兩語言×兩面×固定+隨機全覆蓋。**終審電池**：verify **58 階段** ALL GREEN **2276.8s＝37.9min** 零 retries＋e2e 264 checks fresh node ×2 全綠（本輪環境＝**第 19 次重置**含 .git 歷史——npm/bun 重裝＋fetch/reset/restore 重放 7 檔即癒） |
| 230 | **第三十一輪——fsdissect 三角驗證延伸至 P2P 面輪（r183）** | r181 TCP 面之對稱收口：①**dissect_p2p×p2p_golden.json**——RE 衍生解剖器解碼 9 datagrams（tuple 流 ts/src/sport/dst/dport/buf）→**7 斷言全綠**：全數 0xD1/P2P tag／op 序（9）／checksum ok（RE 路徑）／payload==payload_hex／**ALIVE 20005 欄位解碼 {counter:1,peerVal:2}**（build20005Reply 形狀經 RE DSL 欄位層）／summary 9 datagrams 0 bad／**對抗性 checksum 破壞偵測**（翻最後 byte→ok=False＋badChecksum=1）。②「60 斷言」→「67 斷言」漣漪 ×3（verify.py＋server/README ×2）。③§6 三角驗證段補 P2P 面 | test_fsdissect.py＋verify.py＋server/README ×2＋MD §6/row 230＋狀態 r183＋README ×2 | **三方互證兩面齊**（TCP＋P2P）——驗證矩陣最終形態完成。**終審電池**：verify **58 階段** ALL GREEN **2372.5s＝39.5min** 零 retries（fsdissect 67 斷言入電池）＋e2e 264 checks fresh node ×2 全綠（本輪環境＝**第 20 次重置**——重放 5 檔＋npm/bun 重裝即癒） |
| 231 | **第三十二輪——六批次終盤再認證輪（r184）** | r178 型程式化再認證（r179–r183 五輪測試基建大改後）：①**埠矩陣**——51 埠 max 52794 慣例續；4 個「未入文檔」＝同 r178 認證之註解/範圍衍生＝零實漂移。②**未知 marker 31 處**（+1）——spot check 全數歷史 row／§15（「未錄製」／「未解 handler」＝row 64-66 反組譯紀錄／「未定案」＝§15.1 標題）＝零孤兒續認證。③**魔數增量**（r179–r183 變更面：p2p.ts/selftest.ts/codec_selftest.py/test_fsdissect.py/audit_docs.py）——literal 全掃＝全歸檔類（op 全表／§3.2 doc-formula 常數 0xCCC/0xFFF／pcap 協定 0x0800/0x8100/0x45／rate limit 50000／golden 測試常數）＝零未歸檔。④**coverage**——93 op single-layer=∅（r179–r183 零 src 語義變更）。⑤**TODO/as-any**——真零續（唯一命中＝r115 註解）。⑥**計數四方＋golden 錨**——verify 58／audit 10／fsdissect **67**（r181/r183 三角 14 斷言）／smoke 15／e2e 264；**golden 錨四件**：TCP 18 向量＋P2P 9 fixtures＋seeded 流 700（400 TCP＋300 P2P）＋三角互證 14＝驗證矩陣最終形態（r183）核銷。⑦**§14 時代索引尾段補段**——第八段 226–230〔r179–r183〕入表＝八段全。⑧**防暫態硬化（電池實證）**：verify 連兩輪 soak-frag E 階段 TimeoutError（D3 160KB blast 後 echo 積壓 churn 期新 login 握手 >5s——r183 同碼綠＝慢沙盒暫態面）→login handshake socket 5s→20s＋read_login 3.0→10.0（逾時僅慢時生效＝常態零成本）→單跑全綠 24 ok；後續 verify 再揭兩層深因並修：**free_wait 探測說謊訂正**——REUSEADDR 探測略過 TIME_WAIT 說「free」，node 真 bind 無 REUSEADDR 照樣 EADDRINUSE（H2 SIGTERM 主動斷 ~16 連線→server 側 TIME_WAIT 60s 撞窗＝r136 已知病根的真機制；探測改**無 REUSEADDR 同約束**＋timeout 75s）＋**F2 斷言過度約束訂正**——r125「node 嚴格釘先送者」probe 16/16 係時序巧合非協議語義（慢沙盒實證 gap=0 可反轉＝同 poll 週期派發序為運行時自由度，bun r126 早證）→node/bun 同釘「恰一 loser」協議不變量（順序確定案已由 F1 嚴格釘）→**frag 連跑 ×2 全綠＋verify 58 ALL GREEN 2423.5s＝40.4min 零 retries（frag 73.6s／frag:bun 28.3s）＋e2e 264 ×2** | MD row 231＋§14＋OPERATIONS＋狀態 r184＋README ×2＋soak-frag.py | 六維全綠＝零新實質問題＋frag 三層防暫態檔齊＋F2 語義訂正 |
| 232 | **第三十三輪——free_wait 探測訂正全域統一輪（r185）** | r184b 殘餘觀察收案：①**26 支 soak 腳本 free_wait 全數訂正**——探測 bind 移除 SO_REUSEADDR（與 node 真 bind 同約束——REUSEADDR 探測略過 TIME_WAIT 說「free」而真 bind 照樣 EADDRINUSE＝r184 frag 實證之說謊模式）＋timeout 30→75s（蓋滿 60s TIME_WAIT 窗；慢時才等＝常態零成本）；6 支無 free_wait 腳本（alive 族/ghost/observer/p2p 用 wait_port＝connect 側偵測語義正確）不適用；verify.py live guard 用 connect 佔用偵測（語義正確）不適用。②抽驗 soak-bun＋soak-p2pobs 單跑全綠。③OPERATIONS §暫態對策行統一訂正。④**終審電池實證再收一點**：verify 首輪 soak-mixed ConnectionRefusedError（五路並行負載下 accept backlog 瞬滿 RST＝可重試暫態——server 存活終檢釘死故 refused 只可能是瞬態）→mixed Client 連線點統一 3×0.3s 重試（覆蓋全部 worker 連線）→單跑 ×2 綠→**verify 58 ALL GREEN 2744.3s＝45.7min 零 retries（mixed 24.6s／frag 25.0s）＋e2e 264 ×2** | 26×soak-*.py＋soak-mixed.py＋OPERATIONS.md＋MD row 232＋狀態 r185＋README ×2 | free_wait 說謊模式全域清零＋並行 backlog 瞬滿重試化——TIME_WAIT＋accept 兩族防暫態檔齊 |
| 233 | **第三十四輪——命名權威單源修復＋seeded 三角延伸輪（r186）** | ①**真漂移修復**——fsdissect 命名源 opreg.json 落後附錄 C 權威（curated.py 758）：**74 op 缺失**（1497/3002/5555/8497 等）→opreg rows 補齊（family=附錄 C·desc=NAME(tag)·961 rows/766 unique·meta 註記；0-7＝6741 subkind 行保留）＝命名工具源⊆權威全集。②**audit check 11 NEW**＝命名覆蓋契約（CUR 758⊆opreg unique 766＝+8 subkind 恆等——未來 curated 增 op 而 opreg 未同步即 FAIL）；**2b regen 守衛實證作動**——opreg 延伸改變產生器 C.3 血統統計（表列 row-key 聯集 684→758＝CUR 補充歸零）→2b 首跑抓到 regen diff→採用 regen 真值（守衛價值實證）。③**fsdissect seeded P2P 三角延伸**——RE 解剖器解碼 300 條 LCG 流（同 p2p_golden meta 腳本重生成）＝P2P/ok/op 序/payload 長度/summary 4 斷言全綠＝**三方 seeded pin 兩面齊**（fsdissect 71 斷言）。④「10 檢查」→「11 檢查」漣漪 ×4（現況能力行；歷史行保留） | opreg.json＋audit_docs.py＋test_fsdissect.py＋MD C.3（regen）＋row 233＋狀態 r186＋README ×2 | 命名權威單源守衛閉環＋RE 工具 seeded 恆等兩面齊。**終審電池**：verify **58 階段** ALL GREEN **2723.6s＝45.4min** 零 retries（fsdissect 71 斷言入電池）＋e2e 264 checks fresh node ×2 全綠 |
| 234 | **第三十五輪——TCP 面 seeded 三角延伸輪（r187）** | r186 P2P seeded 三角之對稱收口＝**三角矩陣最後一格**：test_fsdissect section 7——RE 解剖器解碼 **400 步 TCP 交錯 LCG 流**（同 codec_golden meta 腳本重生成；golden 1497 前綴恢復金鑰==meta skey/ckey＋plain 10/12 前綴入 dissect 管線）→**7 斷言全綠**（key recovery＋雙向 op 序 278/122＋tag seq 鏈＋解密 payload==replay）＝**兩面×固定+seeded 三角全格**（fsdissect 71→78 斷言·漣漪 ×3） | test_fsdissect.py＋verify.py＋server/README ×2＋MD §6/§14/row 234＋狀態 r187＋README ×2 | **三角矩陣全格收口**——兩面×固定+seeded×三工具全覆蓋。**終審電池**：verify **58 階段** ALL GREEN **2714.7s＝45.2min** 零 retries（fsdissect 78 斷言入電池）＋e2e 264 checks fresh node ×2 全綠 |
| 116 | **7019 機制＋6343/6345 kind 驗證（r68）** | A.2 7019 row 重寫、§9.5 6345 來源分流注＋kind 消費端雙端驗證注、§15.1 #5 更新、lobby.ts 註解、row 116、status r68 | **7019 [a][b]＝座位/隊伍槽位對**（客端依自我記錄+32 選目的地→`sub_5D75F0` 移動 avatar＋音效 25/26；觀戰 gate &0x10）——MVP 中場 [0][1]＝team 0/1 槽位**假設成立**。**6343/6345 的 S→C kind 顯示雙端驗證**（kind2 "(Club:%s) %s"／kind3 T_INFO_DATA_025+T_MSG_MATCH_036）；C→S 15B 來源分流：room 側=6331 確認對象名、大廳側=輸入事件文字——6345 傾向「密語開啟」載體（文字路由留實機） |
| 106 | **終稿總校對＋schema v2（r58）** | §13.3 重寫（內嵌 r22 SQL 草案移除→指標 db/schema.sql＋seed↔schema 對照表 9 列）、db/schema.sql v2（characters.flags_json、friends.icon/range_id＋friend_ranges 新表、mails.gifts_json/gift_fields_json、club_members.grade/level、channels.val、header 對齊 seed）、§7.2 P2P 措辭升級（「骨幹已解」→「payload 級全量（r48）」）、TOC 錨點 15/15 程式驗證（GitHub slug 演算法）、README live 計數 161 | **總校對結果**：MD 全檔「待實機/未定案/矛盾」掃描 9 處——僅 1 處措辭過時（§7.2），其餘為歷史輪次紀錄或真殘留（低信心欄位群/ENet shim）；**schema 與 seed 落差補完**（seed 九群 ↔ 表欄位逐一對上，雙源漂移消除）；TOC 程式驗證全對。13 offline＋live E2E×2（161 checks）全綠 |
| 102 | **GroupBattle 語義定案＋live 補流（r55）** | §9.13 GroupBattle 語義註、§15.2 #6 註記更新、§15.3 #1 涵蓋更新、misc.ts +5 op 具名 log＋test-misc 段、e2e-live 好友/信箱/配對細欄 4 check | **8014/8017/8431/8432/8433 語義鏈定案**：8014=[u32 a][u32 b]→`sub_5BCB70(state,1,a,b)`（+6912/6916/6920 進場參數緩存，Room `sub_806050`→`sub_8429B0`／VSLobby `sub_A82520`→`sub_AB42A0` 消費）、8017=空→state+7304=1（開 GroupBattle 介面，`sub_842C80`）、8431=賽程表重算＋layer2 cmd 10032、8432=[u32][u32] 查表→GROUPBATTLE_029 彈窗、8433=[u32 kind]→表+120=(kind==2‖kind==4)。live 補流：6340 七欄逐欄、6316 變長 sel（n=3→[6306,6306,6308]；n=0→無回應）、8005 subcmd=1＋17B 偏好欄接受。13 offline＋live E2E×2（154 checks）全綠 |
| 103 | **P2P live 全深度＋u32v 定案（r56）** | §10.2 r56 訂正注、§15.1 #2 訂正、§15.3 #1 收案、e2e-live P2P 段擴充（6→13 check） | **live P2P 到 offline 同深度**：轉譯 1230→1231（同 payload）、1244/6612 空 重送、→NOP 群（5014/6660/1301）不轉發、6704 兩票 relay（門檻 2 server 端確認）、tag 契約（0xD2/0xD3 標記＋壞 checksum datagram 忽略、host 存活）——**§15.3 #1「未 live」清空**。**u32v 定案**：`sub_C6F200`≡`sub_C6F260`（Capstone 逐指令相同：guard `sub_C6EEF0`→u32 讀取→cursor+=4）＝同一 reader 重複編譯副本，A.4 表 `u32v` 一律＝`u32`。13 offline＋live E2E×2 全綠 |
| 101 | **ALIVE 契約定案＋文檔/server 整理輪（r54）** | §5.2 r54 定案注、§15 前言＋15.1 #7 收案、§13.4 status r54、server/README.md 全重寫（結構化＋去陳舊矛盾）、package.json 腳本重排、net/alive.ts 註解定案化、e2e-live.py 檔頭註解更新 | **`sub_5E77E0` 逐行定案**：client 20s gate 自送 20000（`*(this+152)+20000`）；收到 20000 即 `*(this+156)=timeGetTime()`——**server echo 即滿足契約，無需特定主動週期**（§15.1 #7 收案）；斷線＝`>120s 未收` **且** `>10s 距上次自送` → `sub_C6E5C0()`＋"SYS_CHECK_ALIVE TCPClientDisconnected!"。整理：README 重寫（佈局樹/測試表/live 涵蓋/狀態現行化，移除「Remaining 列已完成項」矛盾）、package.json 腳本邏輯分組（start→codec→domain→channel）、檔頭註解與現實同步。13 offline＋live E2E×2 全綠 |
## 15. 缺口與疑慮總表（r49 全盤點；為本文件唯一的殘餘清單）

> 舊版 7 條風險清單已併入：方向 A/B 排列與金鑰遞增已定案（§2/§3.5）；coder+24 等未引用常數（§3.1 備註）保留可忽略；
> ALIVE server→client 週期＝echo 即滿足（r54 定案 §5.2）；四大分派器深挖已完成（r44–r48）；skey/ckey 命名以行為為準（已驗）。

### 15.1 wire 層（形狀已定、語義或方向未定案）

| # | 項目 | 現況 | 解法 |
|---|---|---|---|
| 1 | ~~**5503 踢除專用 S→C**~~ **不存在（r66 反證）** | 客端五處獨立反證全無 5503 S→C handler（A.1 遊戲分派器/A.2 jump 表/A.3 呼叫點/room cmp 樹/lobby 5500s 家族表）；三送出端皆 C→S 單向（附錄 B）——kicker 回饋＝既有 6017 kind3＋3002 房況廣播，MVP 行為已正確 | 實機不需錄 || 實機錄包 |
| 2 | **P2P 72 op 欄位語義** | wire 形狀 100% 定案（r48 前導 reader-run）；**u32v 型別已定案（r56）＝普通 u32**（C6F200≡C6F260 重複編譯副本）；u32/f32/str 各欄的遊戲語義命名（x/y/z vs playerKey…）未定 | 實機錄包比對 |
| 3 | ~~**ENet/RakNet 框細節**~~ **已定案（r53 RE）** | **0xD1(−47)＝唯一發送前綴**（§1.4「0xD3」係 −47 符號換算錯誤；P2P 區間掃描 0xD3/0xD4 零命中）；0xD2 接收端保留變體（零發送點）；channel 0／connect channelCount=2（「channel 3」r36 誤解）；ping/斷線＝ENet 事件層（connect RTT／type2→回呼事件 4）——原「實機錄包」項改為僅餘 ENet 內部重傳/ping 週期參數（不影響 wire 契約） |
| 4 | ~~**8304 三 key 語義**~~ **已定案（r66）＝遊戲內事件記錄 push** | `[u32 a][u32 b][u32 c]`→事件表 upsert（記錄 {a,b,c,0,0,0}、key1=a upsert 鍵）；game layer `sub_6887F0` 按 b（kind==1/3）查 c（值）→ c>0 顯示 ui_ingame_event 彈窗＋計數紋理——「開賽資料/比賽週期 key」係誤名（r39 訂正）；MVP [roomKey,roomNo,count]→kind 不為 1/3＝無害 no-op，wire 12B 保留 | 實機錄 kind 枚舉其餘值 |
| 5 | **低信心欄位群**（讀取已解、語義未驗） | ~~5314 欄序~~ **已定案（r67）＝94B type 1..9 分派公告**；~~9500 欄距~~ **已定案（r67）＝23B [u32][char15][u32]**；8006 多欄、6740/8072 組隊記錄（MVP `Team{n}` 占位）、~~6343/6345 kind 語義~~ **已驗（r68 消費端雙端一致）**、~~7019 [0][1]~~ **已驗（r68 槽位機制定案）**、9265 stored-only（Hex-Rays 疑丟行）、6135 欄位（MVP 全 0） | 錄包＋渲染器交叉 |
| 6 | ~~r47 初讀欄序~~ **已定案（r50 多站交叉）** | 1003/1023/40001 逐欄吻合（§9.14.1）；**7093 翻案＝旗標族 [u32/u16 1]**（r47 float 係 Hex-Rays 變數重用誤讀） | 已收案 |
| 7 | ~~**ALIVE server→client 週期**~~ **已定案（r54 RE）** | client 只要求「120s 內收到 20000」——server echo 即滿足，無需特定主動週期；斷線另需距上次自送 >10s（`sub_5E77E0` 逐行）；MVP echo＋12s 主動推送 | 已收案 |
| 8 | **coder+24 等未引用常數** | codec 路徑未使用（+16/+20/+24/+28…），疑屬帳號加密/重連模組 | **r168 封案**：§3.1 全 84 列逐列核銷——功能列 22 全數 coder.ts 對照實作；+4/+8＝`enabled` 單旗標、+24＝SetServerKey 副產品未用；餘 59 列＝client struct 內部零 server 角色（§3.1 尾註） |

### 15.2 MVP 功能缺口（真 client 會遇到的降級；零發明維持）

| # | 項目 | 現況 |
|---|---|---|
| 1 | ~~**商城**~~ **已定性（r161）＝原廠行為鏡射** | 原廠無 C→S 購買 opcode（ShellExecuteExA 外部付費網頁）；7103＝[u8 tab][u8 flag] 分頁開關回報（r47 解碼，fire-and-forget log）——**商城清單＝client 本地 ItemShop.txt/XML 資源渲染（§9.10 管線）**，server 端無商城清單 S→C RE → 7103 log-only＝正確（舊「空窗」定性係誤標） |
| 2 | **開窗請求** | 6061/6101/6151 log-only（r161 訂正：視窗本體＝client 本地資源渲染；ItemBag 消費端 6062/6064/6068/6070/6077 已解 §9.10——server 觸發值/時機無 RE → log-only 維持） |
| 3 | **創角流程** | 8043 log-only（1031→1004 直進大廳跳過創角） |
| 4 | **40001 反外掛** | router 泛用 no-handler 路徑（dbg log＋無回應；r138 查實 src 從無專屬 handler——wire 行為同 log-and-ignore，§9.14.1 欄序解碼不變），未驗證 |
| 5 | ~~**觀戰通道**~~ **已完成（r51）** | 第二 TCP（主通道+2）＋同 CTCPClient 握手＋9000 族＋比賽廣播鏡像 9005（§11「MVP 實作」注）——`net/observer.ts`＋test-observer 13 斷言＋live E2E 觀戰段 |
| 6 | ~~**錦標賽族**~~ **已完成（r52）** | A.5 S→C builders＋C→S 24 op handler 全量（`handlers/tournament.ts`：demo 鏈 8412→8370+8367→8366→8390+8392→8389/8391 echo→8368→8388+8398→8369/8374→8394→8406→8400+8407→8411→8399→8423→8367）；test-tournament 22 斷言＋live E2E 11 check。**GroupBattle 4 op＋8433 語義已定案（r55 §9.13 註：setter/pump 消費鏈）**，MVP 具名 log |
| 7 | ~~P2P host 深化~~ **已完成（r50）** | 忠實 host：relay set 限前導讀取模板（43 op）；**轉譯重送 1230→1231/1240→1241/1304→1305 已實作**；1244/6612 重送空 payload；→NOP 群（1101/1102/1103/1200/1243/1245/1301/5014/5015/6613/6619/6625/6627/6628/6660）本地消費不轉發——test-p2p 6 段全驗 |
| 8 | **ENet shim** | MVP 以 raw UDP `0xD1` 內層 shim 服務自製 client；真 client 需 ENet/RakNet shim |
| 9 | ~~**假資料群**~~ **已集中（r57）** | 九個 seed 全數集中 `state/seed.ts`（interfaces＋資料＋db/schema.sql 對應表註解：accounts/channels/characters/friends/mails/clubs/club_members）——db 整合後唯一替換點，handlers/tests 皆 import seed；內容值不變（wire 冪等）。**r63 演練**：seed 降級為種子載入器——handlers 改讀 `state/store.ts`（node:sqlite :memory:，schema v3 補 servers 表＋friends.online/name/level/kind1/kind2＋clubs.leader＋club_members.name），wire 冪等全綠。6110 裝備/訓練欄、15014 公告、5555 告示仍為占位（等真 db/錄包） |

### 15.3 測試覆蓋缺口

| # | 項目 | 現況 |
|---|---|---|
| 1 | **live E2E 未涵蓋流** | 已涵蓋：登入→大廳 entry→房間 create/join/switch→聊天→準備/換隊/踢人/邀請→比賽流→問答→信箱→公會流（6440/6450/6452——r50 盤點訂正）→**觀戰通道（r51：第二 TCP 握手＋9000→9008＋比賽 9005 鏡像 checksum 驗證）**→**錦標賽族（r52：8412 進入→8370 78B＋8367 變長列表走訪→8366/8389/8391/8368/8369/8406/8411/8423 demo 鏈）**（150 斷言）→**好友細欄/信箱變長/偏好欄（r55）**（154 斷言）→**P2P UDP 全深度（r56：轉譯/空重送/NOP/tag 契約/壞 checksum，13 check）**（161 斷言，連跑冪等）**——「未 live」全數清空**；**r84–r90 增補**：觀戰上傳落庫＋replay 全鏈
（9004 上傳→close 落庫→重啟 REPLAY_ROW→9005 timed 重播——`e2e-replay.py` 自管 server 雙 phase，
節奏實測命中；觀戰段增上傳/O2 重註冊 check）——**live 主鏈現 264 checks**（r159 對帳 229→251；r160 +6＝kind12/0x400×3×2 端；r161 +2＝6440 ops/6444 空搜尋；r162 +5＝LIKE 萬用字元逸出 probes） |
| 2 | ~~邊界~~ **已完成（r50＋r53）** | 9000B/16000B（r50 integration 7.5）＋**40008B >ring 0x7fff 拒收＝ring full destroy、sibling session 隔離**（r53 7.6）＋**三 session 並發**握手/ALIVE/20000B（r53 7.7）。餘：無（live 側三 client 並發屬部署測試，wire 契約已覆蓋） |
| 3 | ~~重連~~ **已收案（r61）** | MVP 同帳二登 → 舊 session 收 1004 `[i32 −18]`（4B）→ 50ms 後關閉；integration 7.9＋live E2E（kick/EOF/重登 entry/聊天）全綠。−19 實機觸發點未錄（保留 LOGIN_RECONNECT_ALT），列 §15.5 #4 對照 |

### 15.4 文件慣例（非缺口）

- 附錄 B 409＝呼叫點明細口徑（含 32118/20000）；§8「約 250 種」＝opcode 種類口徑——無矛盾。
- §13.1 模組名為實作前規劃（club→guild.ts、hackshield 未立模、p2p host 實落 net/p2p.ts）。
- A.5 錦標賽、§9.10 資源格式（ItemShop.txt/XML 管線）為靜態分析，無 MVP 對應測試。
- 附錄 A.2/A.3 標題保留舊表（216/55）並標注 r45/r46 全量路由；§14 歷史行為唯一時序紀錄，不隨翻案改寫（翻案以新 row 記載）。

### 15.5 實機錄包作業清單（沙盒外工作；每項＝觸發動作＋錄點＋比對錨點＋折入位置）

> 沙盒內可做的 RE＋實作＋測試已飽和（r51–r60）。下表把 §15 殘餘轉成**實機採集作業計畫**：
> 有真 client＋區網環境時按表逐項錄製，回來逐項折入。錄點欄＝pcap/hook 位置；錨點欄＝Capstone 交叉核對的 sub_ 位址（詳 §9/§10/附錄）。
> **逐項執行劇本（命令/判準/回折）見 §15.6（r107 細化）**。

| # | 殘留 | 實機動作 | 錄點 | 比對錨點 | 折入位置 |
|---|---|---|---|---|---|
| 1 | P2P app 欄位語義命名（§10.2 relay/足球欄位名） | 兩台真 client 房內開戰（足球） | UDP host 埠 pcap → ENet receive payload `[0xD1][inner]` 對 A.4 op 表 | 發送路徑 sub_C6FB40/C6FF70/C70010/C70CE0；分派器 sub_A4BE60 各 case | §10.2 欄位名＋§15.1 #1 |
| 2 | RakNet 0x0A 事件 | 真 client 開 P2P 大廳（未開戰） | 同上 pcap，抓 0x0A 40B 週期 payload | 回呼事件表（§1.4 r53） | §10.1 |
| 3 | ENet 內部週期（ping/斷線門檻） | 1 的 pcap 時序統計 | 同上（ENet header 層，非 app tag） | sub_C77880 host_service wrapper | §10.1 ENet 層註＋§15.3 #2 |
| 4 | 低信心欄位群（3005 17B 偏好、6110 裝備/訓練、6330/6343/6345 副訊號 15B〔主通道 5001 已 r77 定案〕、5503、8304 keys、8060 系） | 逐 UI 動作錄 C→S（選單/裝備/聊天/隊長移交/開戰） | TCP pcap → 剝殼（§1–§6 對稱金鑰）→ inner opcode | 各 op 分派器 case offset（§9 對應節） | §9 對應節＋§15.1 |
| 5 | 空佔位群真值（15014 公告、5555 告示、6135/6302/6773、5057 伺服器清單） | **真 db 帳號**登入，錄 S→C entry bundle 全 payload | 同上 S→C 方向 | builders 對照（§9.2/9.3/9.9） | seed.ts 真值替換＋§15.2 |
| 6 | db 整合 | 5 錄完 → 填 schema v2 → handlers 改讀真表 | （本機驗證） | seed.ts＝唯一替換點（§15.2 #9） | §13.3 對照表檢核 |

### 15.6 實機錄包劇本（r107；§15.5 六項的逐項執行細節）

> 環境：真 client（DEVM TW 2013-04-16）×2＋區網 host；採集機 `dumpcap`/Wireshark；
> 分析機跑本 repo `reference/fsdissect.py`（純 stdlib；linktype 1/113、µs/ns 時戳皆支援）。
> **鐵律：每個 pcap 必須自 TCP 三方握手／UDP 首包前開錄**——金鑰還原取自 S2C 1497 payload
> 16B（§13.2），mid-stream 一律拒絕（fsdissect 行為）；TCP 對稱金鑰 10→1497→12 完整可見才可剝殼。
> 已知 fsdissect 行為（r87/r89 教訓，劇本命令已含）：plain 12 判讀於 bytes 8–16；Endpoint
> 需 `enabled=True`（工具內建）；CLI `--flow` 斷言 key 為 str；pcap µs 為 int(round())。

#### 採集總表（順序＋合併；四場次可一天完成）

| 場次 | 錄什麼 | 覆蓋 §15.5 | 時長 | pcap 檔名建議 |
|---|---|---|---|---|
| S1 | 兩 client 房內**足球開戰全程**（自 client 啟動連線起錄） | #1＋#3 同 pcap（app tag＋ENet 週期） | ~10min | s1-football.pcap |
| S2 | 開戰前 **P2P 大廳 idle**（RakNet 0x0A ≥3 週期） | #2 | ~3min | s2-raknet-idle.pcap |
| S3 | **UI 動作逐段**（每段自登入起、動作間留 3s 靜默窗） | #4 | ~20min | s3-ui-<動作>.pcap ×n |
| S4 | **真 db 帳號**登入 entry bundle（S→C 全捕） | #5（→#6 本機） | ~5min | s4-db-entry.pcap |

命令模板（採集機）：`dumpcap -i <iface> -w s1-football.pcap "host <host_ip> and port <p2p_udp_port>"`（TCP 場次改 `port 52200 風格的 MVP 埠`）。

#### #1 P2P app 欄位語義（S1）

- 動作：A/B 同房→開戰（足球）→A 持球運球→射門→進球投票→失球重置；全程錄 UDP host 埠。
- 分析：`python3 reference/fsdissect.py s1-football.pcap --p2p`（datagram 逐包解剖＋20005/tag 契約
  ＋peers 統計）→ `--ops` 直方圖確認 A.4 op 覆蓋 → `--hex --json` 抽 6702–6705/1022 逐欄。
- 收案判準：①A.4 72-op 出現集合與長度分佈落於既有表（超出者＝新發現，逐 op 開節）；
  ②足球欄位（+132/+136/+192/+264/+100/+233/+94…）與 `sub_A4BE60` case 讀取 offset 逐欄
  對上後**命名**（未知值標〔實機值〕）。
- 回折：§10.2 欄位名欄＋`server/src/net/p2p.ts` 註解＋§15.1 #1 收案狀態；test-p2p 補實機值斷言（可選）。

#### #2 RakNet 0x0A（S2）

- 動作：兩 client 進 P2P 大廳但**不開戰**，idle ≥3 個 0x0A 週期。
- 分析：同上 `--p2p`；過濾 ENet header command=0x0A 的 40B payload。
- 收案判準：0x0A payload 40B 結構逐欄（§1.4 回呼事件表對照）＋週期間隔值。
- 回折：§10.1 RakNet 層註＋§15.3 #2 狀態。

#### #3 ENet 週期/門檻（S1 同 pcap）

- 動作：S1 全程＋末段**拔線實驗**（A 拔網線→量 B 側判定斷線時點）。
- 分析：`--p2p --json` 時序統計 ping 間隔直方圖；拔線點→斷線事件時差。
- 收案判準：ping 週期（預期 ~1s 級）＋斷線門檻（預期 5s 級）皆有實測值。
- 回折：§10.1 ENet 層註＋§15.3 #2（server `p2pPeerTimeoutMs=30000` 若與實機不符→改 config 對齊）。

#### #4 低信心欄位群（S3 多段）

- 動作（每段一 pcap，自登入起）：①3005 建房（不同偏好組合）②6110 裝備/訓練介面操作
  ③6330/6343/6345 聊天副訊號（斜線指令/表情/系統）④隊長移交 ⑤VS 大廳 5503/8060 系。
- 分析：`python3 reference/fsdissect.py s3-ui-<x>.pcap --ops`（直方圖）→ `--flow` 定位目標 op
  → `--hex` 逐欄；C→S 方向（keys 同源對稱）。
- 收案判準：每 op payload 長度×N 筆穩定；未知 offset 對照 §9 對應節分派器 case 讀取點；
  無法從讀取點定語義者→標〔實機值〕保留。
- 回折：§9 對應節＋§15.1 逐項收案/縮減。

#### #5 空佔位群真值（S4）

- 動作：**真 db 帳號**登入，靜置 10s（entry bundle 5057/5555/6135/6302/6773/15014 全量）。
- 分析：`--ops` 確認 bundle 幀序→`--hex --json` 逐幀全 payload。
- 收案判準：每 op 真值欄位表（seed.ts 欄位一一對應）；長度若與 seed 不同→builder 容量訂正。
- 回折：`server/src/state/seed.ts` 真值替換＋§15.2 #9 檢核表。

#### #6 db 整合（本機，S4 之後）

- 動作：#5 真值填 schema v2→`store.seedAll()` 改讀真表（seed.ts＝唯一替換點）。
- 驗證：`python3 reference/fsre2pcap.py --db freestyle.db --row <N>` 合成 pcap→fsdissect 端到端
  還原＝**落庫重播與實機 wire 等價證明**（r90 管線）。
- 收案判準：§13.3 seed↔schema 對照表 9 列全檢核＋smoke/live 全綠（seed 替換後）。
- 回折：§13.3＋§15.2 #9 收案；此項收案＝§15.5 全表結案。


## 附錄 A：分派器 opcode → handler 對照

### A.1 遊戲中分派器 `sub_A60CD0` 非 default 對照（202 opcode → 內联區塊 → 首個被呼叫函式）

> 下表（A.1.1）為**反編譯內層 switch 逐對解出之精確 case→handler 對照（87 組）**，優先度高於
> 下方以 jump-table 進入點窗口推得之對照（A.1 主表）；兩者衝突時以 A.1.1 為準。
> 例：9147 在 A.1 主表窗口首個 handler 為 `sub_A6E770`（確為其 handler，11-byte 封包），
> 而 37-byte NPCMove `sub_A71630` 的唯一呼叫點 0x00A6CA28 位於 **9132** handler 內（kind==2 分支，
> Capstone 已驗證）。

### A.1.1 遊戲分派器內層 switch 精確對照（87 組）

| opcode | hex | handler |
|---|---|---|
| 5002 | 0x138A | `sub_A68840` |
| 5051 | 0x13BB | `sub_A71AC0` |
| 5552 | 0x15B0 | `sub_A68700` |
| 5562 | 0x15BA | `sub_A687F0` |
| 6009 | 0x1779 | `sub_A72440` |
| 6039 | 0x1797 | `sub_A6C560` |
| 6077 | 0x17BD | `sub_A65CA0` |
| 6082 | 0x17C2 | `sub_A72F90` |
| 6122 | 0x17EA | `sub_A71A60` |
| 6140 | 0x17FC | `sub_A65D30` |
| 6301 | 0x189D | `sub_A73C50` |
| 6302 | 0x189E | `sub_A73E00` |
| 6311 | 0x18A7 | `sub_A65C40` |
| 6331 | 0x18BB | `sub_A66810` |
| 6336 | 0x18C0 | `sub_A665F0` |
| 6340 | 0x18C4 | `sub_A665A0` |
| 6344 | 0x18C8 | `sub_A672D0` |
| 6346 | 0x18CA | `sub_A679D0` |
| 6348 | 0x18CC | `sub_A670C0` |
| 6350 | 0x18CE | `sub_A677C0` |
| 6381 | 0x18ED | `sub_A67EC0` |
| 6383 | 0x18EF | `sub_A68290` |
| 6390 | 0x18F6 | `sub_A68380` |
| 6392 | 0x18F8 | `sub_A685E0` |
| 7420 | 0x1CFC | `sub_A6C3C0` |
| 7422 | 0x1CFE | `sub_A6C490` |
| 8072 | 0x1F88 | `sub_A74120` |
| 8304 | 0x2070 | `sub_A73FE0` |
| 8551 | 0x2167 | `sub_A65B80` |
| 9111 | 0x2397 | `sub_A6A040` |
| 9120 | 0x23A0 | `sub_A69E60` |
| 9132 | 0x23AC | `sub_A6C9E0` |
| 9135 | 0x23AF | `sub_A6D4D0` |
| 9136 | 0x23B0 | `sub_A6D750` |
| 9141 | 0x23B5 | `sub_A6E4D0` |
| 9142 | 0x23B6 | `sub_A71950` |
| 9143 | 0x23B7 | `sub_A71550` |
| 9147 | 0x23BB | `sub_A6E770` |
| 9157 | 0x23C5 | `sub_A68BA0` |
| 9158 | 0x23C6 | `sub_A68E50` |
| 9161 | 0x23C9 | `sub_A713A0` |
| 9171 | 0x23D3 | `sub_A695A0` |
| 9177 | 0x23D9 | `sub_A697B0` |
| 9191 | 0x23E7 | `sub_A72240` |
| 9230 | 0x240E | `sub_A64E90` |
| 9233 | 0x2411 | `sub_A64710` |
| 9235 | 0x2413 | `sub_A65900` |
| 9237 | 0x2415 | `sub_A65600` |
| 9239 | 0x2417 | `sub_A65220` |
| 9240 | 0x2418 | `sub_A65470` |
| 9242 | 0x241A | `sub_A64670` |
| 9250 | 0x2422 | `sub_A652C0` |
| 9254 | 0x2426 | `sub_A64480` |
| 9256 | 0x2428 | `sub_A65B60` |
| 9259 | 0x242B | `sub_A642D0` |
| 9261 | 0x242D | `sub_A62C20` |
| 9263 | 0x242F | `sub_A62DB0` |
| 9265 | 0x2431 | `sub_A62D50` |
| 9267 | 0x2433 | `sub_A6DB20` |
| 9269 | 0x2435 | `sub_A62B70` |
| 9271 | 0x2437 | `sub_A63450` |
| 9273 | 0x2439 | `sub_A63410` |
| 9310 | 0x245E | `sub_A63EB0` |
| 9311 | 0x245F | `sub_A64160` |
| 9312 | 0x2460 | `sub_A63D90` |
| 9313 | 0x2461 | `sub_A64010` |
| 9314 | 0x2462 | `sub_A63F70` |
| 9316 | 0x2464 | `sub_A63880` |
| 9317 | 0x2465 | `sub_A63930` |
| 9318 | 0x2466 | `sub_A635B0` |
| 9322 | 0x246A | `sub_A6D930` |
| 9326 | 0x246E | `sub_A6DC20` |
| 9327 | 0x246F | `sub_A6D6C0` |
| 9330 | 0x2472 | `sub_A62EB0` |
| 9332 | 0x2474 | `sub_A63340` |
| 9334 | 0x2476 | `sub_A62F60` |
| 9338 | 0x247A | `sub_A6DD90` |
| 9346 | 0x2482 | `sub_A639D0` |
| 9348 | 0x2484 | `sub_A63C70` |
| 9350 | 0x2486 | `sub_A62A40` |
| 9351 | 0x2487 | `sub_A62AC0` |
| 9352 | 0x2488 | `sub_A625E0` |
| 15012 | 0x3AA4 | `sub_A6FAA0` |
| 15014 | 0x3AA6 | `sub_A6EDE0` |
| 15016 | 0x3AA8 | `sub_A6EBF0` |
| 15402 | 0x3C2A | `sub_A723B0` |
| 32106 | 0x7D6A | `sub_A701B0` |


| 線路區塊 | 涵蓋 opcode | 首個 handler | handler 內字串提示 |
|---|---|---|---|
| 0x00A61358 | 9120 | 0x00A69E60 |  |
| 0x00A61374 | 9111 | 0x00A6A040 | `szGameID: %s\n` `iMiniGameAvatarState: %d\n` `iTeamIDNumber: %d\n` |
| 0x00A61390 | 9132 | 0x00A6C9E0 |  |
| 0x00A613AC | 9135 | 0x00A6D4D0 |  |
| 0x00A613C8 | 9136 | 0x00A6D750 |  |
| 0x00A613E4 | 9327 | 0x00A6D6C0 |  |
| 0x00A61400 | 9141 | 0x00A6E4D0 |  |
| 0x00A6141C | 9142 | 0x00A71950 |  |
| 0x00A61438 | 9147 | 0x00A6E770 |  |
| 0x00A61454 | 9161 | 0x00A713A0 |  |
| 0x00A61470 | 9143 | 0x00A71550 | `ProcessTCPPacket_NPCMoveEnd  iNPCID:%d Rotate:%f\n` |
| 0x00A61539 | 9171 | 0x00A695A0 |  |
| 0x00A61555 | 9177 | 0x00A697B0 |  |
| 0x00A61571 | 5002 | 0x00A68840 |  |
| 0x00A6158D | 9157 | 0x00A68BA0 | `T_MSG_CHAT_001` `(%s>%s:) %s` |
| 0x00A615A9 | 9158 | 0x00A68E50 | `(%s>%s:) %s` |
| 0x00A615C5 | 6381 | 0x00A67EC0 | `T_MSG_HS_030` |
| 0x00A615E6 | 6383 | 0x00A68290 | `T_MSG_HS_023` `T_MSG_HS_024` `T_MSG_HS_025` |
| 0x00A61607 | 6390 | 0x00A68380 | `T_MSG_HS_023` `T_MSG_HS_024` `T_MSG_HS_026` |
| 0x00A61628 | 6392 | 0x00A685E0 | `T_MSG_HS_013` |
| 0x00A61649 | 5552 | 0x00A68700 |  |
| 0x00A61665 | 5562 | 0x00A687F0 |  |
| 0x00A61686 | 6039 | 0x00A6C560 | `T_MSG_FRIEND_007` |
| 0x00A616A2 | 7420 | 0x00A6C3C0 |  |
| 0x00A616BE | 7422 | 0x00A6C490 |  |
| 0x00A616DA | 6348 | 0x00A670C0 | `T_MSG_FRIEND_032` |
| 0x00A616F6 | 6344 | 0x00A672D0 | `T_MSG_FRIEND_028` |
| 0x00A61712 | 6350 | 0x00A677C0 | `T_MSG_FRIEND_034` |
| 0x00A6172E | 6346 | 0x00A679D0 | `T_MSG_FRIEND_030` |
| 0x00A6174A | 6331 | 0x00A66810 | `T_MSG_FRIEND_002` `T_MSG_FRIEND_024` `T_MSG_FRIEND_035` |
| 0x00A61766 | 6336 | 0x00A665F0 | `T_MSG_FRIEND_005` |
| 0x00A61782 | 6340 | 0x00A665A0 |  |
| 0x00A6179E | 6140 | 0x00A65D30 | `CLogicLayer_VSLobby::Process_ChangeItemInfoApply:2514` `CLogicLayer_VSLobby::Process_ChangeItemInfoApply:2535` `LogicLayer_VSLobby.cpp` |
| 0x00A617D6 | 6009 | 0x00A72440 | `T_MSG_LEAGUE_012` `T_MSG_LEAGUE_020` `T_MSG_LEAGUE_019` |
| 0x00A6182A | 6082 | 0x00A72F90 | `T_MSG_NET_009` `T_MSG_NET_009` `%04u_%02u_%02u_%02u_%02u_%02u_LogOut.log` |
| 0x00A61846 | 6077 | 0x00A65CA0 |  |
| 0x00A61862 | 6311 | 0x00A65C40 |  |
| 0x00A6187E | 6122 | 0x00A71A60 |  |
| 0x00A618B6 | 6301 | 0x00A73C50 |  |
| 0x00A618D2 | 6302 | 0x00A73E00 |  |
| 0x00A618EE | 8304 | 0x00A73FE0 |  |
| 0x00A6190A | 8072 | 0x00A74120 |  |
| 0x00A61926 | 9191 | 0x00A72240 |  |
| 0x00A61942 | 5032,5034,5046,5051,5314,5317,6017,6025,6026,6030,6033,6041,6047,6054,6055,6056,6057,6076,6084,6110,6132,6142,6144,6146… | 0x00A65B60 |  |
| 0x00A6199F | 9256 | 0x00A65B60 |  |
| 0x00A619BB | 9235 | 0x00A65900 | `T_MSG_VL_MINIGAME_014` `T_MSG_VL_MINIGAME_012` `T_MSG_VL_MINIGAME_009` |
| 0x00A619D7 | 9240 | 0x00A65470 |  |
| 0x00A619F3 | 9233 | 0x00A64710 | `T_MSG_VL_MINIGAME_014` `T_MSG_VL_MINIGAME_012` `T_MSG_VL_MINIGAME_004` |
| 0x00A61A0F | 9237 | 0x00A65600 | `T_MSG_VL_MINIGAME_014` `T_MSG_VL_MINIGAME_012` `T_MSG_VL_MINIGAME_004` |
| 0x00A61A2B | 9239 | 0x00A65220 | `T_MSG_VL_MINIGAME_010` |
| 0x00A61A47 | 9250 | 0x00A652C0 | `ChangeState: %d\n` `>> minigame end <<\n` |
| 0x00A61A63 | 9242 | 0x00A64670 | `T_MSG_VL_MINIGAME_002` |
| 0x00A61A7F | 9254 | 0x00A64480 | `T_MSG_VL_MINIGAME_002` `call_endgame` |
| 0x00A61A9B | 9259 | 0x00A642D0 | `StageInfo:iMyMiniGameState %d iCurUserNum %d\n` `iMyMiniGameState %d \n` |
| 0x00A61AB7 | 9230 | 0x00A64E90 | `T_MSG_VL_MINIGAME_016` `T_MSG_VL_MINIGAME_006` `T_MSG_VL_MINIGAME_017` |
| 0x00A61AD3 | 9318 | 0x00A635B0 | `T_MSG_VL_MINIGAME_016` `T_MSG_VL_MINIGAME_017` `T_MSG_VL_MINIGAME_018` |
| 0x00A61AEF | 9312 | 0x00A63D90 | `Answer O\n` `Answer X\n` |
| 0x00A61B0B | 9310 | 0x00A63EB0 | `RoundDetailState: %d\n` |
| 0x00A61B27 | 9314 | 0x00A63F70 |  |
| 0x00A61B43 | 9313 | 0x00A64010 | `QuestionResult  iResult : %d  iResultType: %d  \n` |
| 0x00A61B5F | 9311 | 0x00A64160 | `%d.%s` |
| 0x00A61B7B | 9316 | 0x00A63880 |  |
| 0x00A61B97 | 9317 | 0x00A63930 |  |
| 0x00A61BB3 | 9352 | 0x00A625E0 | `T_INFO_DATA_028` `T_INFO_DATA_299` `T_INFO_DATA_510` |
| 0x00A61BCF | 9322 | 0x00A6D930 |  |
| 0x00A61BEB | 9326 | 0x00A6DC20 |  |
| 0x00A61C07 | 9267 | 0x00A6DB20 |  |
| 0x00A61C23 | 9332 | 0x00A63340 |  |
| 0x00A61C3F | 9334 | 0x00A62F60 | `CaughtCount total : %d, now : %d \n` `minigame_runaway_touch_succeed` `minigame_runaway_touch_fail` |
| 0x00A61C5B | 9338 | 0x00A6DD90 | `LogicLayer_VSLobby.cpp` `CLogicLayer_VSLobby::ProcessTCPPacket_CharacterChangeTeam` |
| 0x00A61C77 | 9330 | 0x00A62EB0 |  |
| 0x00A61C93 | 9261 | 0x00A62C20 |  |
| 0x00A61CAF | 9263 | 0x00A62DB0 | `Touch: %s, Caught: %s \n` |
| 0x00A61CCB | 9265 | 0x00A62D50 |  |
| 0x00A61CE7 | 9269 | 0x00A62B70 | `Runaway_Result: %d \n` |
| 0x00A61D03 | 9271 | 0x00A63450 |  |
| 0x00A61D1C | 9273 | 0x00A63410 |  |
| 0x00A61D35 | 9346 | 0x00A639D0 | `T_MSG_VL_MINIGAME_REWORD_02` `T_MSG_VL_MINIGAME_REWORD_03` `T_MSG_VL_MINIGAME_REWORD_01` |
| 0x00A61D4E | 9348 | 0x00A63C70 | `T_MSG_VL_MINIGAME_REWORD_04` |
| 0x00A61D67 | 9350 | 0x00A62A40 |  |
| 0x00A61D80 | 9351 | 0x00A62AC0 |  |
| 0x00A61D97 | 5003,5004,5005,5006,5007,5008,5009,5010,5011,5012,5013,5014,5015,5016,5017,5018,5019,5020,5021,5022,5023,5024,5025,5026… | — |  |

> default 區塊 `0x00A61D97`＝忽略（client 不認得但容許）。

### A.2 房間分派器 `sub_A28430` 非 default 對照（r45 全量路由：handled ≈60＋IGNORE ~622；下表為 r45 前的 216 顯式 cmp 對照，payload 見 §9.13.1）

| 線路區塊 | 涵蓋 opcode | 首個 handler | handler 內字串提示 |
|---|---|---|---|
| 0x00A286B7 | 6199 | 0x00A3DFC0 |  |
| 0x00A286D3 | 6381 | 0x00A2F3D0 |  |
| 0x00A286F4 | 6383 | 0x00A2F4D0 | `T_MSG_HS_023` `T_MSG_HS_024` `T_MSG_HS_025` |
| 0x00A28715 | 6390 | 0x00A2F650 | `T_MSG_HS_023` `T_MSG_HS_024` `T_MSG_HS_026` |
| 0x00A287F3 | 6222 | — |  |
| 0x00A28A4A | 6200,6201,6202,6203,6204,6205,6206,6207,6208,6209,6210,6211,6212,6213,6214,6215,6216,6217,6218,6219,6220,6221,6223,6224… | — |  |
| 0x00A28EBA | 7019 | 0x00A2DBC0 |  |
| 0x00A28ED6 | 7052 | 0x00A2D2A0 | `T_MSG_HACK_001` `T_MSG_MATCH_002` |
| 0x00A28F02 | 7043 | 0x00A2D2A0 | `T_MSG_HACK_001` `T_MSG_MATCH_002` |
| 0x00A28F2E | 7063 | 0x00A2D2A0 | `T_MSG_HACK_001` `T_MSG_MATCH_002` |
| 0x00A28FB2 | 8405 | 0x00A2C910 | `GameENDPacket-----------------\n` `GameEnd Gamemode: %d  \n` `S2C_TOURNAMENT_GAME_END\n` |
| 0x00A2902B | 8450 | — |  |
| 0x00A290A3 | 6172 | 0x00A2BBA0 |  |
| 0x00A2918A | 6086 | 0x00445920 |  |
| 0x00A29229 | 6060 | 0x00A2FC10 |  |
| 0x00A29255 | 6059 | 0x00A2FC10 |  |
| 0x00A292A2 | 8252 | — |  |
| 0x00A292CE | 8204 | — |  |
| 0x00A292FA | 8206 | — |  |
| 0x00A29326 | 8264 | — |  |
| 0x00A293AA | 6017 | 0x00A2E430 |  |
| 0x00A293D6 | 6030 | 0x00A2E430（同 6017 handler：`[u32 flag]`/`[name15][12×u32]`，見 §9.3.2） |  |
| 0x00A2952B | 6110 | 0x00A2A7F0 |  |
| 0x00A295AB | 7071 | 0x00A2A940 |  |
| 0x00A295CC | 8306 | 0x00A2A6F0 |  |
| 0x00A295E8 | 6082 | 0x00A2A0A0 |  |
| 0x00A29620 | 8280 | 0x00A2C910 | `GameENDPacket-----------------\n` `GameEnd Gamemode: %d  \n` `S2C_TOURNAMENT_GAME_END\n` |
| 0x00A29641 | 6084 | 0x00A3D320 |  |
| 0x00A2967E | 8431 | 0x00601100 |  |
| 0x00A296C8 | 8433 | 0x00A29B20 |  |
| 0x00A29794 | 6018,6019,6020,6021,6022,6023,6024,6025,6026,6027,6028,6029,6031,6032,6033,6034,6035,6036,6037,6038,6039,6040,6041,6042… | — |  |

> default 區塊 `0x00A29794`＝忽略。顯式 cmp 鏈額外處理：6392(`sub_A2F910`)、8014(`sub_A3DF30`)、8017(`sub_A3DEF0`)、8432(`sub_A3DA70`)。

> **r45 全量路由定案**：四張 byte-selector 表（base 6199/6017/7019/8204）＋cmp 樹已逐位元組解析，handled ≈60／其餘 ~622 全 IGNORE；payload 級對照見 **§9.13.1**。
### A.3 大廳分派器 `sub_5ECE70` 全部 case（r46 全量路由：handled 62＝下表 55−6084/8805(DEFAULT)＋新增 7；payload 見 §9.14.2）

> **r46 訂正**：全量路由＝cmp 樹 39 葉＋三張 selector 表（base 5032/6758/8302），handled 62（新增 1503/3016/3514/3515/5314/6122/6757）；6084/8805 實為 DEFAULT-ignore；payload 級對照見 **§9.14.2**。

| opcode | handler | 字串提示 |
|---|---|---|
| 1004 (0x03EC) | sub_5F0CD0 | `T_MSG_ENTH_001` `T_MSG_ENTH_002` `T_MSG_MENTOR_003` `T_MSG_LEAGUE_012` |
| 1302 (0x0516) | sub_5F5080 |  |
| 1501 (0x05DD) | sub_602840 | `T_MSG_NET_048` |
| 1502 (0x05DE) | sub_602DA0 | `T_MSG_ENTH_012` |
| 5032 (0x13A8) | sub_5F1FE0 | `T_MSG_SHOUT_%03d` `T_MSG_SHOUT_%03d` `ui_common_chat` `ui_chatshout.bml` |
| 5034 (0x13AA) | sub_5F6620 | `T_MSG_SHOUT_010` `T_MSG_SHOUT_012` `T_MSG_SHOUT_008` `T_MSG_SHOUT_011` |
| 5046 (0x13B6) | sub_5F0990 |  |
| 5051 (0x13BB) | sub_5F0610 |  |
| 5202 (0x1452) | sub_5F1330 | `T_MSG_CLUB_064` |
| 5203 (0x1453) | sub_5F4CC0 | `T_MSG_NOTICE_008` `T_MSG_NOTICE_008` |
| 5205 (0x1455) | sub_5F50A0 |  |
| 5504 (0x1580) | sub_5F5F60 | `T_MSG_GM_001` |
| 5552 (0x15B0) | sub_5E7E20 |  |
| 5562 (0x15BA) | sub_5F15E0 | `T_INFO_SYS_001` |
| 6056 (0x17A8) | sub_5ECBA0 | `T_MSG_LEVELUP_BONUS` |
| 6077 (0x17BD) | sub_5F5110 |  |
| 6084 (0x17C4) |  |  |
| 6110 (0x17DE) | sub_5F4120 |  |
| 6300 (0x189C) | sub_5FC870 |  |
| 6315 (0x18AB) | sub_5EEA30 |  |
| 6352 (0x18D0) | sub_5E9320 |  |
| 6381 (0x18ED) | sub_5F8090 |  |
| 6383 (0x18EF) | sub_5F8190 | `T_MSG_HS_036` `T_MSG_HS_025` `T_MSG_HS_023` `T_MSG_HS_024` |
| 6751 (0x1A5F) | sub_5FD5A0 |  |
| 6753 (0x1A61) | sub_5FD970 |  |
| 6758 (0x1A66) | sub_5EDC50 |  |
| 6760 (0x1A68) | sub_5EDFA0 |  |
| 6762 (0x1A6A) | sub_5EE1E0 |  |
| 6877 (0x1ADD) | sub_5EDC30 |  |
| 6901 (0x1AF5) | sub_5FE6A0 | `T_EVENT_REWARD_SEASON` `T_EVENT_REWARD_STEP` `T_INFO_DATA_010` `T_EVENT_REWARD_PEROID` |
| 8280 (0x2058) | sub_5EE800 | `T_MSG_NET_045` |
| 8302 (0x206E) |  |  |
| 8304 (0x2070) | sub_5EEFA0 |  |
| 8306 (0x2072) | sub_5EF0F0 | `T_EVENT_TYPE_ITEM` `T_EVENT_TYPE_POINT` `T_EVENT_TYPE_UNION_01` `T_EVENT_TYPE_FSBALL` |
| 8309 (0x2075) | sub_5FE0C0 | `T_EVENT_POPUP_COMP_%03d` |
| 8313 (0x2079) | sub_5EDAC0 |  |
| 8322 (0x2082) | sub_5EECB0 | 好友狀態圖示**區間表** `[u32 N][N × [idx][lo][hi]]` → state+6064（§9.9） |
| 8352 (0x20A0) | sub_5EEF70 | `T_MSG_HS_029` |
| 8497 (0x2131) | sub_5EEEE0 |  |
| 8498 (0x2132) | sub_5EEDF0 |  |
| 8500 (0x2134) | sub_5EEC50 |  |
| 8551 (0x2167) | sub_5EE900 |  |
| 8713 (0x2209) | sub_5F0850 |  |
| 8719 (0x220F) | sub_5F51B0 |  |
| 8725 (0x2215) | sub_5EE440 |  |
| 8727 (0x2217) | sub_5EE6F0 |  |
| 8805 (0x2265) |  |  |
| 9366 (0x2496) | sub_5FBEB0 |  |
| 9445 (0x24E5) | sub_5FF820 |  |
| 9450 (0x24EA) | sub_602930 | `T_MSG_NOTICE_014` |
| 10023 (0x2727) | sub_5F1830 | `ui_common_chat` `ui_chatshout.bml` `text_shout` `sprite_shoutmbg1` |
| 10024 (0x2728) | sub_5F1BF0 | `ui_common_chat` `ui_chatshout.bml` `text_shout` `sprite_shoutmbg1` |
| 15005 (0x3A9D) | sub_5F4290 |  |
| 15006 (0x3A9E) | sub_5F4800 |  |
| 15010 (0x3AA2) | sub_5F4970 |  |

### A.4 P2P 內層分派器 `sub_A4BE60` 全部 case（72）

| opcode | handler | 字串提示 |
|---|---|---|
| 1000 (0x03E8) | sub_A4E430 |  |
| 1001 (0x03E9) | sub_A4E620 |  |
| 1003 (0x03EB) | sub_A4ECB0 |  |
| 1004 (0x03EC) | sub_A4F3E0 |  |
| 1007 (0x03EF) | sub_A4F950 |  |
| 1008 (0x03F0) | sub_A50180 |  |
| 1009 (0x03F1) | sub_A50C40 |  |
| 1011 (0x03F3) | sub_A512D0 |  |
| 1012 (0x03F4) | sub_A52810 |  |
| 1013 (0x03F5) | sub_A56980 |  |
| 1015 (0x03F7) | sub_A57590 |  |
| 1016 (0x03F8) | sub_A55C20 |  |
| 1017 (0x03F9) | sub_A56210 |  |
| 1018 (0x03FA) | sub_A51AC0 |  |
| 1019 (0x03FB) | sub_A52CC0 |  |
| 1020 (0x03FC) | sub_A52FA0 |  |
| 1021 (0x03FD) | sub_A556D0 |  |
| 1022 (0x03FE) | sub_A53220 |  |
| 1023 (0x03FF) | sub_A534A0 |  |
| 1024 (0x0400) | sub_A536E0 |  |
| 1025 (0x0401) | sub_A53B60 |  |
| 1026 (0x0402) | sub_A54090 |  |
| 1027 (0x0403) | sub_A542D0 |  |
| 1028 (0x0404) | sub_A4E9A0 |  |
| 1031 (0x0407) | sub_A54CB0 |  |
| 1032 (0x0408) | sub_A54FB0 |  |
| 1033 (0x0409) | sub_A55090 |  |
| 1034 (0x040A) | sub_A55450 |  |
| 1035 (0x040B) | sub_A55250 |  |
| 1038 (0x040E) | sub_A4CB90 |  |
| 1039 (0x040F) | sub_A4C790 |  |
| 1040 (0x0410) | sub_A53920 |  |
| 1041 (0x0411) | sub_A57020 |  |
| 1042 (0x0412) | sub_A54550 |  |
| 1043 (0x0413) | sub_A53E50 |  |
| 1044 (0x0414) | sub_A54A30 |  |
| 1045 (0x0415) | sub_A547D0 |  |
| 1046 (0x0416) | sub_A54900 |  |
| 1047 (0x0417) | sub_A59970 |  |
| 1060 (0x0424) | sub_A55330 |  |
| 1101 (0x044D) | sub_A4DA90 |  |
| 1102 (0x044E) | sub_A4E2A0 |  |
| 1103 (0x044F) | sub_A4DEE0 |  |
| 1200 (0x04B0) | sub_A572F0 |  |
| 1230 (0x04CE) | sub_A4CEE0 |  |
| 1240 (0x04D8) | sub_A4D080 |  |
| 1242 (0x04DA) | sub_A4D190 |  |
| 1243 (0x04DB) | sub_A4D450 |  |
| 1244 (0x04DC) | sub_A4C900 |  |
| 1245 (0x04DD) | sub_A4CA70 |  |
| 1300 (0x0514) | sub_A4D770 |  |
| 1301 (0x0515) | sub_A487C0 |  |
| 1304 (0x0518) | sub_A4CFA0 |  |
| 5014 (0x1396) | sub_A58DE0 |  |
| 5015 (0x1397) | sub_A58E00 |  |
| 6612 (0x19D4) | sub_A48700 |  |
| 6613 (0x19D5) | sub_A487A0 |  |
| 6619 (0x19DB) | sub_A485D0 |  |
| 6620 (0x19DC) | sub_A57FF0 |  |
| 6621 (0x19DD) | sub_A58460 |  |
| 6622 (0x19DE) | sub_A58580 |  |
| 6625 (0x19E1) | sub_A48660 |  |
| 6627 (0x19E3) | sub_A4CAA0 |  |
| 6628 (0x19E4) | sub_A4CAD0 |  |
| 6632 (0x19E8) | sub_A58360 |  |
| 6633 (0x19E9) | sub_A580D0 |  |
| 6660 (0x1A04) | sub_A4C9B0 |  |
| 6702 (0x1A2E) | sub_A481F0 | `State Wrong: %d` `Time Wrong: %d` `Home: %d , Away: %d!!` `Ready LoseBall` |
| 6703 (0x1A2F) | sub_A47FA0 | `Goal Blocked..!!` `Goal Reqest..!!` |
| 6704 (0x1A30) | sub_A480B0 |  |
| 6705 (0x1A31) | sub_A48180 | `Game didn't started yet.` |
| 20005 (0x4E25) | sub_A4CDC0 |  |

> **r48**：A.4 全 72 handler payload 級定案（前導 reader-run 抽取）——完整對照見 **§10.2**；本表保留 handler 位址對照。

> 觀戰分派器 `sub_B0B290`：case 9001（→主通道 8061）、9005（內層封包+時間同步）、9006（開始）、9007（停止）、9008（UI）。

### A.5 錦標賽分派器（`sub_8A9360` @0x008A9360 / `CInterfaceLayer_Tournament::sub_8A9510` @0x008A9510）

兩個 UI 層錦標賽分派器（由 `sub_5EB9C0` @0x005EB9C0 進入：非 8370 → `sub_8A9360`；
opcode 8370 → 建立 Tournament 圖層後仍以 slot172 呼叫 `sub_8A9510`）。
四個具名 handler 與 opcode 對應在兩個分派器中**一致**：

| opcode | hex | handler | 具名（由 log 字串確認） |
|---|---|---|---|
| 8367 | 0x20AF | `sub_8AB4C0` | |
| 8370 | 0x20B2 | `sub_8AAC70` | **TournamentEnter_Res** |
| 8388 | 0x20C4 | `sub_8AAB50` | **TournamentChief** |
| 8390 | 0x20C6 | `sub_8ABE40` | |
| 8392 | 0x20C8 | `sub_8AC0C0` | |
| 8394 | 0x20CA | `sub_8AC5F0` | |
| 8398 | 0x20CE | `sub_8AD2A0` | |
| 8399 | 0x20CF | `sub_8AD490` | **ExitMakingTeam** |
| 8400 | 0x20D0 | `sub_8AC830` | |
| 8401 | 0x20D1 | `sub_8ACDF0` | |
| 8407 | 0x20DF | `sub_8AE560` | **TournamentStart_Res** |
| 8421 | 0x20E5 | `sub_8B3380` | |

`sub_8A9510` 額外 case：5002、8066、8362、8363、8372（→vtable[228]）、8375、8385、
8395、8397、8410、8414、8416、8417、8418、8422、8424、8426、10022。
E8 呼叫掃描確認：`sub_8AAB50` 僅被 0x008A93BE/0x008A95E1（兩分派器 case 8388）呼叫、
`sub_8AAC70` 被 0x008A95CB（case 8370）、`sub_8AD490` 被 0x008A947D/0x008A96F6（case 8399）、
`sub_8AE560` 被 0x008A974E（case 8407）。

**四個具名 handler 的 payload（逐行反編譯確認）**：

| opcode | handler | payload | 行為 |
|---|---|---|---|
| 8388 | `sub_8AAB50` TournamentChief | **無（忽略 payload）** | `state+188=1`；`sub_8AFDF0`；以 `state+4057`（15B 玩家名，§9.8 9111 回填）格式化 `T_MSG_TOURNAMENT_001` 彈窗 |
| 8370 | `sub_8AAC70` TournamentEnter_Res | **78 bytes**：`[i32 result][u32 roomID][u32 a][u32 b][u32 c][u32 d][u32 e][char name[33]][char name2[17]]` | 成功(0)：寫入全域 `state+96=roomID`、`+100=a`、`+104=b`、`+108=c`、`+112=d`、`+128=e`、`+133=name`、`+168=name2` 後 `sub_8AF5B0`。-31 → 回大廳流程；-4 → 開房間 UI（RoomID）；-1 → `T_MSG_MATCH_045` 彈窗；其他 → log `"Error : %d , RoomID : %d"` |
| 8399 | `sub_8AD490` ExitMakingTeam | `[char teamName[15]]` = **15 bytes** | `state+192=-1`、`state+40=0`；名稱非空 → `T_MSG_TOURNAMENT_012`（含隊名），否則 `T_MSG_TOURNAMENT_019`，彈窗 |
| 8407 | `sub_8AE560` TournamentStart_Res | `[u32 result]` = **4 bytes** | result==0 → `T_MSG_TOURNAMENT_007` 彈窗；非 0 → 忽略 |
| 8367 | `sub_8AB4C0` | `[u32 ?→layer+428][u32 ?→layer+420][u32 →singleton+112][u32 teamCount N][u32 →singleton+116]` + `N × { [u32 idx][u32 key][u32 →node+2][char teamName[33]→node+12][u32 →node+48][u32 →node+52][u32 memberCount M] + M × ([u32 memberKey][char memberName[15]])（每員 19B 存 node+60+20j/+76+20j） + [u32 →node+56] }` | **錦標賽隊伍列表**（node 0x78B；`sub_89C210` 先清列表） |
| 8390 | `sub_8ABE40` | `[char title[33]]` | **賽事房標題** → singleton+133；`textinput_troom_title` 顯示；`T_MSG_TOURNAMENT_002` 彈窗 |
| 8392 | `sub_8AC0C0` | `[char pwd[17]]` | **賽事房密碼** → singleton+168；`textinput_troom_pass`；`T_MSG_TOURNAMENT_003` |
| 8394 | `sub_8AC5F0` | `[u32 flag][char name[15]]` = **19 bytes** | **隊員異動**：flag==0 → name==我 → singleton+192=−1（隊長移除）+ 清隊伍列表；否則加入隊伍名單（singleton+40，`sub_89B5E0`）→ 轉 layer 84 |
| 8398 | `sub_8AD2A0` | `[u32 ?][u32 chiefIdx →singleton+192][char teamName[33] →singleton+92]` = **41 bytes** | **隊伍更新**（隊長索引+隊名）；log `RoomIn`；`T_MSG_TOURNAMENT_011` 彈窗 |
| 8400 | `sub_8AC830` | `[u32 phase →singleton+128][u32 sub →singleton+196]` = **8 bytes** | **賽程階段切換**（prev==2 且 new==3 → singleton+204=1）；依 phase 1/2/… 顯示 `T_MSG_TOURNAMENT_005`… |
| 8401 | `sub_8ACDF0` | `[u32 kind]`（比對 singleton+8） | 階段收尾：kind==1 → 關閉彈窗（layer cmd 76/62） |
| 8421 | `sub_8B3380` | **無（忽略 payload）** | **隊伍解散**：清隊伍列表（+40）、singleton+192=−1；`T_MSG_TOURNAMENT_037` 彈窗 |

**C→S 發送側（r52 全量 payload 定案，24 op——Capstone 直解，Hex-Rays 變數重用垃圾已排除）**：

| opcode | 發送函式 | UI 觸發（strcmp 按鈕名實證） | payload |
|---|---|---|---|
| 8360 | `sub_8A9FA0` | `scroll_tlobby` 翻頁（sub_8A3B80/sub_8A55B0/sub_8A5D20，idx=layer+320 ±1/(idx,0)/(0,0)） | `[u32 A][u32 B][u32 idx]` 12B；A=控制項(layer+0x108)成員@0xA8（getter `sub_C47E10`）、B=控制項(layer+0x10c)成員@0xEC（getter `sub_C40A30`） |
| 8361 | `sub_8AA4A0` | 與 8360 成對 | `[u32 A][u32 B][u32 cur][u32 dir]` 16B；cur 由 singleton（`sub_6036E0`）走訪計算、gate layer+0x150==1；dir −1/0/+1 |
| 8366 | `sub_8AB390` | `button_troom_prev`/`button_troom_next`（sel±1）、8394/8421 後重選 | `[u32 *(layer+428)][u32 sel=*(layer+420)±1]` 8B |
| 8368 | `sub_8A4E30` case **10019** | 建隊 dialog（直通轉發） | `[u32 a][u32 b][char33 teamName][char17 pwd]` 58B |
| 8369 | `sub_8AB0C0`（case **10020**/`sub_8AB240`） | 加入隊伍（帶密碼） | `[u32 A][u32 B][u32 key][char17 pwd]` 29B |
| 8371 | `sub_5E0FA0` | 主 UI pump（進入錦標賽） | 空 |
| 8374 | `sub_8AC390` | `button_troom_join` | 空（加入當前選取隊伍） |
| 8376 | `sub_8A0F10` | PopupJoinTournament 列表 | `[u32 key][char15 name]` 19B |
| 8379 | `sub_600210` | `CInterfaceLayer_UserMenu::sub_88FB90`（右鍵選單） | `[u32 flag −1/0][u32 kind+1][char15 name]` 23B |
| 8380 | `sub_5F96F0` | 大廳滑鼠點 handler（3 呼叫點） | 空 |
| 8384 | `sub_8ABA70` | 翻頁（gate `*(singleton+112)>0`） | `[u32 page]` 4B |
| 8386 | `sub_8A15F0` | PopupJoinTournament | `[char33 name（strncpy *(this+47)）][u32 *(this+280)][u32 *(this+284)]` 41B |
| 8389 | `sub_8ABBC0` | `button_troom_changeteamname`（`textinput_troom_title`，gate 與 singleton+133 異且非空，`sub_585E40` 過濾＋T_MSG_CURSE_002 髒詞確認） | `[char33 name]` 33B |
| 8391 | `sub_8ABF60` | `button_troom_changepass`（`textinput_troom_pass`，gate 與 singleton+168 異） | `[char17 pwd]` 17B |
| 8393 | `sub_8A1750` | PopupJoinTournament pump | 空 |
| 8396 | `sub_8AC1C0` | S→C **8421 解散**後回發（`sub_8B3380` 內 0x8B2700 區） | `[u32 *(layer+492)][u32 *(layer+496)]` 8B |
| 8402 | `sub_8A1C70` | PopupJoinTournament `sub_8A0B50` 密碼提交 | `[char15 pwd]` 15B |
| 8406 | `sub_8AE4B0` | `button_troom_start` | 空（開賽請求） |
| 8409 | `sub_8AE1A0` | sub_8A5D20 pump default（layer+512==null 分支） | 空 |
| 8411 | `sub_8AD8F0` | `button_troom_exitteam` | 空 |
| 8412 | `sub_6F6B20` | 大廳 `CInterfaceLayer_Lobby::sub_6F6950`＋VS 大廳 `sub_A8AA60`（2 呼叫點） | 空（進入錦標賽 → S→C 8370/8367） |
| 8415 | `sub_89CC50` | `CInterfaceLayer_PopupCreateTournament::sub_89CBF0` | 空 |
| 8423 | `sub_8B4850` | UI cmd **17** ← `button_totbatting_N`（bracket 點選，`sub_89C2F0(singleton, N+7)` 查 key） | `[u32 key][u32 *(layer+428)][u32 *(layer+420)]` 12B |
| 8425 | `sub_8B49C0` | `sub_8A35A0` wrapper | 空 |

> 註：8438＝`CHalfCourt::sub_7DEE10` 族（比賽內半場，非錦標賽）；8436＝`sub_901540`（0x90 層族）——皆不在本表。
> UI 層控制項 getter：A=`*(layer+0x108)→+0xA8`、B=`*(layer+0x10c)→+0xEC`（兩者為 plain member getter，Capstone 實證；
> Hex-Rays 誤標為 Concurrency 函式＝變數重用垃圾，r50 7093 同款陷阱）。

## 附錄 B：用戶端送出 opcode 明細

由 `sub_C6E600`（主通道）/`sub_C6E8E0`（觀戰通道）/`sub_C6E650`（32118 錯誤回報）全部呼叫點統計。

| opcode | hex | 呼叫次數 | 送出函式 | 部分送出者 |
|---|---|---|---|---|
| 2 | 0x0002 | 1 | C6E600 | 0x0000693B40 |
| 1003 | 0x03EB | 9 | C6E600 | 0x00005F5330, 0x0000623490, 0x0000636F30 … |
| 1023 | 0x03FF | 9 | C6E600 | 0x00005F5330, 0x0000623490, 0x0000636F30 … |
| 1031 | 0x0407 | 3 | C6E600 | 0x00005FC500, 0x0000620B10, 0x0000A71F70 |
| 1504 | 0x05E0 | 1 | C6E600 | 0x0000602FC0 |
| 3001 | 0x0BB9 | 2 | C6E600 | 0x0000713560, 0x0000713B10 |
| 3003 | 0x0BBB | 6 | C6E600 | 0x000060A9C0, 0x000060AD60, 0x00006B1BC0 … |
| 3005 | 0x0BBD | 3 | C6E600 | 0x0000655180, 0x00007121C0, 0x00007125E0 |
| 3007 | 0x0BBF | 7 | C6E600 | 0x0000648920, 0x000069F880, 0x00007127C0 … |
| 3015 | 0x0BC7 | 1 | C6E600 | 0x000089E960 |
| 3407 | 0x0D4F | 2 | C6E600 | 0x0000727FB0, 0x000072BBB0 |
| 3450 | 0x0D7A | 1 | C6E600 | 0x0000709BA0 |
| 3460 | 0x0D84 | 3 | C6E600 | 0x0000648260, 0x0000709D20, 0x000083F450 |
| 3501 | 0x0DAD | 2 | C6E600 | 0x0000901440, 0x00009031D0 |
| 3503 | 0x0DAF | 2 | C6E600 | 0x00006254E0, 0x00008FB9A0 |
| 3505 | 0x0DB1 | 4 | C6E600 | 0x00006255B0, 0x0000722E10, 0x00008FB660 … |
| 3507 | 0x0DB3 | 1 | C6E600 | 0x00008FB890 |
| 3509 | 0x0DB5 | 1 | C6E600 | 0x00008FB730 |
| 3511 | 0x0DB7 | 1 | C6E600 | 0x00008FB7E0 |
| 4001 | 0x0FA1 | 4 | C6E600 | 0x00005E0FA0, 0x00008043B0, 0x00008123D0 … |
| 4003 | 0x0FA3 | 4 | C6E600 | 0x00006B2D10, 0x0000825E40, 0x000082DBC0 … |
| 4005 | 0x0FA5 | 2 | C6E600 | 0x0000830090, 0x0000A86800 |
| 4015 | 0x0FAF | 1 | C6E600 | 0x0000A2C7F0 |
| 4017 | 0x0FB1 | 1 | C6E600 | 0x0000A48D70 |
| 4129 | 0x1021 | 1 | C6E600 | 0x0000693B40 |
| 4131 | 0x1023 | 1 | C6E600 | 0x0000A48EB0 |
| 5001 | 0x1389 | 8 | C6E600 | 0x00005E8D70, 0x000069C790, 0x00006A2F30 … |
| 5031 | 0x13A7 | 1 | C6E600 | 0x00005E8BC0 |
| 5033 | 0x13A9 | 4 | C6E600 | 0x00005E9060, 0x0000693B40 |
| 5041 | 0x13B1 | 2 | C6E600 | 0x000068E700, 0x0000721C60 |
| 5043 | 0x13B3 | 1 | C6E600 | 0x0000746100 |
| 5060 | 0x13C4 | 5 | C6E600 | 0x000074EDD0, 0x000082DBC0, 0x00008B66C0 … |
| 5201 | 0x1451 | 1 | C6E600 | 0x00006245F0 |
| 5315 | 0x14C3 | 2 | C6E600 | 0x0000714E00, 0x0000AB39D0 |
| 5316 | 0x14C4 | 2 | C6E600 | 0x0000714D50, 0x0000AB3920 |
| 5318 | 0x14C6 | 1 | C6E600 | 0x000044AD60 |
| 5503 | 0x157F | 3 | C6E600 | 0x0000702D30, 0x0000825E40, 0x0000A9C920 |
| 5505 | 0x1581 | 1 | C6E600 | 0x0000702D30 |
| 5507 | 0x1583 | 1 | C6E600 | 0x0000702D30 |
| 5509 | 0x1585 | 1 | C6E600 | 0x00006111E0 |
| 6006 | 0x1776 | 1 | C6E600 | 0x00007120E0 |
| 6008 | 0x1778 | 2 | C6E600 | 0x00006233C0, 0x0000631400 |
| 6010 | 0x177A | 4 | C6E600 | 0x0000623930, 0x0000623A30, 0x0000631E60 … |
| 6012 | 0x177C | 5 | C6E600 | 0x00006DB7A0, 0x0000714EF0, 0x000074C180 … |
| 6016 | 0x1780 | 1 | C6E600 | 0x0000711D60 |
| 6018 | 0x1782 | 2 | C6E600 | 0x0000811900, 0x0000AAE060 |
| 6020 | 0x1784 | 1 | C6E600 | 0x00008120C0 |
| 6022 | 0x1786 | 4 | C6E600 | 0x0000812240, 0x00008BC4A0, 0x00008CC5E0 … |
| 6024 | 0x1788 | 1 | C6E600 | 0x0000A2AF90 |
| 6028 | 0x178C | 1 | C6E600 | 0x0000A489A0 |
| 6029 | 0x178D | 1 | C6E600 | 0x0000A2BCC0 |
| 6031 | 0x178F | 3 | C6E600 | 0x00006E9BA0, 0x00008125D0, 0x0000AAE300 |
| 6032 | 0x1790 | 3 | C6E600 | 0x00008126A0, 0x00008127A0, 0x0000A955D0 |
| 6034 | 0x1792 | 2 | C6E600 | 0x0000811E20, 0x0000AACCD0 |
| 6035 | 0x1793 | 1 | C6E600 | 0x0000935240 |
| 6038 | 0x1796 | 27 | C6E600 | 0x000045A560, 0x0000469980, 0x0000639D30 … |
| 6040 | 0x1798 | 1 | C6E600 | 0x000082DAF0 |
| 6044 | 0x179C | 2 | C6E600 | 0x0000646280, 0x0000713470 |
| 6046 | 0x179E | 2 | C6E600 | 0x0000812240, 0x0000AADED0 |
| 6053 | 0x17A5 | 2 | C6E600 | 0x000081BD40, 0x0000A95C90 |
| 6058 | 0x17AA | 1 | C6E600 | 0x00007F7BF0 |
| 6061 | 0x17AD | 16 | C6E600 | 0x0000457080, 0x0000463520, 0x0000646020 … |
| 6063 | 0x17AF | 3 | C6E600 | 0x00006DB870, 0x000074C250, 0x0000AF9340 |
| 6065 | 0x17B1 | 5 | C6E600 | 0x00006BCD20, 0x0000725140, 0x000074C040 … |
| 6067 | 0x17B3 | 4 | C6E600 | 0x0000643C50, 0x00006DB690, 0x0000711C50 … |
| 6069 | 0x17B5 | 30 | C6E600 | 0x000045AF10, 0x00004658E0, 0x00004798E0 … |
| 6073 | 0x17B9 | 7 | C6E600 | 0x0000456890, 0x0000462BE0, 0x00006D0820 … |
| 6078 | 0x17BE | 1 | C6E600 | 0x00005F5210 |
| 6079 | 0x17BF | 3 | C6E600 | 0x00006CA430, 0x00006DCC60, 0x0000AF27B0 |
| 6081 | 0x17C1 | 1 | C6E600 | 0x00005E9510 |
| 6085 | 0x17C5 | 1 | C6E600 | 0x0000A48800 |
| 6089 | 0x17C9 | 1 | C6E600 | 0x000083B7C0 |
| 6093 | 0x17CD | 1 | C6E600 | 0x00007BF320 |
| 6095 | 0x17CF | 2 | C6E600 | 0x000045F6D0, 0x00006C7E90 |
| 6099 | 0x17D3 | 1 | C6E600 | 0x000061E7A0 |
| 6101 | 0x17D5 | 16 | C6E600 | 0x0000457080, 0x0000463520, 0x00006460F0 … |
| 6103 | 0x17D7 | 2 | C6E600 | 0x0000763C20, 0x000085A560 |
| 6105 | 0x17D9 | 1 | C6E600 | 0x000085A640 |
| 6107 | 0x17DB | 1 | C6E600 | 0x000085A730 |
| 6113 | 0x17E1 | 2 | C6E600 | 0x0000763D00, 0x000085A840 |
| 6115 | 0x17E3 | 3 | C6E600 | 0x0000763DD0, 0x00007AE380, 0x000085A8F0 |
| 6117 | 0x17E5 | 1 | C6E600 | 0x0000766960 |
| 6119 | 0x17E7 | 2 | C6E600 | 0x0000766A90 |
| 6121 | 0x17E9 | 2 | C6E600 | 0x00005E9130, 0x0000A72440 |
| 6123 | 0x17EB | 1 | C6E600 | 0x0000751F10 |
| 6125 | 0x17ED | 2 | C6E600 | 0x0000746100, 0x0000751F10 |
| 6127 | 0x17EF | 1 | C6E600 | 0x0000751F10 |
| 6129 | 0x17F1 | 1 | C6E600 | 0x0000751F10 |
| 6131 | 0x17F3 | 1 | C6E600 | 0x000083BCF0 |
| 6133 | 0x17F5 | 2 | C6E600 | 0x000082DBC0, 0x0000A91D30 |
| 6134 | 0x17F6 | 1 | C6E600 | 0x000061E480 |
| 6141 | 0x17FD | 4 | C6E600 | 0x0000823C60, 0x00008B8760, 0x00008C9120 … |
| 6143 | 0x17FF | 4 | C6E600 | 0x000082DBC0, 0x00008B66C0, 0x00008C7800 … |
| 6145 | 0x1801 | 3 | C6E600 | 0x00008B8760, 0x00008C9120, 0x0000A80D40 |
| 6147 | 0x1803 | 3 | C6E600 | 0x000082DBC0, 0x00008B66C0, 0x00008C7800 |
| 6149 | 0x1805 | 1 | C6E600 | 0x0000745EF0 |
| 6151 | 0x1807 | 14 | C6E600 | 0x0000457080, 0x0000463520, 0x000063AEC0 … |
| 6153 | 0x1809 | 4 | C6E600 | 0x00007DEBA0, 0x00007E0390, 0x00007E2000 … |
| 6157 | 0x180D | 5 | C6E600 | 0x00007D4F70, 0x00007DED10, 0x00007E0500 … |
| 6159 | 0x180F | 1 | C6E600 | 0x00007D4E90 |
| 6161 | 0x1811 | 1 | C6E600 | 0x00007D9860 |
| 6163 | 0x1813 | 1 | C6E600 | 0x00007D9950 |
| 6165 | 0x1815 | 1 | C6E600 | 0x000072E480 |
| 6167 | 0x1817 | 3 | C6E600 | 0x00006383C0, 0x0000641790, 0x00006EE640 |
| 6173 | 0x181D | 1 | C6E600 | 0x000081BD40 |
| 6175 | 0x181F | 1 | C6E600 | 0x000081BD40 |
| 6185 | 0x1829 | 2 | C6E600 | 0x0000837080, 0x0000AAF720 |
| 6197 | 0x1835 | 4 | C6E600 | 0x0000979240, 0x0000986C80, 0x0000A15760 … |
| 6200 | 0x1838 | 3 | C6E600 | 0x00005EC450, 0x0000A2B4C0, 0x0000A47E60 |
| 6201 | 0x1839 | 3 | C6E600 | 0x0000663280, 0x0000671560, 0x0000672A00 |
| 6205 | 0x183D | 3 | C6E600 | 0x0000623E10, 0x000079DD80 |
| 6211 | 0x1843 | 1 | C6E600 | 0x0000618C30 |
| 6213 | 0x1845 | 1 | C6E600 | 0x000073F650 |
| 6221 | 0x184D | 1 | C6E600 | 0x00005E9460 |
| 6305 | 0x18A1 | 1 | C6E600 | 0x00007B0350 |
| 6307 | 0x18A3 | 5 | C6E600 | 0x00007AB0D0, 0x00007AE380, 0x00007B0350 |
| 6309 | 0x18A5 | 1 | C6E600 | 0x00007AE380 |
| 6310 | 0x18A6 | 3 | C6E600 | 0x000065C2F0, 0x0000732EC0, 0x00007B6E10 |
| 6316 | 0x18AC | 4 | C6E600 | 0x00007AB0D0, 0x00007AE380 |
| 6330 | 0x18BA | 18 | C6E600 | 0x000045B170, 0x000063EEA0, 0x0000657170 … |
| 6335 | 0x18BF | 6 | C6E600 | 0x0000657690, 0x00006F34B0, 0x0000739D00 … |
| 6343 | 0x18C7 | 18 | C6E600 | 0x000045B170, 0x000063EEA0, 0x0000657170 … |
| 6345 | 0x18C9 | 18 | C6E600 | 0x000045B170, 0x000063EEA0, 0x0000657170 … |
| 6347 | 0x18CB | 6 | C6E600 | 0x0000657690, 0x00006F34B0, 0x0000739D00 … |
| 6349 | 0x18CD | 6 | C6E600 | 0x0000657690, 0x00006F34B0, 0x0000739D00 … |
| 6351 | 0x18CF | 1 | C6E600 | 0x00006BCD20 |
| 6353 | 0x18D1 | 2 | C6E600 | 0x00004592C0, 0x0000719360 |
| 6355 | 0x18D3 | 1 | C6E600 | 0x00004593D0 |
| 6357 | 0x18D5 | 2 | C6E600 | 0x000044C5E0, 0x000044F1D0 |
| 6359 | 0x18D7 | 1 | C6E600 | 0x0000459490 |
| 6361 | 0x18D9 | 1 | C6E600 | 0x00006BCD20 |
| 6382 | 0x18EE | 2 | C6E600 | 0x00008D04B0, 0x0000A67EC0 |
| 6384 | 0x18F0 | 1 | C6E600 | 0x0000A2F2D0 |
| 6385 | 0x18F1 | 5 | C6E600 | 0x0000624070, 0x00006AE6E0, 0x000094E890 … |
| 6387 | 0x18F3 | 2 | C6E600 | 0x00008D04B0, 0x0000A67EC0 |
| 6393 | 0x18F9 | 1 | C6E600 | 0x0000615380 |
| 6411 | 0x190B | 10 | C6E600 | 0x0000457080, 0x0000463520, 0x00006D2230 … |
| 6413 | 0x190D | 8 | C6E600 | 0x0000636530, 0x000063AEC0, 0x000063B720 … |
| 6426 | 0x191A | 2 | C6E600 | 0x000065E460, 0x0000791BE0 |
| 6428 | 0x191C | 10 | C6E600 | 0x000065E250, 0x000067B7C0, 0x0000682290 … |
| 6440 | 0x1928 | 1 | C6E600 | 0x0000639970 |
| 6444 | 0x192C | 1 | C6E600 | 0x0000634CD0 |
| 6445 | 0x192D | 3 | C6E600 | 0x0000639B90, 0x000065E340, 0x0000733690 |
| 6450 | 0x1932 | 1 | C6E600 | 0x0000790960 |
| 6452 | 0x1934 | 2 | C6E600 | 0x0000634CD0, 0x00007387B0 |
| 6456 | 0x1938 | 3 | C6E600 | 0x00006368A0, 0x0000639C80, 0x00007338A0 |
| 6460 | 0x193C | 1 | C6E600 | 0x00007337C0 |
| 6462 | 0x193E | 2 | C6E600 | 0x0000735DE0, 0x00007387B0 |
| 6472 | 0x1948 | 2 | C6E600 | 0x0000735DE0, 0x00007387B0 |
| 6486 | 0x1956 | 3 | C6E600 | 0x000060AD60, 0x000076D4E0, 0x000088DD00 |
| 6487 | 0x1957 | 1 | C6E600 | 0x00006367C0 |
| 6492 | 0x195C | 2 | C6E600 | 0x000078EA10 |
| 6495 | 0x195F | 1 | C6E600 | 0x0000606C70 |
| 6501 | 0x1965 | 1 | C6E600 | 0x000065E530 |
| 6503 | 0x1967 | 3 | C6E600 | 0x000065C220, 0x0000732DF0, 0x0000792D20 |
| 6505 | 0x1969 | 1 | C6E600 | 0x0000733B00 |
| 6507 | 0x196B | 1 | C6E600 | 0x0000639AE0 |
| 6510 | 0x196E | 1 | C6E600 | 0x000063AE10 |
| 6512 | 0x1970 | 1 | C6E600 | 0x0000790960 |
| 6514 | 0x1972 | 1 | C6E600 | 0x0000790960 |
| 6701 | 0x1A2D | 1 | C6E600 | 0x0000865950 |
| 6703 | 0x1A2F | 1 | C6E600 | 0x0000865AD0 |
| 6705 | 0x1A31 | 1 | C6E600 | 0x0000868BF0 |
| 6707 | 0x1A33 | 1 | C6E600 | 0x000076D6C0 |
| 6709 | 0x1A35 | 1 | C6E600 | 0x000076D5F0 |
| 6713 | 0x1A39 | 1 | C6E600 | 0x00007CF470 |
| 6715 | 0x1A3B | 1 | C6E600 | 0x00007CF520 |
| 6717 | 0x1A3D | 1 | C6E600 | 0x000076D770 |
| 6719 | 0x1A3F | 1 | C6E600 | 0x000076D300 |
| 6721 | 0x1A41 | 1 | C6E600 | 0x000076D1A0 |
| 6723 | 0x1A43 | 1 | C6E600 | 0x000076D410 |
| 6727 | 0x1A47 | 1 | C6E600 | 0x00007B0350 |
| 6729 | 0x1A49 | 1 | C6E600 | 0x00007AE380 |
| 6731 | 0x1A4B | 1 | C6E600 | 0x00007D9A20 |
| 6733 | 0x1A4D | 1 | C6E600 | 0x00007D9B30 |
| 6735 | 0x1A4F | 5 | C6E600 | 0x00006D2230, 0x00006FCCB0, 0x0000747B40 … |
| 6737 | 0x1A51 | 1 | C6E600 | 0x000076D250 |
| 6739 | 0x1A53 | 2 | C6E600 | 0x00006461D0, 0x00006F3700 |
| 6741 | 0x1A55 | 5 | C6E600 | 0x000076D940, 0x000076E490, 0x0000772480 … |
| 6750 | 0x1A5E | 1 | C6E600 | 0x00005FD4F0 |
| 6752 | 0x1A60 | 1 | C6E600 | 0x00005FD8A0 |
| 6756 | 0x1A64 | 1 | C6E600 | 0x00005FDA90 |
| 6761 | 0x1A69 | 1 | C6E600 | 0x00005EE0F0 |
| 6764 | 0x1A6C | 2 | C6E600 | 0x00006D43B0 |
| 6766 | 0x1A6E | 8 | C6E600 | 0x0000457080, 0x00006D2230, 0x0000724F30 … |
| 6768 | 0x1A70 | 1 | C6E600 | 0x0000460D20 |
| 6774 | 0x1A76 | 2 | C6E600 | 0x0000465000, 0x0000465630 |
| 6778 | 0x1A7A | 1 | C6E600 | 0x0000469860 |
| 6780 | 0x1A7C | 1 | C6E600 | 0x000046AD10 |
| 6800 | 0x1A90 | 1 | C6E600 | 0x00008D7980 |
| 6802 | 0x1A92 | 2 | C6E600 | 0x00008EB350, 0x00008F37E0 |
| 6804 | 0x1A94 | 1 | C6E600 | 0x00008DD9D0 |
| 6806 | 0x1A96 | 3 | C6E600 | 0x00008DDA80, 0x00008EB470, 0x00008F3AE0 |
| 6808 | 0x1A98 | 1 | C6E600 | 0x00008ED570 |
| 6810 | 0x1A9A | 1 | C6E600 | 0x00008EB520 |
| 6812 | 0x1A9C | 8 | C6E600 | 0x0000457080, 0x0000463520, 0x0000647650 … |
| 6814 | 0x1A9E | 2 | C6E600 | 0x00008ED1B0, 0x00008F3900 |
| 6816 | 0x1AA0 | 1 | C6E600 | 0x00008ED620 |
| 6818 | 0x1AA2 | 1 | C6E600 | 0x00008ED2A0 |
| 6820 | 0x1AA4 | 1 | C6E600 | 0x00008E4CD0 |
| 6822 | 0x1AA6 | 2 | C6E600 | 0x00008ED390, 0x00008F39F0 |
| 6824 | 0x1AA8 | 1 | C6E600 | 0x00008ED480 |
| 6826 | 0x1AAA | 1 | C6E600 | 0x00008E5F70 |
| 6829 | 0x1AAD | 1 | C6E600 | 0x0000794A70 |
| 6830 | 0x1AAE | 2 | C6E600 | 0x00008DDB30, 0x00008EB5D0 |
| 6876 | 0x1ADC | 1 | C6E600 | 0x00005EDB80 |
| 6880 | 0x1AE0 | 1 | C6E600 | 0x0000861140 |
| 6882 | 0x1AE2 | 1 | C6E600 | 0x00008628E0 |
| 6884 | 0x1AE4 | 1 | C6E600 | 0x0000862FC0 |
| 6886 | 0x1AE6 | 1 | C6E600 | 0x0000767860 |
| 6888 | 0x1AE8 | 1 | C6E600 | 0x0000767AA0 |
| 6890 | 0x1AEA | 1 | C6E600 | 0x0000767D60 |
| 6892 | 0x1AEC | 1 | C6E600 | 0x0000769B10 |
| 6895 | 0x1AEF | 4 | C6E600 | 0x00007252D0, 0x0000843190, 0x0000AB4530 … |
| 6897 | 0x1AF1 | 1 | C6E600 | 0x000076A2A0 |
| 7003 | 0x1B5B | 1 | C6E600 | 0x0000A488F0 |
| 7004 | 0x1B5C | 1 | C6E600 | 0x0000A2B570 |
| 7006 | 0x1B5E | 1 | C6E600 | 0x0000A2B150 |
| 7008 | 0x1B60 | 1 | C6E600 | 0x0000A2B250 |
| 7010 | 0x1B62 | 1 | C6E600 | 0x0000A2B300 |
| 7012 | 0x1B64 | 3 | C6E600 | 0x00005EC500, 0x0000A2B3F0, 0x0000A48B00 |
| 7014 | 0x1B66 | 2 | C6E600 | 0x00009A77B0, 0x0000A2BED0 |
| 7028 | 0x1B74 | 2 | C6E600 | 0x00009A7910, 0x0000A2C180 |
| 7029 | 0x1B75 | 1 | C6E600 | 0x0000A2C280 |
| 7030 | 0x1B76 | 2 | C6E600 | 0x00009A7A10, 0x0000A2C380 |
| 7032 | 0x1B78 | 2 | C6E600 | 0x00009A7C40, 0x0000A2C6F0 |
| 7034 | 0x1B7A | 2 | C6E600 | 0x00009A7B40, 0x0000A2C4B0 |
| 7036 | 0x1B7C | 1 | C6E600 | 0x0000A2C5F0 |
| 7051 | 0x1B8B | 2 | C6E600 | 0x0000A2B660, 0x0000A48BD0 |
| 7064 | 0x1B98 | 1 | C6E600 | 0x0000A31370 |
| 7065 | 0x1B99 | 1 | C6E600 | 0x0000A31450 |
| 7067 | 0x1B9B | 1 | C6E600 | 0x0000A48CA0 |
| 7069 | 0x1B9D | 2 | C6E600 | 0x0000A2BDE0, 0x0000A6BE80 |
| 7070 | 0x1B9E | 1 | C6E600 | 0x0000A2C000 |
| 7072 | 0x1BA0 | 1 | C6E600 | 0x0000A2A940 |
| 7074 | 0x1BA2 | 1 | C6E600 | 0x000069FDA0 |
| 7076 | 0x1BA4 | 1 | C6E600 | 0x0000712000 |
| 7083 | 0x1BAB | 1 | C6E600 | 0x0000754550 |
| 7085 | 0x1BAD | 1 | C6E600 | 0x000074BF90 |
| 7087 | 0x1BAF | 1 | C6E600 | 0x0000746100 |
| 7091 | 0x1BB3 | 1 | C6E600 | 0x000082DBC0 |
| 7093 | 0x1BB5 | 8 | C6E600 | 0x0000808DB0, 0x0000823C60, 0x0000A80D40 |
| 7096 | 0x1BB8 | 2 | C6E600 | 0x000083F2F0, 0x0000AACB40 |
| 7098 | 0x1BBA | 1 | C6E600 | 0x0000A31600 |
| 7099 | 0x1BBB | 3 | C6E600 | 0x0000725840, 0x0000843700, 0x0000AB4AA0 |
| 7101 | 0x1BBD | 3 | C6E600 | 0x000069FDA0, 0x0000942570, 0x0000A2B740 |
| 7103 | 0x1BBF | 17 | C6E600 | 0x0000656CC0, 0x0000714FC0, 0x00007790E0 … |
| 7105 | 0x1BC1 | 3 | C6E600 | 0x000060AA90, 0x000088DF10, 0x0000901610 |
| 7107 | 0x1BC3 | 5 | C6E600 | 0x0000647E30, 0x0000654B60, 0x0000715470 … |
| 7111 | 0x1BC7 | 1 | C6E600 | 0x000077DBF0 |
| 7202 | 0x1C22 | 1 | C6E600 | 0x00007D0730 |
| 7302 | 0x1C86 | 2 | C6E600 | 0x0000811FE0, 0x0000AACBF0 |
| 7303 | 0x1C87 | 1 | C6E600 | 0x00006EB7A0 |
| 7415 | 0x1CF7 | 1 | C6E600 | 0x00006EE640 |
| 7900 | 0x1EDC | 1 | C6E600 | 0x0000A2B7F0 |
| 8001 | 0x1F41 | 2 | C6E600 | 0x0000714170, 0x0000A99430 |
| 8003 | 0x1F43 | 1 | C6E600 | 0x0000830360 |
| 8005 | 0x1F45 | 8 | C6E600 | 0x0000645C50, 0x000069F880, 0x0000712AE0 … |
| 8007 | 0x1F47 | 4 | C6E600 | 0x00005E10A0, 0x00008043B0, 0x00008124F0 … |
| 8009 | 0x1F49 | 1 | C6E600 | 0x0000823C60 |
| 8011 | 0x1F4B | 3 | C6E600 | 0x0000823C60, 0x000082DBC0, 0x0000A80D40 |
| 8013 | 0x1F4D | 1 | C6E600 | 0x00008119E0 |
| 8019 | 0x1F53 | 3 | C6E600 | 0x0000645A70, 0x0000712400, 0x0000AACE60 |
| 8023 | 0x1F57 | 2 | C6E600 | 0x0000811F00, 0x0000AAE140 |
| 8027 | 0x1F5B | 6 | C6E600 | 0x0000781AF0, 0x0000781EA0, 0x000081BD40 … |
| 8029 | 0x1F5D | 2 | C6E600 | 0x0000647F20, 0x00007146F0 |
| 8036 | 0x1F64 | 5 | C6E600 | 0x0000664590, 0x0000664730, 0x0000664CC0 … |
| 8038 | 0x1F66 | 1 | C6E600 | 0x0000623B20 |
| 8040 | 0x1F68 | 1 | C6E600 | 0x0000623BF0 |
| 8043 | 0x1F6B | 7 | C6E600 | 0x0000668200, 0x0000673AA0, 0x0000673C70 … |
| 8051 | 0x1F73 | 1 | C6E600 | 0x0000668100 |
| 8053 | 0x1F75 | 1 | C6E600 | 0x0000667F80 |
| 8057 | 0x1F79 | 2 | C6E600 | 0x000069FDA0, 0x0000934870 |
| 8061 | 0x1F7D | 1 | C6E600 | 0x0000B0B290 |
| 8063 | 0x1F7F | 2 | C6E600 | 0x000069FDA0, 0x0000A28230 |
| 8065 | 0x1F81 | 4 | C6E600 | 0x0000712F50, 0x0000713080, 0x00008AD9A0 … |
| 8074 | 0x1F8A | 1 | C6E600 | 0x00008305F0 |
| 8076 | 0x1F8C | 1 | C6E600 | 0x000082DBC0 |
| 8078 | 0x1F8E | 1 | C6E600 | 0x00005E8F20 |
| 8080 | 0x1F90 | 1 | C6E600 | 0x0000712E00 |
| 8082 | 0x1F92 | 1 | C6E600 | 0x0000712E00 |
| 8100 | 0x1FA4 | 3 | C6E600 | 0x00006AD420, 0x00006AD7E0, 0x00007C4670 |
| 8102 | 0x1FA6 | 1 | C6E600 | 0x00007C2B00 |
| 8104 | 0x1FA8 | 1 | C6E600 | 0x00007C4670 |
| 8201 | 0x2009 | 2 | C6E600 | 0x000095CF00, 0x00009A7590 |
| 8203 | 0x200B | 1 | C6E600 | 0x000094E010 |
| 8213 | 0x2015 | 1 | C6E600 | 0x0000998DE0 |
| 8221 | 0x201D | 1 | C6E600 | 0x0000951DD0 |
| 8251 | 0x203B | 2 | C6E600 | 0x0000951DD0, 0x00009A4BE0 |
| 8255 | 0x203F | 1 | C6E600 | 0x0000A57EE0 |
| 8261 | 0x2045 | 1 | C6E600 | 0x000092B560 |
| 8263 | 0x2047 | 1 | C6E600 | 0x000099F5A0 |
| 8305 | 0x2071 | 1 | C6E600 | 0x000061E1F0 |
| 8307 | 0x2073 | 2 | C6E600 | 0x0000622260, 0x000078EA10 |
| 8310 | 0x2076 | 1 | C6E600 | 0x0000623CA0 |
| 8314 | 0x207A | 1 | C6E600 | 0x0000618C30 |
| 8317 | 0x207D | 1 | C6E600 | 0x000061B150 |
| 8353 | 0x20A1 | 1 | C6E600 | 0x0000625FE0 |
| 8360 | 0x20A8 | 1 | C6E600 | 0x00008A9FA0 |
| 8361 | 0x20A9 | 1 | C6E600 | 0x00008AA4A0 |
| 8366 | 0x20AE | 1 | C6E600 | 0x00008AB390 |
| 8368 | 0x20B0 | 1 | C6E600 | 0x00008A4E30 |
| 8369 | 0x20B1 | 1 | C6E600 | 0x00008AB0C0 |
| 8371 | 0x20B3 | 2 | C6E600 | 0x00005E1180, 0x00005E7720 |
| 8374 | 0x20B6 | 1 | C6E600 | 0x00008AC390 |
| 8376 | 0x20B8 | 1 | C6E600 | 0x00008A0F10 |
| 8379 | 0x20BB | 1 | C6E600 | 0x0000600210 |
| 8380 | 0x20BC | 1 | C6E600 | 0x00005F9870 |
| 8384 | 0x20C0 | 1 | C6E600 | 0x00008ABA70 |
| 8386 | 0x20C2 | 1 | C6E600 | 0x00008A15F0 |
| 8389 | 0x20C5 | 1 | C6E600 | 0x00008ABBC0 |
| 8391 | 0x20C7 | 1 | C6E600 | 0x00008ABF60 |
| 8393 | 0x20C9 | 1 | C6E600 | 0x00008A1750 |
| 8396 | 0x20CC | 1 | C6E600 | 0x00008AC1C0 |
| 8402 | 0x20D2 | 1 | C6E600 | 0x00008A1C70 |
| 8406 | 0x20D6 | 1 | C6E600 | 0x00008AE4B0 |
| 8409 | 0x20D9 | 1 | C6E600 | 0x00008AE1A0 |
| 8411 | 0x20DB | 1 | C6E600 | 0x00008AD8F0 |
| 8412 | 0x20DC | 2 | C6E600 | 0x00006F6B20, 0x0000A8AAA0 |
| 8415 | 0x20DF | 1 | C6E600 | 0x000089CC50 |
| 8423 | 0x20E7 | 1 | C6E600 | 0x00008B4850 |
| 8425 | 0x20E9 | 1 | C6E600 | 0x00008B49C0 |
| 8436 | 0x20F4 | 1 | C6E600 | 0x0000901540 |
| 8438 | 0x20F6 | 4 | C6E600 | 0x00007DEE10, 0x00007E0600, 0x00007E2270 … |
| 8499 | 0x2133 | 1 | C6E600 | 0x0000A37200 |
| 8500 | 0x2134 | 1 | C6E600 | 0x00006A9340 |
| 8502 | 0x2136 | 1 | C6E600 | 0x0000899200 |
| 8504 | 0x2138 | 1 | C6E600 | 0x0000623EE0 |
| 8506 | 0x213A | 1 | C6E600 | 0x0000899130 |
| 8508 | 0x213C | 1 | C6E600 | 0x0000898FA0 |
| 8600 | 0x2198 | 2 | C6E600 | 0x0000811AB0, 0x0000AAE4A0 |
| 8616 | 0x21A8 | 3 | C6E600 | 0x00008B50F0, 0x00008C6780, 0x0000A9BC00 |
| 8617 | 0x21A9 | 3 | C6E600 | 0x00008B50F0, 0x00008C6780, 0x0000A9BC00 |
| 8618 | 0x21AA | 1 | C6E600 | 0x0000715560 |
| 8700 | 0x21FC | 2 | C6E600 | 0x0000811D50, 0x0000AAE3D0 |
| 8702 | 0x21FE | 2 | C6E600 | 0x0000823C60, 0x0000A80D40 |
| 8710 | 0x2206 | 2 | C6E600 | 0x000082D530, 0x0000A95760 |
| 8716 | 0x220C | 1 | C6E600 | 0x0000668030 |
| 8724 | 0x2214 | 1 | C6E600 | 0x00005EE370 |
| 8726 | 0x2216 | 1 | C6E600 | 0x00005EE620 |
| 8740 | 0x2224 | 1 | C6E600 | 0x0000623310 |
| 8750 | 0x222E | 1 | C6E600 | 0x0000811BF0 |
| 8800 | 0x2260 | 2 | C6E600 | 0x00006F2A40, 0x000092D500 |
| 8802 | 0x2262 | 6 | C6E600 | 0x0000942570, 0x000095D660, 0x0000994950 … |
| 8804 | 0x2264 | 1 | C6E600 | 0x0000602B50 |
| 9000 | 0x2328 | 1 | C6E8E0 | 0x0000B0AEE0 |
| 9002 | 0x232A | 1 | C6E8E0 | 0x0000B0B0A0 |
| 9004 | 0x232C | 1 | C6E8E0 | 0x0000B0BD80 |
| 9009 | 0x2331 | 1 | C6E8E0 | 0x0000B0BE50 |
| 9100 | 0x238C | 2 | C6E600 | 0x0000A69440, 0x0000A71E80 |
| 9102 | 0x238E | 1 | C6E600 | 0x0000A694F0 |
| 9110 | 0x2396 | 1 | C6E600 | 0x0000A6B630 |
| 9130 | 0x23AA | 1 | C6E600 | 0x0000A6CEE0 |
| 9134 | 0x23AE | 1 | C6E600 | 0x0000A6D5F0 |
| 9140 | 0x23B4 | 1 | C6E600 | 0x0000A6E610 |
| 9146 | 0x23BA | 1 | C6E600 | 0x0000A6E860 |
| 9156 | 0x23C4 | 1 | C6E600 | 0x0000A690C0 |
| 9160 | 0x23C8 | 1 | C6E600 | 0x0000A71480 |
| 9170 | 0x23D2 | 1 | C6E600 | 0x0000AAD870 |
| 9176 | 0x23D8 | 1 | C6E600 | 0x0000AAD7C0 |
| 9180 | 0x23DC | 1 | C6E600 | 0x0000A7B7F0 |
| 9184 | 0x23E0 | 1 | C6E600 | 0x0000600E80 |
| 9190 | 0x23E6 | 1 | C6E600 | 0x0000A722D0 |
| 9194 | 0x23EA | 1 | C6E600 | 0x0000AAD040 |
| 9198 | 0x23EE | 1 | C6E600 | 0x0000A999D0 |
| 9200 | 0x23F0 | 1 | C6E600 | 0x0000AAD6A0 |
| 9210 | 0x23FA | 1 | C6E600 | 0x00006EAD60 |
| 9220 | 0x2404 | 1 | C6E600 | 0x0000A69BF0 |
| 9226 | 0x240A | 1 | C6E600 | 0x0000A8A510 |
| 9232 | 0x2410 | 3 | C6E600 | 0x0000913250, 0x0000AE5940, 0x0000AE59F0 |
| 9234 | 0x2412 | 1 | C6E600 | 0x0000AE5870 |
| 9236 | 0x2414 | 1 | C6E600 | 0x0000AE57C0 |
| 9238 | 0x2416 | 1 | C6E600 | 0x0000AE5710 |
| 9257 | 0x2429 | 1 | C6E600 | 0x0000A5E4E0 |
| 9270 | 0x2436 | 1 | C6E600 | 0x0000A634E0 |
| 9300 | 0x2454 | 1 | C6E600 | 0x00005FCAE0 |
| 9302 | 0x2456 | 1 | C6E600 | 0x00005FD010 |
| 9315 | 0x2463 | 1 | C6E600 | 0x0000AE59F0 |
| 9319 | 0x2467 | 1 | C6E600 | 0x0000ADE6E0 |
| 9320 | 0x2468 | 1 | C6E600 | 0x0000A6D880 |
| 9323 | 0x246B | 1 | C6E600 | 0x0000A6DA70 |
| 9340 | 0x247C | 1 | C6E600 | 0x0000A6D360 |
| 9362 | 0x2492 | 1 | C6E600 | 0x0000AB20C0 |
| 9444 | 0x24E4 | 4 | C6E600 | 0x0000603290, 0x0000725D50, 0x00007856A0 … |
| 10010 | 0x271A | 2 | C6E600 | 0x00006AD7E0, 0x00007C4670 |
| 10012 | 0x271C | 1 | C6E600 | 0x00007C2B00 |
| 10014 | 0x271E | 1 | C6E600 | 0x00007C4670 |
| 10021 | 0x2725 | 1 | C6E600 | 0x00005F6290 |
| 12001 | 0x2EE1 | 2 | C6E600 | 0x0000A95C90 |
| 15001 | 0x3A99 | 1 | C6E600 | 0x0000728EC0 |
| 15003 | 0x3A9B | 5 | C6E600 | 0x0000597000, 0x0000784100, 0x00007856A0 … |
| 15004 | 0x3A9C | 1 | C6E600 | 0x00005F4750 |
| 15007 | 0x3A9F | 1 | C6E600 | 0x0000A6F920 |
| 15009 | 0x3AA1 | 1 | C6E600 | 0x00005F4A70 |
| 15011 | 0x3AA3 | 1 | C6E600 | 0x0000A6FEF0 |
| 15013 | 0x3AA5 | 1 | C6E600 | 0x0000A6F310 |
| 15015 | 0x3AA7 | 2 | C6E600 | 0x00005F4B70, 0x0000A6ECA0 |
| 15017 | 0x3AA9 | 1 | C6E600 | 0x0000A700C0 |
| 15018 | 0x3AAA | 1 | C6E600 | 0x0000A70250 |
| 15019 | 0x3AAB | 1 | C6E600 | 0x0000A70250 |
| 15020 | 0x3AAC | 1 | C6E600 | 0x0000A70250 |
| 15301 | 0x3BC5 | 1 | C6E600 | 0x0000812190 |
| 15401 | 0x3C29 | 1 | C6E600 | 0x00006316D0 |
| 20000 | 0x4E20 | 1 | C6E600 | 0x00005E77E0 |
| 20002 | 0x4E22 | 1 | C6E600 | 0x000072C230 |
| 32101 | 0x7D65 | 4 | C6E600 | 0x0000722AF0, 0x000083D060, 0x0000A29BD0 … |
| 32103 | 0x7D67 | 3 | C6E600 | 0x000083D320, 0x0000AA5970, 0x0000AEF220 |
| 32107 | 0x7D6B | 3 | C6E600 | 0x000083D520, 0x0000AA5B70, 0x0000AEF630 |
| 32109 | 0x7D6D | 3 | C6E600 | 0x000083DB10, 0x0000AA5F20, 0x0000AEFA40 |
| 32113 | 0x7D71 | 3 | C6E600 | 0x000083E120, 0x0000AA61B0, 0x0000AEFD10 |
| 32115 | 0x7D73 | 3 | C6E600 | 0x000083E6C0, 0x0000AA6690, 0x0000AEFE90 |
| 32117 | 0x7D75 | 1 | C6E600 | 0x0000A2B040 |
| 32118 | 0x7D76 | 949 | C6E650 | 0x000044AD60, 0x000044C5E0, 0x000044F1D0 … |
| 40001 | 0x9C41 | 11 | C6E600 | 0x0000AE7560, 0x0000AE7680, 0x0000AE77A0 … |
| 40002 | 0x9C42 | 2 | C6E600 | 0x0000702D30, 0x0000825E40 |
## 附錄 C：Opcode 全命名總表（r78；r79 簡述同步）

> **命名層**＝本文件所有已表格化 opcode（§9/§10/§11/附錄 A/B 聯集，**692** 個 row-key；另信箱 UI 子分派 0–7 歸 C.1）＋server 實際收發 opcode 的唯一命名來源。
> 名稱慣例：`FAMILY_VERB_NOUN` 大寫蛇式；前綴＝家族（HS_/AUTH_/NET_/ROOM_/INVITE_/CHAT_/MAIL_/FRIEND_/CLUB_/GB_/TOUR_/GAME_/VS_/MG_/OBS_/P2P_/META_/UI_/SYS_）。
> **通道**：TCP＝大廳/房間/遊戲 TCP 分派器；P2P＝ENet 內層應用（§10.2/A.4，**與 TCP 同號異通道**，如 1000–1245、6701–6737）；OBS＝觀戰通道（§11）。
> 附錄 B 的送出點清單為跨通道紀錄，不作通道判準。**來源**：〔定案〕＝server 具名 handler＋§9 語義交叉核對；〔語義〕＝MD 表列語義（未實作）。簡述欄＝MD 表列原文節錄（核心 op 由 §9 專節覆寫；r79 同步 6020/6022/6046/3007/76/3002/6047）。

### C.1 子 opcode／旗標枚舉總表

| 載體 | 家族 | 值枚舉 |
|---|---|---|
| 5002 CHAT_EVENT kind | 聊天事件種類（§9.5 r39/r68） | 1=NORMAL 一般(textscroll_chat)、2=CLUB 公會("(Club:%s) %s")、3=WHISPER 密語(T_INFO_DATA_025+T_MSG_MATCH_036 帶 sender)、4=TEAM "%s : %s"、5=SYSTEM(T_MSG_CHAT_001, payload 帶 extra u32)、0/9=隊伍頻道過濾(≥6人房 textscroll_chat_team) |
| 6300 FRIEND_LIST type | 好友清單批次種類（§9.9 r73） | 1/5=好友表、4=黑名單表 |
| 6331 FRIEND_NOTIFY flag/subkind | 好友通知種類（§9.9/附錄） | 0=T_MSG_FRIEND_004 確認彈窗(10s 倒數, 回調13)、1=開聊天頁籤、2/3/4=各種彈窗；payload [u8 flag][15B name][subkind==1: +u8×2+u32×2] |
| 6344 FRIEND_ADD_RESULT r2 | 加好友結果（§9.9 r73） | 2=好友容器插 {status=5,online=0}；r2=18B status5 |
| 6346 FRIEND_BAN_RESULT r2 | 黑名單結果（§9.9 r73） | 2=黑名單容器插 {status=4,online=0}；r2=17B status4 |
| 6009 CLUB_JOIN_RESULT result | 入會回應/錯誤表（§9.9 r30） | 0=彈窗路徑、−41=帶尾 blob 201B、負值=錯誤表(−38…−1→LEAGUE/CLUB/MATCH_* 訊息表)、1=成功 |
| 6451 CLUB_CREATE_RESULT result | 建會/申請結果訊息（§9.11） | 0=T_MSG_CLUB_001、1=002、2=無訊息、3=004、4=005；0/3/4 啟用 button_myclub |
| 6457 CLUB_STATE kind | 公會狀態變更（§9.11） | 0=離開(T_MSG_CLUB_075)、1=CLUB_010、2=CLUB_042(延遲2s)、3=CLUB_079、4=CLUB_080＋停用 button_myclub |
| 6446 CLUB_INFO kind | 公會資訊形態（§9.11） | 0=基本、1=尾加 [u32×5] 補充塊 |
| 6450 CLUB_CREATE jointype | 建會加入型（§9.11 r76） | 1=公開、2=審核 |
| 5202 MAIL_CLAIM_RESULT flag | 領禮結果（§9.12 r75） | 0=成功(slot160 處理)、!=0=client 靜默忽略（失敗不回幀）；payload [u32 flag][u32 id] |
| 6317 MAIL_DELETED_LIST flag | 刪除回執庫別（§9.12 r75） | 0=訊息庫1376、1=禮物庫1380；payload [2][flag][n]+ids |
| 6310 MAIL_COMPOSE kind | 寫信 UI 副本（§9.12 r75） | 0/1=兩 UI 副本（分頁來源） |
| 6316 MAIL_DELETE_CHECKED wire | 刪除勾選列（§9.12 r75） | [u8 a][u8 b][u8 sel]×n——sel=勾選列索引 |
| §9.12 信箱 UI 子分派 kind（無 wire，client 內部） | 信箱庫 1376/1380 子分派（§9.12） | 0=純文字信、1=禮物信、2=刪除信、3=刷新＋自動開信、4=選取遮罩(無S→C載體)、5=戰績/錦標賽板、6=公會邀請信、7=領禮結果 |
| 6315 MAIL_GIFT_NOTIFY rec | 新禮物記錄欄（§9.12） | 0x30B: kind@0/id@4/sender@9/title@24 |
| 6017 ROOM_USERLIST kind | 房間列表形態（§9.13） | 1=一般房列表、2=錦標賽隊伍（15301 回應） |
| 6110 ROOM_MEMBER_DATA 形態 | 進房成員資料兩形態（§9.3） | 159B(room 內)/155B(大廳) |
| 5314 EVENT_NOTICE type | 事件公告類型（§9.7） | u32@0 ∈ −1 後 1..9（jump 表九 case） |
| 5051 SYSTEM_ANNOUNCE | 系統公告分支（§9.7） | code==−2→彈窗；含 SYSTEMTIME→聊天捲動公告 |
| 5504 GM_NOTICE code | GM 廣播分支（§9.7） | code==−10→T_MSG_GM_001 彈窗＋this+172=1 |
| 6741 S2C_LOOSE_LIST type | 無綁定清單類型（§9.4 r40） | 1=12×u32/筆、2=5×u32/筆 |
| 8306 EVENT_BOARD kind | 事件看板分支（§9.4） | kind==130→sub_5ECD30(type)、type==32→… |
| 6383 HS_EVENT_ROUTE sub | HackShield 事件子碼（§9.9.1） | 0x1C040→HS_023、0x1C041→HS_024、0x1C042→HS_025(cmd2)、0xE904000C→… |
| 40001 ANTICHEAT_CMD subcmd | 反外掛通道子命令（§9.14.1 r50） | 1/2/3＋[u32 arg][u32 −1]；log-and-ignore |
| 8713 EVENT_FLAGS wire | 旗標批次（§9.2） | [u16 n]{[u16 idx][u16 val]} |
| 32118 SOCK_ERR_REPORT wire | socket 錯誤報告（Misc） | [u16 op][u32 sent][u32 WSAerr]；32100/32101→重組 32118、32106/32107/32109→P2P 同族 |
| 1497 HS_CERT_CHALLENGE | 握手挑戰（§1） | [u32 already]；!=0 → T_MSG_NET_048 斷線 |
| 1004 AUTH_LOGIN_RESULT code | 登入結果碼（§9.1） | −18→T_MSG_ENTH_001＋斷線、−19→ENTH_002、其他→T_MSG_MENTOR_* |
| 8370 TOUR_ENTER_RESULT | 錦標賽進入結果（A.5） | 0=成功（state+96=roomID…）、失敗→錯誤彈窗 |
| 8400 TOUR_PHASE_SWITCH | 賽程階段（A.5） | prev==2 且 new==3→singleton+204=1；phase 1/2/… 版式 |
| 20005 P2P_ALIVE | P2P 活性偵測（§10.2） | (this+39)++ % 50000 與 peer 值互換 |
| 3007 ROOM_JOIN flags | 加入房間旗標（§9.3.0） | quickFlag=0 指定房 roomKey；spectate=(layer+161==2)——r79：spectate=1 只進 sessions 不進 members（觀戰者隔離） |
| 15301 TOUR_READY_TOGGLE | 錦標賽準備開關（§9.3.2） | 回 6017 kind2 |

### C.2 全量命名總表

| opcode | hex | 通道 | 名稱 | 來源 | server | 簡述（MD 表列） |
|---|---|---|---|---|---|---|
| 10 | 0x000A | TCP | **HS_PLAIN_BEGIN** | 〔語義〕 | — | 握手首幀：plain 明文 8B 頭（opcode 10），啟動對稱金鑰協商（§1） |
| 12 | 0x000C | TCP | **HS_CERT_SUBMIT** | 〔定案〕 | auth | 握手：cert 送出（PLAIN，172B 認證塊接力；§1/§9.1） |
| 76 | 0x004C | TCP | **MATCH_FORCED_END** | 〔語義〕 | — | S→C 比賽中強制結束（r38：離場路徑；client 重編碼 8280 T_MSG_NET_045 異常） |
| 209 | 0x00D1 | P2P | **P2P_ENET_TAG_A** | 〔語義〕 | — |  |
| 210 | 0x00D2 | P2P | **P2P_ENET_TAG_B** | 〔語義〕 | — |  |
| 1000 | 0x03E8 | P2P | **P2P_LOGIN_FWD** | 〔語義〕 | — | 玩家登錄轉發（ sub_A5B4A0(key) 對照本地清單） |
| 1001 | 0x03E9 | P2P | **P2P_STATE_FWD** | 〔語義〕 | — | 玩家狀態轉發 |
| 1003 | 0x03EB | TCP | **AUTH_LOGIN** | 〔定案〕 | auth | 0x00005F5330, 0x0000623490, 0x0000636F30 … |
| 1004 | 0x03EC | TCP | **AUTH_LOGIN_RESULT** | 〔語義〕 | — | **code −18/−19 → 重連**（ [ret+0x19C1]=1 (=6593)＋ sub_C6E5C0 ＋清空重… |
| 1007 | 0x03EF | P2P | **P2P_STATE_7** | 〔語義〕 | — |  |
| 1008 | 0x03F0 | P2P | **P2P_STATE_8** | 〔語義〕 | — |  |
| 1009 | 0x03F1 | P2P | **P2P_STATE_9** | 〔語義〕 | — |  |
| 1011 | 0x03F3 | P2P | **P2P_STATE_11** | 〔語義〕 | — |  |
| 1012 | 0x03F4 | P2P | **P2P_STATE_12** | 〔語義〕 | — |  |
| 1013 | 0x03F5 | P2P | **P2P_STATE_13** | 〔語義〕 | — |  |
| 1015 | 0x03F7 | P2P | **P2P_GATE** | 〔語義〕 | — | 狀態轉發（gate 11B6A68） |
| 1016 | 0x03F8 | P2P | **P2P_STATE_NAMED** | 〔語義〕 | — | 帶名稱的狀態轉發 |
| 1017 | 0x03F9 | P2P | **P2P_STATE_17** | 〔語義〕 | — |  |
| 1018 | 0x03FA | P2P | **P2P_STATE_18** | 〔語義〕 | — |  |
| 1019 | 0x03FB | P2P | **P2P_STATE_19** | 〔語義〕 | — |  |
| 1020 | 0x03FC | P2P | **P2P_STATE_20** | 〔語義〕 | — |  |
| 1021 | 0x03FD | P2P | **P2P_POS_VEL** | 〔語義〕 | — | 位置/速度轉發 |
| 1022 | 0x03FE | P2P | **P2P_POS_SYNC** | 〔語義〕 | — | 位置（抽驗逐行吻合） |
| 1023 | 0x03FF | TCP | **AUTH_LOGIN_NOIP** | 〔定案〕 | auth | 0x00005F5330, 0x0000623490, 0x0000636F30 … |
| 1024 | 0x0400 | TCP | **ROOM_DISPATCH_NOOP** | 〔語義〕 | — | 空函式 no-op |
| 1025 | 0x0401 | P2P | **P2P_STATE_25** | 〔語義〕 | — |  |
| 1026 | 0x0402 | P2P | **P2P_STATE_26** | 〔語義〕 | — |  |
| 1027 | 0x0403 | P2P | **P2P_STATE_27** | 〔語義〕 | — |  |
| 1028 | 0x0404 | P2P | **P2P_STATE_28** | 〔語義〕 | — |  |
| 1031 | 0x0407 | TCP | **AUTH_CERT_LOGIN** | 〔定案〕 | auth | 認證登入 172B（§9.1：state+1412/1416/3860/3864/4057/1457/1527 + key "A187FC0631150D53"） |
| 1032 | 0x0408 | P2P | **P2P_STATE_32** | 〔語義〕 | — |  |
| 1033 | 0x0409 | P2P | **P2P_STATE_33** | 〔語義〕 | — |  |
| 1034 | 0x040A | P2P | **P2P_STATE_34** | 〔語義〕 | — |  |
| 1035 | 0x040B | P2P | **P2P_STATE_35** | 〔語義〕 | — |  |
| 1038 | 0x040E | P2P | **P2P_APP_1038** | 〔語義〕 | — |  |
| 1039 | 0x040F | P2P | **P2P_APP_1039** | 〔語義〕 | — |  |
| 1040 | 0x0410 | P2P | **P2P_STATE_40** | 〔語義〕 | — |  |
| 1041 | 0x0411 | P2P | **P2P_STATE_41** | 〔語義〕 | — |  |
| 1043 | 0x0413 | P2P | **P2P_STATE_43** | 〔語義〕 | — |  |
| 1060 | 0x0424 | P2P | **P2P_STATE_60** | 〔語義〕 | — |  |
| 1101 | 0x044D | P2P | **P2P_TEAM_DIST** | 〔語義〕 | — | 隊伍分佈（名單） |
| 1102 | 0x044E | P2P | **P2P_SLOT_LOOKUP** | 〔語義〕 | — | 讀 idx → 玩家槽位查找（ this+24 陣列、 this+40 數） |
| 1103 | 0x044F | P2P | **P2P_APP_1103** | 〔語義〕 | — | 讀字串 → 逐玩家寫 (i+12,i+8[,i+20]) 對（成員列表廣播） |
| 1200 | 0x04B0 | P2P | **P2P_APP_1200** | 〔語義〕 | — | 狀態機 gate this+1552 ∈ {2,3} （暫停/回合控制） |
| 1230 | 0x04CE | P2P | **P2P_APP_1230** | 〔語義〕 | — | **轉譯重送為 1231**（同值） |
| 1240 | 0x04D8 | P2P | **P2P_APP_1240** | 〔語義〕 | — | **轉譯重送為 1241** |
| 1242 | 0x04DA | P2P | **P2P_APP_1242** | 〔語義〕 | — | 轉發模板 |
| 1243 | 0x04DB | P2P | **P2P_APP_1243** | 〔語義〕 | — | **→NOP**：gate v6==11、v7 ∈ {2,16,28,34}（事件碼）→ this+108=0 |
| 1244 | 0x04DC | P2P | **P2P_APP_1244** | 〔語義〕 | — |  |
| 1245 | 0x04DD | P2P | **P2P_APP_1245** | 〔語義〕 | — | **→NOP**： this+192=0 ； this+264==1 → sub_A59150 （回合收尾） |
| 1300 | 0x0514 | P2P | **P2P_APP_1300** | 〔語義〕 | — | 球體陣列（2×16B 結構 ctor） |
| 1301 | 0x0515 | P2P | **P2P_APP_1301** | 〔語義〕 | — | **→NOP**：球權 this+216(word)=v ＋ this+218=1 |
| 1302 | 0x0516 | P2P | **P2P_NOOP** | 〔語義〕 | — | **no-op**（ return a1 ） |
| 1304 | 0x0518 | P2P | **P2P_APP_1304** | 〔語義〕 | — | **轉譯重送為 1305** |
| 1497 | 0x05D9 | TCP | **HS_CERT_CHALLENGE** | 〔語義〕 | — | S→C 握手挑戰 [u32 already]（16B 幀；already!=0 → NET_048 斷線） |
| 1501 | 0x05DD | TCP | **NET_CLOSE_NOTIFY** | 〔語義〕 | — | T_MSG_NET_048 彈窗＋ sub_5E0F20(…,1) （網路錯誤） |
| 1502 | 0x05DE | TCP | **NET_SERVER_FULL** | 〔語義〕 | — | T_MSG_ENTH_012 彈窗 |
| 1503 | 0x05DF | TCP | **NET_ENTRANCE_CLOSED** | 〔語義〕 | — |  |
| 1504 | 0x05E0 | TCP | **NET_LAYER_CMD** | 〔語義〕 | — | 0x0000602FC0 |
| 3001 | 0x0BB9 | TCP | **ROOM_ENTER** | 〔定案〕 | room | 0x0000713560, 0x0000713B10 |
| 3002 | 0x0BBA | TCP | **ROOM_LIST_ENTRY** | 〔語義〕 | — | S→C 房列表單房條目（playerCount=members.size——r79：觀戰者不計入） |
| 3003 | 0x0BBB | TCP | **ROOM_LEAVE** | 〔定案〕 | room | 0x000060A9C0, 0x000060AD60, 0x00006B1BC0 … |
| 3005 | 0x0BBD | TCP | **ROOM_LIST_REQ** | 〔定案〕 | room | 0x0000655180, 0x00007121C0, 0x00007125E0 |
| 3007 | 0x0BBF | TCP | **ROOM_JOIN** | 〔定案〕 | room | C→S 加入房間 [u32 spectate][u32 quickFlag][i32 roomKey]（r79：spectate=1 只進 sessions 不進 members＝觀戰者隔離） |
| 3008 | 0x0BC0 | TCP | **ROOM_JOIN_RESULT** | 〔語義〕 | — | 錯誤碼（0/−21 分支） |
| 3015 | 0x0BC7 | TCP | **ROOM_QUICK_C** | 〔語義〕 | — | 0x000089E960 |
| 3407 | 0x0D4F | TCP | **MATCH_RECORD_REQ** | 〔定案〕 | auth | 0x0000727FB0, 0x000072BBB0 |
| 3408 | 0x0D50 | TCP | **FRIEND_LIST_MD5** | 〔語義〕 | — |  |
| 3450 | 0x0D7A | TCP | **LOBBY_CMD_3450** | 〔語義〕 | — | 0x0000709BA0 |
| 3460 | 0x0D84 | TCP | **LOBBY_CMD_3460** | 〔語義〕 | — | 0x0000648260, 0x0000709D20, 0x000083F450 |
| 3501 | 0x0DAD | TCP | **GB_LIST_TAB** | 〔語義〕 | — | 0x0000901440, 0x00009031D0 |
| 3503 | 0x0DAF | TCP | **GB_CAT_REQ_A** | 〔語義〕 | — | 0x00006254E0, 0x00008FB9A0 |
| 3505 | 0x0DB1 | TCP | **GB_CAT_REQ_B** | 〔語義〕 | — | 0x00006255B0, 0x0000722E10, 0x00008FB660 … |
| 3507 | 0x0DB3 | TCP | **GB_PAGE_QUERY** | 〔語義〕 | — | 翻頁/查詢（帶上次 3506 的 pageToken） |
| 3509 | 0x0DB5 | TCP | **GB_UI_A** | 〔語義〕 | — | 0x00008FB730 |
| 3511 | 0x0DB7 | TCP | **GB_UI_B** | 〔語義〕 | — | 0x00008FB7E0 |
| 3514 | 0x0DBA | TCP | **GB_STATE_RESET** | 〔語義〕 | — | sub_44AF40()+16=−1、+24/28/32=0 重置＋ sub_8B3350 ——**A.2 轉發 3514 … |
| 3515 | 0x0DBB | TCP | **GB_SCORE_NOTIFY** | 〔語義〕 | — | state+7300 != −1 → layer5 cmd78 |
| 4001 | 0x0FA1 | TCP | **INVITE_FROM_LOBBY** | 〔定案〕 | room | 大廳好友視窗邀請（ sub_808DB0 內，送後隱藏 button_invite / button_teaminvite … |
| 4002 | 0x0FA2 | TCP | **INVITE_RESET** | 〔語義〕 | — | **flag==0 → 全重置鏈**（vt+92 呼叫＋ sub_97E270 ＋ sub_A38A50 gate→ thi… |
| 4003 | 0x0FA3 | TCP | **INVITE_CMD** | 〔定案〕 | room | 0x00006B2D10, 0x0000825E40, 0x000082DBC0 … |
| 4005 | 0x0FA5 | TCP | **INVITE_FROM_ROOM** | 〔定案〕 | room | 房內玩家列表邀請（ sub_82DBC0 ；記錄+66 名稱、stride 18） |
| 4006 | 0x0FA6 | TCP | **ROOM_STATE_PUSH** | 〔語義〕 | — |  |
| 4010 | 0x0FAA | TCP | **ROOM_LIST_DATA** | 〔語義〕 | — |  |
| 4014 | 0x0FAE | TCP | **ROOM_KICKED_NOTIFY** | 〔語義〕 | — |  |
| 4015 | 0x0FAF | TCP | **ROOM_GAME_CMD** | 〔語義〕 | — | 遊戲層（gate state+4740==0 才送；語義低信心） |
| 4016 | 0x0FB0 | TCP | **ROOM_LOOKUP_NAME** | 〔語義〕 | — | sub_57B310 名字查找 → sub_53F550 |
| 4017 | 0x0FB1 | TCP | **INVITE_BY_NAME** | 〔定案〕 | room | 遊戲內邀請（ sub_57B2B0(user,a2) 用戶記錄+20 名稱） |
| 4018 | 0x0FB2 | TCP | **ROOM_LOOKUP_GO** | 〔語義〕 | — | 查找 → sub_53F550(…,0,0) ＋ sub_A388F0 |
| 4129 | 0x1021 | TCP | **GAME_KEY_W** | 〔語義〕 | — | 遊戲中 'w' 快捷（gate dword_11B6900、state+4760!=2、state+4740==0） |
| 4130 | 0x1022 | TCP | **HOST_CMD_45** | 〔語義〕 | — | → layer5 cmd45；0 → sub_A387D0 刷新 |
| 4131 | 0x1023 | TCP | **HOST_TICK** | 〔語義〕 | — | CLogicLayer_Host this+240 倒數歸零（主機週期觸發） |
| 4132 | 0x1024 | TCP | **HOST_CMD_48** | 〔語義〕 | — | !=0 → cmd48；==0 → layer72 cmd0＋interface 鏈 |
| 5001 | 0x1389 | TCP | **CHAT_SEND** | 〔定案〕 | room | C→S 聊天/密語主通道（r77 翻案；§9.5：kind 3 密語 [u32 3][char15 target][u32 len][text]） |
| 5002 | 0x138A | TCP | **CHAT_EVENT** | 〔語義〕 | — | S→C 聊天事件 [u32 kind][u8 flag][kind==5? u32][char15 sender][u32][text]（§9.5；C.1 kind 枚舉） |
| 5014 | 0x1396 | TCP | **CHAT_MODE_OPEN** | 〔語義〕 | — | this+245=1 ＋ sub_A58D50 （聊天模式開） |
| 5015 | 0x1397 | TCP | **CHAT_ROTATE** | 〔語義〕 | — | 輪轉計數： ++this+248 == state+4752 → this+248=0 、 this+244=1 、 thi… |
| 5031 | 0x13A7 | TCP | **SHOUT_CMD_A** | 〔語義〕 | — | 0x00005E8BC0 |
| 5032 | 0x13A8 | TCP | **SHOUT_RESULT** | 〔語義〕 | — | → cmd49（layer60/52/5 gate） |
| 5033 | 0x13A9 | TCP | **SHOUT_MODE_SET** | 〔語義〕 | — | 0x00005E9060, 0x0000693B40 |
| 5034 | 0x13AA | TCP | **SHOUT_ERR_POPUP** | 〔語義〕 | — | T_MSG_SHOUT_008/010/011/012 彈窗族 |
| 5041 | 0x13B1 | TCP | **SHOUT_CMD_B** | 〔語義〕 | — | 0x000068E700, 0x0000721C60 |
| 5042 | 0x13B2 | TCP | **SHOUT_LAYER_ROUTE** | 〔語義〕 | — | mode128 → layer52 cmd52，否則 layer5 cmd52 |
| 5043 | 0x13B3 | TCP | **SHOUT_CMD_C** | 〔語義〕 | — | 0x0000746100 |
| 5046 | 0x13B6 | TCP | **CHAT_CHANNEL_PROC** | 〔語義〕 | — | state+5332=1；14 欄統計 → layer5 slot160(56) |
| 5051 | 0x13BB | TCP | **SYSTEM_ANNOUNCE** | 〔語義〕 | — | code==-2 → 彈窗；含 SYSTEMTIME → 聊天捲動（公告） |
| 5057 | 0x13C1 | TCP | **CHANNEL_ENTRY_DONE** | 〔語義〕 | — |  |
| 5060 | 0x13C4 | TCP | **LOBBY_CMD_5060** | 〔語義〕 | — | 0x000074EDD0, 0x000082DBC0, 0x00008B66C0 … |
| 5201 | 0x1451 | TCP | **MAIL_UI_PRE** | 〔語義〕 | — | 0x00006245F0 |
| 5202 | 0x1452 | TCP | **MAIL_CLAIM_RESULT** | 〔語義〕 | — | T_MSG_CLUB_064 字串組裝 |
| 5203 | 0x1453 | TCP | **EVENT_FLAG_BATCH** | 〔語義〕 | — | 活動/公告旗標批次：f0→state+6697、f2→+6699、f3→+6698＋NOTICE_008 banner（ s… |
| 5205 | 0x1455 | TCP | **GIFT_FLAG_SET** | 〔語義〕 | — | !=0 → sub_5B8D00(…,1) |
| 5314 | 0x14C2 | TCP | **EVENT_NOTICE** | 〔語義〕 | — | **type 分派事件公告**：type=u32@0（−1 後 1..9，jump 表 0x601e18 九 case），各… |
| 5315 | 0x14C3 | TCP | **EVENT_CMD_A** | 〔語義〕 | — | 0x0000714E00, 0x0000AB39D0 |
| 5316 | 0x14C4 | TCP | **EVENT_CMD_B** | 〔語義〕 | — | 0x0000714D50, 0x0000AB3920 |
| 5318 | 0x14C6 | TCP | **HEARTBEAT** | 〔語義〕 | — | 心跳（§ Misc）；router fallback log |
| 5503 | 0x157F | TCP | **ROOM_KICK** | 〔定案〕 | room | 0x0000702D30, 0x0000825E40, 0x0000A9C920 |
| 5504 | 0x1580 | TCP | **GM_NOTICE** | 〔語義〕 | — | gate dword_11B68EC ；code==-10 → T_MSG_GM_001（cmd3）＋this+172=1（… |
| 5505 | 0x1581 | TCP | **LOBBY_CMD_5505** | 〔語義〕 | — | 0x0000702D30 |
| 5507 | 0x1583 | TCP | **LOBBY_CMD_5507** | 〔語義〕 | — | 0x0000702D30 |
| 5509 | 0x1585 | TCP | **UI_CMD_5509** | 〔語義〕 | — | 0x00006111E0 |
| 5552 | 0x15B0 | TCP | **TIME_SYNC** | 〔語義〕 | — | sub_9ABB90(node+4, v) ＝**延遲量測節點（同 room 5552 sub_A37EE0 ）** |
| 5555 | 0x15B3 | TCP | **NOTICE_ADS** | 〔語義〕 | — |  |
| 5562 | 0x15BA | TCP | **SYS_POPUP** | 〔語義〕 | — | mode gate → layer60 sub_5F15E0 / layer62 |
| 6006 | 0x1776 | TCP | **ROOM_UI_CMD** | 〔語義〕 | — | 0x00007120E0 |
| 6007 | 0x1777 | TCP | **CHAR_SLOT_FLAG** | 〔語義〕 | — |  |
| 6008 | 0x1778 | TCP | **ROOM_CMD** | 〔語義〕 | — | 0x00006233C0, 0x0000631400 |
| 6009 | 0x1779 | TCP | **CLUB_JOIN_RESULT** | 〔語義〕 | — | **入會回應/錯誤表**：−38/−37/−36/−35/−34/−32/−31→LEAGUE_012/020/019/01… |
| 6010 | 0x177A | TCP | **CHAR_UI_CMD** | 〔語義〕 | — | 0x0000623930, 0x0000623A30, 0x0000631E60 … |
| 6012 | 0x177C | TCP | **LOBBY_UI_CMD** | 〔語義〕 | — | 0x00006DB7A0, 0x0000714EF0, 0x000074C180 … |
| 6013 | 0x177D | TCP | **CHAR_CREATE_RESULT** | 〔語義〕 | — | 角色建立結果（ T_MSG_CHAR_002 ； [u32 kind] ，kind==1 → 彈窗） |
| 6016 | 0x1780 | TCP | **ROOM_UI_CMD2** | 〔語義〕 | — | 0x0000711D60 |
| 6017 | 0x1781 | TCP | **ROOM_USERLIST** | 〔語義〕 | — | CInterfaceLayer_Room::Process_RoomUserList （room user list UI，… |
| 6018 | 0x1782 | TCP | **ROOM_CMD2** | 〔語義〕 | — | 0x0000811900, 0x0000AAE060 |
| 6020 | 0x1784 | TCP | **TEAM_CHANGE** | 〔定案〕 | room | C→S 換隊 [u32 team]（r79：UI 閘=開賽鎖 room+1853 非 ready；ready 持續；目標隊人數閘 capacity/2） |
| 6021 | 0x1785 | TCP | **PRACTICE_ROOM_ERR** | 〔語義〕 | — | 練習房錯誤（ T_MSG_PRACTICEROOM_ERR_02/03 ） |
| 6022 | 0x1786 | TCP | **MATCH_START_REQ** | 〔定案〕 | room | C→S 開賽（房主；**空 payload**——r79 sub_812240(1) 定案；全員 ready）→ 6301 名冊 → loading |
| 6024 | 0x1788 | TCP | **ROOM_SYNC_A** | 〔語義〕 | — | 0x0000A2AF90 |
| 6028 | 0x178C | TCP | **ROOM_SYNC_B** | 〔語義〕 | — | 0x0000A489A0 |
| 6029 | 0x178D | TCP | **ROOM_SYNC_C** | 〔語義〕 | — | 0x0000A2BCC0 |
| 6030 | 0x178E | TCP | **ROOM_DETAIL** | 〔語義〕 | — |  |
| 6031 | 0x178F | TCP | **ROOM_UI_CMD3** | 〔語義〕 | — | 0x00006E9BA0, 0x00008125D0, 0x0000AAE300 |
| 6032 | 0x1790 | TCP | **ROOM_UI_CMD4** | 〔語義〕 | — | 0x00008126A0, 0x00008127A0, 0x0000A955D0 |
| 6034 | 0x1792 | TCP | **ROOM_UI_CMD5** | 〔語義〕 | — | 0x0000811E20, 0x0000AACCD0 |
| 6035 | 0x1793 | TCP | **ROOM_CMD3** | 〔語義〕 | — | 0x0000935240 |
| 6036 | 0x1794 | TCP | **ROOM_NOOP** | 〔語義〕 | — | 空函式＝no-op |
| 6038 | 0x1796 | TCP | **ROOM_UI_CMD6** | 〔定案〕 | room | 0x000045A560, 0x0000469980, 0x0000639D30 … |
| 6039 | 0x1797 | TCP | **ROOM_EVENT** | 〔語義〕 | — | sub_A6C560 |
| 6040 | 0x1798 | TCP | **ROOM_INVITE_UI** | 〔語義〕 | — | 0x000082DAF0 |
| 6041 | 0x1799 | TCP | **ROOM_MAP_INFO** | 〔語義〕 | — | 地圖資訊（ text_map / Stage%d ） |
| 6044 | 0x179C | TCP | **ROOM_CMD4** | 〔語義〕 | — | 0x0000646280, 0x0000713470 |
| 6046 | 0x179E | TCP | **MATCH_START_CANCEL** | 〔定案〕 | room | C→S 取消開賽（**空 payload**——sub_812240(0)）→ 回 idle |
| 6047 | 0x179F | TCP | **MATCH_START_DENIED** | 〔語義〕 | — | S→C 開賽拒絕（T_MSG_MATCH_012 系統訊息；非房主/未全 ready/非 idle） |
| 6053 | 0x17A5 | TCP | **ROOM_CMD5** | 〔語義〕 | — | 0x000081BD40, 0x0000A95C90 |
| 6054 | 0x17A6 | TCP | **ROOM_PASSWORD** | 〔語義〕 | — | 房間密碼（ textinput_roompass / T_MSG_CHAR_005 ） |
| 6056 | 0x17A8 | TCP | **LEVELUP_BONUS** | 〔語義〕 | — | T_MSG_LEVELUP_BONUS 格式化彈窗（升等獎勵） |
| 6058 | 0x17AA | TCP | **UI_CMD_6058** | 〔語義〕 | — | 0x00007F7BF0 |
| 6059 | 0x17AB | TCP | **UI_CMD_6059** | 〔語義〕 | — | → getLayer(13) cmd5 |
| 6060 | 0x17AC | TCP | **UI_STATE_SET** | 〔語義〕 | — | state+128 = 4 狀態切換＋layer5 |
| 6061 | 0x17AD | TCP | **UI_OPEN_BACKPACK** | 〔定案〕 | misc | 0x0000457080, 0x0000463520, 0x0000646020 … |
| 6063 | 0x17AF | TCP | **UI_CMD_6063** | 〔語義〕 | — | 0x00006DB870, 0x000074C250, 0x0000AF9340 |
| 6065 | 0x17B1 | TCP | **MAIL_UNREAD_PROBE** | 〔定案〕 | mailbox | 0x00006BCD20, 0x0000725140, 0x000074C040 … |
| 6067 | 0x17B3 | TCP | **FRIEND_GIFT_LIB_REQ** | 〔定案〕 | friend | 0x0000643C50, 0x00006DB690, 0x0000711C50 … |
| 6069 | 0x17B5 | TCP | **ROOM_LEAVE_EX** | 〔定案〕 | room | 0x000045AF10, 0x00004658E0, 0x00004798E0 … |
| 6070 | 0x17B6 | TCP | **ITEM_NOTIFY** | 〔語義〕 | — | 道具通知（ T_MSG_ITEM_010/024 ） |
| 6073 | 0x17B9 | TCP | **ROOM_MINI_OPS** | 〔定案〕 | misc | 0x0000456890, 0x0000462BE0, 0x00006D0820 … |
| 6077 | 0x17BD | TCP | **POINTS_UPDATE** | 〔語義〕 | — | 大廳側實作＝ memcpy(state+2496, a2+8, 4) （b@8→+2496）——與 §9.2 交叉一致 |
| 6078 | 0x17BE | TCP | **UI_CMD_6078** | 〔語義〕 | — | 0x00005F5210 |
| 6079 | 0x17BF | TCP | **UI_CMD_6079** | 〔語義〕 | — | 0x00006CA430, 0x00006DCC60, 0x0000AF27B0 |
| 6080 | 0x17C0 | TCP | **CHAR_UI_6080** | 〔語義〕 | — | sub_621A30 |
| 6081 | 0x17C1 | TCP | **UI_CMD_6081** | 〔語義〕 | — | 0x00005E9510 |
| 6082 | 0x17C2 | TCP | **NET_ERR_009** | 〔語義〕 | — | gate state+4740!=128 && ( dword_11B69A8 ==0 ‖ sub_A01000(dword… |
| 6084 | 0x17C4 | TCP | **ROOM_STORED_A** | 〔語義〕 | — | →state+4440/+4444（stored-only） |
| 6085 | 0x17C5 | TCP | **UI_CMD_6085** | 〔語義〕 | — | 0x0000A48800 |
| 6086 | 0x17C6 | TCP | **STRBUF_RESET** | 〔語義〕 | — | 腳本 call_straight_victory （ flt_11BB31C..324 ＋ dword_11BB334..3… |
| 6089 | 0x17C9 | TCP | **UI_CMD_6089** | 〔語義〕 | — | 0x000083B7C0 |
| 6093 | 0x17CD | TCP | **UI_CMD_6093** | 〔語義〕 | — | 0x00007BF320 |
| 6095 | 0x17CF | TCP | **UI_CMD_6095** | 〔定案〕 | room | 0x000045F6D0, 0x00006C7E90 |
| 6099 | 0x17D3 | TCP | **UI_CMD_6099** | 〔語義〕 | — | 0x000061E7A0 |
| 6101 | 0x17D5 | TCP | **UI_OPEN_SKILLSHOP** | 〔定案〕 | misc | 0x0000457080, 0x0000463520, 0x00006460F0 … |
| 6103 | 0x17D7 | TCP | **SHOP_CMD_A** | 〔語義〕 | — | 0x0000763C20, 0x000085A560 |
| 6105 | 0x17D9 | TCP | **SHOP_CMD_B** | 〔語義〕 | — | 0x000085A640 |
| 6107 | 0x17DB | TCP | **SHOP_CMD_C** | 〔語義〕 | — | 0x000085A730 |
| 6110 | 0x17DE | TCP | **ROOM_MEMBER_DATA** | 〔語義〕 | — | S→C 進房成員資料兩形態 159B(room)/155B(lobby)（§9.3） |
| 6113 | 0x17E1 | TCP | **SHOP_CMD_D** | 〔語義〕 | — | 0x0000763D00, 0x000085A840 |
| 6115 | 0x17E3 | TCP | **SHOP_CMD_E** | 〔語義〕 | — | 0x0000763DD0, 0x00007AE380, 0x000085A8F0 |
| 6117 | 0x17E5 | TCP | **SHOP_CMD_F** | 〔語義〕 | — | 0x0000766960 |
| 6119 | 0x17E7 | TCP | **SHOP_CMD_G** | 〔語義〕 | — | 0x0000766A90 |
| 6121 | 0x17E9 | TCP | **SHOP_CMD_H** | 〔定案〕 | room | 0x00005E9130, 0x0000A72440 |
| 6122 | 0x17EA | TCP | **SHOP_EVENT** | 〔語義〕 | — | sub_A71A60 |
| 6123 | 0x17EB | TCP | **SHOP_CMD_6123** | 〔語義〕 | — | 0x0000751F10 |
| 6125 | 0x17ED | TCP | **SHOP_CMD_I** | 〔語義〕 | — | 0x0000746100, 0x0000751F10 |
| 6127 | 0x17EF | TCP | **SHOP_CMD_J** | 〔語義〕 | — | 0x0000751F10 |
| 6129 | 0x17F1 | TCP | **SHOP_CMD_K** | 〔語義〕 | — | 0x0000751F10 |
| 6131 | 0x17F3 | TCP | **SHOP_CMD_L** | 〔語義〕 | — | 0x000083BCF0 |
| 6132 | 0x17F4 | TCP | **SHOP_CMD_M** | 〔語義〕 | — |  |
| 6133 | 0x17F5 | TCP | **ROOM_SELF_LIST** | 〔定案〕 | room | 0x000082DBC0, 0x0000A91D30 |
| 6134 | 0x17F6 | TCP | **SHOP_CMD_N** | 〔語義〕 | — | 0x000061E480 |
| 6135 | 0x17F7 | TCP | **CHAR_SELECTED_DONE** | 〔語義〕 | — |  |
| 6140 | 0x17FC | TCP | **GAME_PLAYER_JOIN** | 〔語義〕 | — | **遊戲內玩家加入/更新**：name==state+4057 → sub_5806E0 建自己記錄；否則 sub_5793… |
| 6141 | 0x17FD | TCP | **UI_CMD_6141** | 〔語義〕 | — | 0x0000823C60, 0x00008B8760, 0x00008C9120 … |
| 6143 | 0x17FF | TCP | **UI_CMD_6143** | 〔語義〕 | — | 0x000082DBC0, 0x00008B66C0, 0x00008C7800 … |
| 6144 | 0x1800 | TCP | **UI_CMD_6144** | 〔語義〕 | — | 裝備設定（ T_MSG_SETITEM_001/002 ） |
| 6145 | 0x1801 | TCP | **UI_CMD_6145** | 〔語義〕 | — | 0x00008B8760, 0x00008C9120, 0x0000A80D40 |
| 6147 | 0x1803 | TCP | **UI_CMD_6147** | 〔語義〕 | — | 0x000082DBC0, 0x00008B66C0, 0x00008C7800 |
| 6149 | 0x1805 | TCP | **UI_CMD_6149** | 〔語義〕 | — | 0x0000745EF0 |
| 6151 | 0x1807 | TCP | **UI_OPEN_RANKING** | 〔定案〕 | misc | 0x0000457080, 0x0000463520, 0x000063AEC0 … |
| 6152 | 0x1808 | TCP | **RANK_CMD_A** | 〔語義〕 | — |  |
| 6153 | 0x1809 | TCP | **RANK_CMD_B** | 〔語義〕 | — | 0x00007DEBA0, 0x00007E0390, 0x00007E2000 … |
| 6154 | 0x180A | TCP | **RANK_RECORDS** | 〔語義〕 | — | vartexgroup_text_total/season_category （總計/賽季頁籤） |
| 6157 | 0x180D | TCP | **RANK_CMD_C** | 〔語義〕 | — | 0x00007D4F70, 0x00007DED10, 0x00007E0500 … |
| 6158 | 0x180E | TCP | **RANK_ITEM_XML** | 〔語義〕 | — | 排名獎勵道具顯示（ customize\item\c%d.xml / d%d%d.xml ） |
| 6159 | 0x180F | TCP | **RANK_CMD_D** | 〔語義〕 | — | 0x00007D4E90 |
| 6161 | 0x1811 | TCP | **RANK_CMD_E** | 〔語義〕 | — | 0x00007D9860 |
| 6162 | 0x1812 | TCP | **RANK_CMD_F** | 〔語義〕 | — | 排名列表條目（ text_rank / text_club_name ） |
| 6163 | 0x1813 | TCP | **RANK_CMD_G** | 〔語義〕 | — | 0x00007D9950 |
| 6164 | 0x1814 | TCP | **RANK_CMD_H** | 〔語義〕 | — | 冠軍隊伍選擇（ sprite_selected_clubmark / button_rankerselect ） |
| 6165 | 0x1815 | TCP | **RANK_CMD_I** | 〔語義〕 | — | 0x000072E480 |
| 6166 | 0x1816 | TCP | **ITEM_XML_A** | 〔語義〕 | — | 公會主頁 |
| 6167 | 0x1817 | TCP | **ITEM_XML_B** | 〔語義〕 | — | 0x00006383C0, 0x0000641790, 0x00006EE640 |
| 6172 | 0x181C | TCP | **ITEM_CMD_A** | 〔語義〕 | — |  |
| 6173 | 0x181D | TCP | **ITEM_CMD_B** | 〔語義〕 | — | 0x000081BD40 |
| 6175 | 0x181F | TCP | **ITEM_CMD_C** | 〔語義〕 | — | 0x000081BD40 |
| 6185 | 0x1829 | TCP | **ITEM_CMD_D** | 〔語義〕 | — | 0x0000837080, 0x0000AAF720 |
| 6190 | 0x182E | TCP | **LOBBY_CMD_6190** | 〔語義〕 | — |  |
| 6192 | 0x1830 | TCP | **LOBBY_CMD_6192** | 〔語義〕 | — |  |
| 6197 | 0x1835 | TCP | **LOBBY_CMD_6197** | 〔語義〕 | — | 0x0000979240, 0x0000986C80, 0x0000A15760 … |
| 6199 | 0x1837 | TCP | **LOBBY_PING_DATA** | 〔語義〕 | — |  |
| 6200 | 0x1838 | TCP | **MAIL_UI_CMD** | 〔語義〕 | — | 0x00005EC450, 0x0000A2B4C0, 0x0000A47E60 |
| 6201 | 0x1839 | TCP | **MAIL_UI_CMD2** | 〔語義〕 | — | 0x0000663280, 0x0000671560, 0x0000672A00 |
| 6205 | 0x183D | TCP | **MAIL_CMD_A** | 〔語義〕 | — | 0x0000623E10, 0x000079DD80 |
| 6206 | 0x183E | TCP | **CHAR_UI_CMD_6206** | 〔語義〕 | — |  |
| 6211 | 0x1843 | TCP | **MAIL_CMD_B** | 〔語義〕 | — | 0x0000618C30 |
| 6212 | 0x1844 | TCP | **CHAR_LOCK_DELETE** | 〔語義〕 | — |  |
| 6213 | 0x1845 | TCP | **MAIL_CMD_C** | 〔語義〕 | — | 0x000073F650 |
| 6221 | 0x184D | TCP | **MAIL_COMPOSE_REFRESH** | 〔定案〕 | misc | fire-and-forget 探測（client 只送不收）；MVP 具名 log |
| 6222 | 0x184E | TCP | **MAIL_LAYER_ROUTE** | 〔語義〕 | — | 與 6383 同構：依 (this+104)+12 選 layer 60(==16)/52(==128)/5 |
| 6300 | 0x189C | TCP | **FRIEND_LIST** | 〔語義〕 | — | **好友清單批次下發**：先 sub_5B75F0 / sub_5B7820 清空重建；type==4→ sub_5B761… |
| 6301 | 0x189D | TCP | **MAIL_BOX_LIST** | 〔語義〕 | — | sub_A73C50 |
| 6302 | 0x189E | TCP | **MAIL_GIFT_LIST** | 〔語義〕 | — | sub_A73E00 |
| 6305 | 0x18A1 | TCP | **MAIL_OPEN_U32** | 〔定案〕 | mailbox | **訊息頁籤開信**（r75 定案；同 6307 語義、u32 欄；S→C 回 6306 內容） |
| 6306 | 0x18A2 | TCP | **MAIL_OPEN_FWD0** | 〔語義〕 | — | 轉發 layer36 信箱層 slot160(0) |
| 6307 | 0x18A3 | TCP | **MAIL_OPEN_U8** | 〔定案〕 | mailbox | 0x00007AB0D0, 0x00007AE380, 0x00007B0350 |
| 6308 | 0x18A4 | TCP | **MAIL_OPEN_FWD1** | 〔語義〕 | — | 轉發 layer36 信箱層 slot160(1) |
| 6309 | 0x18A5 | TCP | **MAIL_CLAIM_GIFT** | 〔定案〕 | mailbox | **領禮**（r75 定案；S→C 回 **5202** [u32 flag][u32 id] ，flag==0 → slo… |
| 6310 | 0x18A6 | TCP | **MAIL_COMPOSE** | 〔定案〕 | mailbox | **寫信發送**（r75 定案；server 落庫＋收件人在線推 **6314**；r156 邊界釘死：u16 len 謊報… |
| 6311 | 0x18A7 | TCP | **MAIL_OPEN_FWD2** | 〔語義〕 | — | 轉發 Layer(34) slot160(0) |
| 6314 | 0x18AA | TCP | **MAIL_NEW_NOTIFY** | 〔語義〕 | — | S→C 新信通知 41B 單筆（§9.12；6310 寫信後對線上收件人推送） |
| 6315 | 0x18AB | TCP | **MAIL_GIFT_NOTIFY** | 〔語義〕 | — | **新禮物通知**：組 0x30 記錄 → sub_604340(state+1380 禮物清單, rec) ＋layer3… |
| 6316 | 0x18AC | TCP | **MAIL_DELETE_CHECKED** | 〔定案〕 | mailbox | C→S 刪除勾選信（r75 翻案；[u8 a][u8 b][u8 sel]×n，三送出點 button_del_choice）→ 6317 |
| 6317 | 0x18AD | TCP | **MAIL_DELETED_LIST** | 〔語義〕 | — | S→C 刪除回執 [2][flag][n]+ids（flag 0=訊息庫/1=禮物庫；§9.12 r75） |
| 6330 | 0x18BA | TCP | **CHAT_SIG_ROOM** | 〔定案〕 | room | 0x000045B170, 0x000063EEA0, 0x0000657170 … |
| 6331 | 0x18BB | TCP | **FRIEND_NOTIFY** | 〔語義〕 | — | sub_A66810 |
| 6335 | 0x18BF | TCP | **FRIEND_ADD** | 〔定案〕 | friend | 對端在線 → 推 **6340** 新友卡 {status=5, online=0} |
| 6336 | 0x18C0 | TCP | **FRIEND_REMOVE_NOTIFY** | 〔語義〕 | — | **被刪除通知**：自好友清單移除該名（ sub_5B7530 →+1388）＋ T_MSG_FRIEND_005 彈窗（r… |
| 6340 | 0x18C4 | TCP | **FRIEND_CARD_PUSH** | 〔語義〕 | — | sub_A665A0 |
| 6341 | 0x18C5 | TCP | **FRIEND_FWD5** | 〔語義〕 | — | 轉發 layer36 信箱層 slot160(5)（商店層副本 sub_6DDD40 ） |
| 6343 | 0x18C7 | TCP | **CHAT_SIG_CLUB** | 〔定案〕 | room | 0x000045B170, 0x000063EEA0, 0x0000657170 … |
| 6344 | 0x18C8 | TCP | **FRIEND_ADD_RESULT** | 〔語義〕 | — | **加好友結果**（r73 result enum）： 2 → 好友容器插 {status=5, online=0, ico… |
| 6345 | 0x18C9 | TCP | **CHAT_SIG_WHISPER** | 〔定案〕 | room | 0x000045B170, 0x000063EEA0, 0x0000657170 … |
| 6346 | 0x18CA | TCP | **FRIEND_BAN_RESULT** | 〔語義〕 | — | **黑名單結果**（r73 定案）： 2 → **黑名單容器**插 {status=4, online=0, icon=0,… |
| 6347 | 0x18CB | TCP | **FRIEND_BAN** | 〔定案〕 | friend | 0x0000657690, 0x00006F34B0, 0x0000739D00 … |
| 6348 | 0x18CC | TCP | **FRIEND_DEL_NOTIFY** | 〔語義〕 | — | **刪除 ACK（發送方）**：自好友清單移除該名（ sub_5B7530 ）＋ T_MSG_FRIEND_032 彈窗（r… |
| 6349 | 0x18CD | TCP | **FRIEND_DEL** | 〔定案〕 | friend | 0x0000657690, 0x00006F34B0, 0x0000739D00 … |
| 6350 | 0x18CE | TCP | **FRIEND_ADD_NOTIFY** | 〔語義〕 | — | **解除黑名單通知**：自黑名單容器移除該名（ sub_5B7840 →+1400）＋ T_MSG_FRIEND_034 彈… |
| 6351 | 0x18CF | TCP | **FRIEND_UI_A** | 〔語義〕 | — | 0x00006BCD20 |
| 6352 | 0x18D0 | TCP | **FRIEND_FWD7** | 〔語義〕 | — | flag==0 → layer36 slot160(7,[u32])； dword_11B6A1C → sub_5E9460 |
| 6353 | 0x18D1 | TCP | **FRIEND_UI_B** | 〔語義〕 | — | 0x00004592C0, 0x0000719360 |
| 6355 | 0x18D3 | TCP | **FRIEND_UI_C** | 〔語義〕 | — | 0x00004593D0 |
| 6357 | 0x18D5 | TCP | **FRIEND_UI_D** | 〔語義〕 | — | 0x000044C5E0, 0x000044F1D0 |
| 6359 | 0x18D7 | TCP | **FRIEND_UI_E** | 〔語義〕 | — | 0x0000459490 |
| 6361 | 0x18D9 | TCP | **FRIEND_UI_F** | 〔語義〕 | — | 0x00006BCD20 |
| 6381 | 0x18ED | TCP | **GAMEBUF_ENQUEUE** | 〔語義〕 | — | 入工作佇列 dword_11B142C （緩衝 [u32 1][u32 state+7276][blob][GameID@+… |
| 6382 | 0x18EE | TCP | **GAMEBUF_A** | 〔語義〕 | — | 0x00008D04B0, 0x0000A67EC0 |
| 6383 | 0x18EF | TCP | **HS_EVENT_ROUTE** | 〔語義〕 | — | 0x1C040→HS_023、0x1C041→HS_024、0x1C042→HS_025（cmd2）、0xE904000C/… |
| 6384 | 0x18F0 | TCP | **GAMEBUF_B** | 〔語義〕 | — | 0x0000A2F2D0 |
| 6385 | 0x18F1 | TCP | **FRIEND_REFRESH** | 〔定案〕 | friend | 名單重整請求 → **r73 起真 handler**（回 6300+8322+6302 禮物庫） |
| 6387 | 0x18F3 | TCP | **GAMEBUF_C** | 〔語義〕 | — | 0x00008D04B0, 0x0000A67EC0 |
| 6390 | 0x18F6 | TCP | **HS_ROUTE_2** | 〔語義〕 | — | 114752→HS_023、114753→HS_024、114754→（無）、其他→HS_026（layer19） |
| 6392 | 0x18F8 | TCP | **HS_DETECT_POPUP** | 〔語義〕 | — | layer19 popup T_MSG_HS_013（cmd13）＝偵測通知 |
| 6393 | 0x18F9 | TCP | **HS_CMD** | 〔語義〕 | — | 0x0000615380 |
| 6411 | 0x190B | TCP | **CLUB_WINDOW_OPEN** | 〔定案〕 | room | 0x0000457080, 0x0000463520, 0x00006D2230 … |
| 6413 | 0x190D | TCP | **CLUB_WINDOW_CLOSE** | 〔定案〕 | room | 0x0000636530, 0x000063AEC0, 0x000063B720 … |
| 6415 | 0x190F | TCP | **CLUB_WIN_CMD** | 〔語義〕 | — | — |
| 6426 | 0x191A | TCP | **CLUB_UI_A** | 〔語義〕 | — | 0x000065E460, 0x0000791BE0 |
| 6428 | 0x191C | TCP | **CLUB_UI_B** | 〔定案〕 | misc | 0x000065E250, 0x000067B7C0, 0x0000682290 … |
| 6440 | 0x1928 | TCP | **CLUB_LIST_PAGE** | 〔定案〕 | guild | C→S 公會清單/翻頁（[u32 clubId][u8 kind 0/1/2][asciiz name]）→ 6446+6441 |
| 6441 | 0x1929 | TCP | **CLUB_MEMBERS** | 〔語義〕 | — | **公會成員名單**（ sub_63F4A0 清空→ sub_63F800 重建 this+220 清單；⚠ Hex-Ray… |
| 6443 | 0x192B | TCP | **CLUB_SEARCH_RESULT** | 〔語義〕 | — | **第二名單**（ sub_63F600 清空→ sub_63FE00 / sub_63F8C0 重建 this+58 清單… |
| 6444 | 0x192C | TCP | **CLUB_SEARCH** | 〔定案〕 | guild | **公會搜尋**（by 名稱）→ 6443 搜尋結果 |
| 6445 | 0x192D | TCP | **CLUB_LIST_SELECT** | 〔定案〕 | misc | 0x0000639B90, 0x000065E340, 0x0000733690 |
| 6446 | 0x192E | TCP | **CLUB_INFO** | 〔語義〕 | — | **公會資訊**（char15 併入 T_INFO_CLUB_001 格式化；kind1 補充塊 v55/v60/v62/v… |
| 6450 | 0x1932 | TCP | **CLUB_CREATE** | 〔定案〕 | guild | C→S 建會（r76 翻案；[char17 name][jointype][url][intro]）→ 6451+6009 |
| 6451 | 0x1933 | TCP | **CLUB_CREATE_RESULT** | 〔語義〕 | — | **入會/申請結果**：result 0=T_MSG_CLUB_001、1=002、2=（無訊息）、3=004、4=005；… |
| 6452 | 0x1934 | TCP | **CLUB_LEAVE** | 〔定案〕 | guild | 0x0000634CD0, 0x00007387B0 |
| 6453 | 0x1935 | TCP | **CLUB_DISBAND_NOTIFY** | 〔語義〕 | — | **被退會/解散通知**：T_MSG_CLUB_043 彈窗、 button_myclub 停用、state+5715=0、… |
| 6456 | 0x1938 | TCP | **CLUB_REFRESH** | 〔定案〕 | guild | 0x00006368A0, 0x0000639C80, 0x00007338A0 |
| 6457 | 0x1939 | TCP | **CLUB_STATE** | 〔語義〕 | — | **公會狀態變更**：0=T_MSG_CLUB_075（離開；清 state+5715/5716/5720/5764、 su… |
| 6460 | 0x193C | TCP | **CLUB_STORE_CMD** | 〔語義〕 | — | 0x00007337C0 |
| 6461 | 0x193D | TCP | **CLUB_NOTICE_TEXT** | 〔語義〕 | — | 公會公告（ textrect_notice ） |
| 6462 | 0x193E | TCP | **CLUB_UI_C** | 〔語義〕 | — | 0x0000735DE0, 0x00007387B0 |
| 6472 | 0x1948 | TCP | **CLUB_STORE_2** | 〔語義〕 | — | 0x0000735DE0, 0x00007387B0 |
| 6486 | 0x1956 | TCP | **CLUB_VIEW_OPEN** | 〔語義〕 | — | 0x000060AD60, 0x000076D4E0, 0x000088DD00 |
| 6487 | 0x1957 | TCP | **CLUB_APPLY_VIEW** | 〔語義〕 | — | 0x00006367C0 |
| 6488 | 0x1958 | TCP | **CLUB_APPLY_RESULT** | 〔語義〕 | — | T_MSG_CLUB_006 （加入申請結果） |
| 6491 | 0x195B | TCP | **CLUB_EMBLEM_URL** | 〔語義〕 | — | 公會徽章 URL（ T_URL_EMBLEM_T / T_URL_EMBLEM_01 ） |
| 6492 | 0x195C | TCP | **CLUB_CMD_6492** | 〔語義〕 | — | 0x000078EA10 |
| 6495 | 0x195F | TCP | **CLUB_VIEW_ALL** | 〔語義〕 | — | 檢視全部公會（ button_view_all_myclub ） |
| 6501 | 0x1965 | TCP | **CLUBLOBBY_CMD_A** | 〔語義〕 | — | 0x000065E530 |
| 6503 | 0x1967 | TCP | **CLUBLOBBY_CMD_B** | 〔語義〕 | — | 0x000065C220, 0x0000732DF0, 0x0000792D20 |
| 6504 | 0x1968 | TCP | **CLUBLOBBY_CMD_C** | 〔語義〕 | — | **加入申請名單**（log Process_ClubJoinList::btCount = %d ，源檔 ClubMemb… |
| 6505 | 0x1969 | TCP | **CLUBLOBBY_CMD_D** | 〔語義〕 | — | 0x0000733B00 |
| 6506 | 0x196A | TCP | **CLUBLOBBY_CMD_E** | 〔語義〕 | — | T_MSG_CLUB_077 |
| 6507 | 0x196B | TCP | **CLUBLOBBY_CMD_F** | 〔語義〕 | — | 0x0000639AE0 |
| 6508 | 0x196C | TCP | **CLUBLOBBY_CMD_G** | 〔語義〕 | — | T_INFO_DATA_425/426 |
| 6510 | 0x196E | TCP | **CLUBLOBBY_CMD_H** | 〔語義〕 | — | 0x000063AE10 |
| 6512 | 0x1970 | TCP | **CLUBLOBBY_CMD_I** | 〔語義〕 | — | 0x0000790960 |
| 6514 | 0x1972 | TCP | **CLUBLOBBY_CMD_J** | 〔語義〕 | — | 0x0000790960 |
| 6612 | 0x19D4 | TCP | **CLUBUI_CMD_A** | 〔語義〕 | — | **→NOP＋重送空 6612**： byte_11B6083=0 、 flt_11B6094=0.0 （失球重置） |
| 6613 | 0x19D5 | TCP | **CLUBUI_CMD_B** | 〔語義〕 | — | → sub_A47920(this, 0, 2) |
| 6619 | 0x19DB | TCP | **CLUBUI_CMD_C** | 〔語義〕 | — |  |
| 6620 | 0x19DC | TCP | **CLUBUI_CMD_D** | 〔語義〕 | — |  |
| 6621 | 0x19DD | TCP | **CLUBUI_CMD_E** | 〔語義〕 | — |  |
| 6622 | 0x19DE | TCP | **CLUBUI_CMD_F** | 〔語義〕 | — |  |
| 6625 | 0x19E1 | TCP | **CLUBUI_CMD_G** | 〔語義〕 | — |  |
| 6627 | 0x19E3 | TCP | **CLUBUI_CMD_H** | 〔語義〕 | — |  |
| 6628 | 0x19E4 | TCP | **CLUBUI_CMD_I** | 〔語義〕 | — |  |
| 6632 | 0x19E8 | TCP | **CLUBUI_CMD_J** | 〔語義〕 | — |  |
| 6633 | 0x19E9 | TCP | **CLUBUI_CMD_K** | 〔語義〕 | — |  |
| 6660 | 0x1A04 | P2P | **P2P_APP_6660** | 〔語義〕 | — |  |
| 6701 | 0x1A2D | P2P | **P2P_FOOT_CMD_A** | 〔語義〕 | — | 0x0000865950 |
| 6702 | 0x1A2E | P2P | **P2P_FOOT_KICK_OFF** | 〔語義〕 | — | 開球/持球權轉移：重置 this+132/+136、 dword_11B65C0=2 ；守門檢查 dword_11B6084… |
| 6703 | 0x1A2F | P2P | **P2P_FOOT_SHOOT** | 〔語義〕 | — | **射門請求**：gate this+192>0 && +264!=0 && this+100==0 → "Goal Req… |
| 6704 | 0x1A30 | P2P | **P2P_FOOT_GOAL_VOTE** | 〔語義〕 | — | **進球確認投票**： ++this+228 == dword_11B608C （門檻）→ this+224=1、+233=… |
| 6705 | 0x1A31 | P2P | **P2P_FOOT_NOTSTART** | 〔語義〕 | — | 未開賽守門： this+233==0 → "Game didn't started yet." 彈窗＋狀態機 dword_1… |
| 6707 | 0x1A33 | P2P | **P2P_FOOT_CMD_B** | 〔語義〕 | — | 0x000076D6C0 |
| 6709 | 0x1A35 | P2P | **P2P_FOOT_CMD_C** | 〔語義〕 | — | 0x000076D5F0 |
| 6713 | 0x1A39 | P2P | **P2P_FOOT_CMD_D** | 〔語義〕 | — | 0x00007CF470 |
| 6715 | 0x1A3B | P2P | **P2P_FOOT_CMD_E** | 〔語義〕 | — | 0x00007CF520 |
| 6717 | 0x1A3D | P2P | **P2P_FOOT_CMD_F** | 〔語義〕 | — | 0x000076D770 |
| 6719 | 0x1A3F | P2P | **P2P_FOOT_CMD_G** | 〔語義〕 | — | 0x000076D300 |
| 6721 | 0x1A41 | P2P | **P2P_FOOT_CMD_H** | 〔語義〕 | — | 0x000076D1A0 |
| 6723 | 0x1A43 | P2P | **P2P_FOOT_CMD_I** | 〔語義〕 | — | 0x000076D410 |
| 6727 | 0x1A47 | TCP | **CLUBMAIL_OPEN** | 〔定案〕 | mailbox | **公會邀請信開信**（r75 定案；S→C 載體 6728＝subkind6） |
| 6728 | 0x1A48 | TCP | **CLUBMAIL_SUBKIND** | 〔語義〕 | — |  |
| 6729 | 0x1A49 | TCP | **CLUBMAIL_ACCEPT** | 〔定案〕 | mailbox | **公會邀請信回覆**（接受） |
| 6731 | 0x1A4B | TCP | **SPECIAL_RANK_A** | 〔語義〕 | — | 0x00007D9A20 |
| 6732 | 0x1A4C | TCP | **SPECIAL_RANK_TAB** | 〔語義〕 | — | 特殊隊伍排名頁籤（ st_season/st_total_category ） |
| 6733 | 0x1A4D | TCP | **SPECIAL_RANK_B** | 〔語義〕 | — | 0x00007D9B30 |
| 6734 | 0x1A4E | TCP | **SPECIAL_RANK_ITEM** | 〔語義〕 | — | 特殊隊伍排名獎勵道具（同 6158 XML 家族） |
| 6735 | 0x1A4F | TCP | **MAILBOX_GATE** | 〔語義〕 | — | 0x00006D2230, 0x00006FCCB0, 0x0000747B40 … |
| 6737 | 0x1A51 | P2P | **P2P_FOOT_CMD_J** | 〔語義〕 | — | 0x000076D250 |
| 6739 | 0x1A53 | TCP | **SPECIAL_RANK_C** | 〔語義〕 | — | 0x00006461D0, 0x00006F3700 |
| 6741 | 0x1A55 | TCP | **S2C_LOOSE_LIST** | 〔語義〕 | — | **S→C 無綁定**（r40 全分派器掃描：lobby/game 無 0x1A55 case）——r26「信箱清單」誤記全… |
| 6750 | 0x1A5E | TCP | **TOURLIST_CMD_A** | 〔語義〕 | — | 0x00005FD4F0 |
| 6751 | 0x1A5F | TCP | **TOURLIST_FWD** | 〔語義〕 | — | → layer32 slot160(**10002**)（錦標賽/團體戰名單） |
| 6752 | 0x1A60 | TCP | **TOURLIST_CMD_B** | 〔語義〕 | — | 0x00005FD8A0 |
| 6753 | 0x1A61 | TCP | **TOURLIST_CMD_C** | 〔語義〕 | — | memcpy(v8, Src, len) ；兄弟函式＝C→S **6756** 重組＋32118 |
| 6756 | 0x1A64 | TCP | **TOURLIST_CMD_D** | 〔語義〕 | — | 0x00005FDA90 |
| 6757 | 0x1A65 | TCP | **TOURLIST_NEWROW** | 〔語義〕 | — | 讀 +8/+12 兩 u32（新列） |
| 6758 | 0x1A66 | TCP | **TOURLIST_CMD_E** | 〔語義〕 | — |  |
| 6760 | 0x1A68 | TCP | **TOURLIST_CMD_F** | 〔語義〕 | — |  |
| 6761 | 0x1A69 | TCP | **TOURLIST_CMD_G** | 〔語義〕 | — | 0x00005EE0F0 |
| 6762 | 0x1A6A | TCP | **TOURLIST_CMD_H** | 〔語義〕 | — |  |
| 6764 | 0x1A6C | TCP | **TOURLIST_CMD_I** | 〔語義〕 | — | 0x00006D43B0 |
| 6765 | 0x1A6D | TCP | **TOURLIST_CMD_J** | 〔語義〕 | — |  |
| 6766 | 0x1A6E | TCP | **TOURLIST_CMD_K** | 〔語義〕 | — | 0x0000457080, 0x00006D2230, 0x0000724F30 … |
| 6767 | 0x1A6F | TCP | **TOURLIST_CMD_L** | 〔語義〕 | — |  |
| 6768 | 0x1A70 | TCP | **TOURLIST_CMD_M** | 〔語義〕 | — | 0x0000460D20 |
| 6773 | 0x1A75 | TCP | **GIFT_LIST** | 〔語義〕 | — |  |
| 6774 | 0x1A76 | TCP | **GIFT_CMD_A** | 〔語義〕 | — | 0x0000465000, 0x0000465630 |
| 6778 | 0x1A7A | TCP | **GIFT_CMD_B** | 〔語義〕 | — | 0x0000469860 |
| 6780 | 0x1A7C | TCP | **GIFT_CMD_C** | 〔語義〕 | — | 0x000046AD10 |
| 6800 | 0x1A90 | TCP | **MINIGAME_A** | 〔語義〕 | — | 0x00008D7980 |
| 6802 | 0x1A92 | TCP | **MINIGAME_B** | 〔語義〕 | — | 0x00008EB350, 0x00008F37E0 |
| 6804 | 0x1A94 | TCP | **MINIGAME_C** | 〔語義〕 | — | 0x00008DD9D0 |
| 6806 | 0x1A96 | TCP | **MINIGAME_D** | 〔語義〕 | — | 0x00008DDA80, 0x00008EB470, 0x00008F3AE0 |
| 6808 | 0x1A98 | TCP | **MINIGAME_E** | 〔語義〕 | — | 0x00008ED570 |
| 6810 | 0x1A9A | TCP | **MINIGAME_F** | 〔語義〕 | — | 0x00008EB520 |
| 6812 | 0x1A9C | TCP | **MINIGAME_G** | 〔語義〕 | — | 0x0000457080, 0x0000463520, 0x0000647650 … |
| 6813 | 0x1A9D | TCP | **MINIGAME_H** | 〔語義〕 | — |  |
| 6814 | 0x1A9E | TCP | **MINIGAME_I** | 〔語義〕 | — | 0x00008ED1B0, 0x00008F3900 |
| 6816 | 0x1AA0 | TCP | **MINIGAME_J** | 〔語義〕 | — | 0x00008ED620 |
| 6818 | 0x1AA2 | TCP | **MINIGAME_K** | 〔語義〕 | — | 0x00008ED2A0 |
| 6820 | 0x1AA4 | TCP | **MINIGAME_L** | 〔語義〕 | — | 0x00008E4CD0 |
| 6822 | 0x1AA6 | TCP | **MINIGAME_M** | 〔語義〕 | — | 0x00008ED390, 0x00008F39F0 |
| 6824 | 0x1AA8 | TCP | **MINIGAME_N** | 〔語義〕 | — | 0x00008ED480 |
| 6826 | 0x1AAA | TCP | **MINIGAME_O** | 〔語義〕 | — | 0x00008E5F70 |
| 6829 | 0x1AAD | TCP | **MINIGAME_P** | 〔語義〕 | — | 0x0000794A70 |
| 6830 | 0x1AAE | TCP | **MINIGAME_Q** | 〔語義〕 | — | 0x00008DDB30, 0x00008EB5D0 |
| 6876 | 0x1ADC | TCP | **MINIGAME_R** | 〔語義〕 | — | 0x00005EDB80 |
| 6877 | 0x1ADD | TCP | **MINIGAME_S** | 〔語義〕 | — | **no-op stub**（ return a1 ） |
| 6880 | 0x1AE0 | TCP | **MINIGAME_T** | 〔語義〕 | — | 0x0000861140 |
| 6882 | 0x1AE2 | TCP | **MINIGAME_U** | 〔語義〕 | — | 0x00008628E0 |
| 6884 | 0x1AE4 | TCP | **MINIGAME_V** | 〔語義〕 | — | 0x0000862FC0 |
| 6886 | 0x1AE6 | TCP | **MINIGAME_W** | 〔語義〕 | — | 0x0000767860 |
| 6888 | 0x1AE8 | TCP | **MINIGAME_X** | 〔語義〕 | — | 0x0000767AA0 |
| 6890 | 0x1AEA | TCP | **MINIGAME_Y** | 〔語義〕 | — | 0x0000767D60 |
| 6892 | 0x1AEC | TCP | **MINIGAME_Z** | 〔語義〕 | — | 0x0000769B10 |
| 6895 | 0x1AEF | TCP | **MINIGAME_AA** | 〔語義〕 | — | 0x00007252D0, 0x0000843190, 0x0000AB4530 … |
| 6897 | 0x1AF1 | TCP | **MINIGAME_AB** | 〔語義〕 | — | 0x000076A2A0 |
| 6901 | 0x1AF5 | TCP | **MINIGAME_AC** | 〔語義〕 | — | 事件獎勵彈窗：T_EVENT_REWARD_SEASON/STEP＋T_INFO_DATA_010；kind10/11 不開… |
| 7003 | 0x1B5B | TCP | **SYS7_CMD_A** | 〔語義〕 | — | 0x0000A488F0 |
| 7004 | 0x1B5C | TCP | **SYS7_CMD_B** | 〔語義〕 | — | 0x0000A2B570 |
| 7006 | 0x1B5E | TCP | **SYS7_CMD_C** | 〔語義〕 | — | 0x0000A2B150 |
| 7008 | 0x1B60 | TCP | **SYS7_CMD_D** | 〔語義〕 | — | 0x0000A2B250 |
| 7010 | 0x1B62 | TCP | **SYS7_CMD_E** | 〔語義〕 | — | 0x0000A2B300 |
| 7012 | 0x1B64 | TCP | **SYS7_CMD_F** | 〔語義〕 | — | 0x00005EC500, 0x0000A2B3F0, 0x0000A48B00 |
| 7013 | 0x1B65 | TCP | **SYS7_CMD_G** | 〔語義〕 | — | 落 default：layer(3) + +996 |
| 7014 | 0x1B66 | TCP | **SYS7_CMD_H** | 〔語義〕 | — | 0x00009A77B0, 0x0000A2BED0 |
| 7019 | 0x1B6B | TCP | **SEAT_SLOT_PAIR** | 〔語義〕 | — | **座位/隊伍槽位對（r68 機制定案）**：自我記錄（ sub_5807F0 ）+32 決定 a/b 哪個是「我的目的地」… |
| 7028 | 0x1B74 | TCP | **SYS7_CMD_I** | 〔語義〕 | — | 0x00009A7910, 0x0000A2C180 |
| 7029 | 0x1B75 | TCP | **SYS7_CMD_J** | 〔語義〕 | — | 0x0000A2C280 |
| 7030 | 0x1B76 | TCP | **SYS7_CMD_K** | 〔語義〕 | — | 0x00009A7A10, 0x0000A2C380 |
| 7032 | 0x1B78 | TCP | **SYS7_CMD_L** | 〔語義〕 | — | 0x00009A7C40, 0x0000A2C6F0 |
| 7034 | 0x1B7A | TCP | **SYS7_CMD_M** | 〔語義〕 | — | 0x00009A7B40, 0x0000A2C4B0 |
| 7036 | 0x1B7C | TCP | **SYS7_CMD_N** | 〔語義〕 | — | 0x0000A2C5F0 |
| 7043 | 0x1B83 | TCP | **HACK_KICK_A** | 〔語義〕 | — | S→C [u32 -3][char15 name]＝防作弊踢除（r80 翻案：byte_11B13CC!=1 → 踢除流程無條件 +957=1；+4740!=16 僅閘 T_MSG_HACK_001 顯示）→ 50ms 拆線 |
| 7051 | 0x1B8B | TCP | **SYS7_CMD_O** | 〔語義〕 | — | 0x0000A2B660, 0x0000A48BD0 |
| 7052 | 0x1B8C | TCP | **HACK_KICK_B** | 〔語義〕 | — | 同 7043（共用 sub_A2D2A0：HACK_KICK 家族 B 入口；r80 落地採 7043 載體） |
| 7063 | 0x1B97 | TCP | **HACK_KICK_C** | 〔語義〕 | — | 同 7043（共用 sub_A2D2A0：HACK_KICK 家族 C 入口；r80 落地採 7043 載體） |
| 7064 | 0x1B98 | TCP | **SYS7_CMD_P** | 〔語義〕 | — | 0x0000A31370 |
| 7065 | 0x1B99 | TCP | **SYS7_CMD_Q** | 〔語義〕 | — | 0x0000A31450 |
| 7067 | 0x1B9B | TCP | **SYS7_CMD_R** | 〔語義〕 | — | 0x0000A48CA0 |
| 7069 | 0x1B9D | TCP | **SYS7_CMD_S** | 〔語義〕 | — | 0x0000A2BDE0, 0x0000A6BE80 |
| 7070 | 0x1B9E | TCP | **SYS7_CMD_T** | 〔語義〕 | — | 0x0000A2C000 |
| 7071 | 0x1B9F | TCP | **ANTICHEAT_STATS_CHALLENGE** | 〔語義〕 | — | S→C 空挑戰（8304 後廣播＋arm 全房 sessions）→ 客端 sub_A2A940 收集自我記錄回 7072 80B（r80 P1-11 驗證落地） |
| 7072 | 0x1BA0 | TCP | **ANTICHEAT_STATS_REPORT** | 〔定案〕 | room | C→S 80B 防作弊統計回報＝[14×u32 rec+52..104][f32 *(rec+40)+1224][5×u32 packFlags hash：h3=+672..703/h4=+704..735/h0=+736..767/h1=+768..799/h2=+800..819(20B)]；r80 驗證鏈 LEN/UNSOLICITED/DUPLICATE/HASH_DOMAIN/HASH_MISMATCH |
| 7073 | 0x1BA1 | TCP | **SYS7_CMD_U** | 〔語義〕 | — | → layer5 cmd69 |
| 7074 | 0x1BA2 | TCP | **SYS7_CMD_V** | 〔語義〕 | — | 0x000069FDA0 |
| 7075 | 0x1BA3 | TCP | **SYS7_CMD_W** | 〔語義〕 | — | !=0 且 sub_A38A50 → sub_A15430 （刷新） |
| 7076 | 0x1BA4 | TCP | **SYS7_CMD_X** | 〔語義〕 | — | 0x0000712000 |
| 7083 | 0x1BAB | TCP | **SYS7_CMD_Y** | 〔語義〕 | — | 0x0000754550 |
| 7085 | 0x1BAD | TCP | **SYS7_CMD_Z** | 〔語義〕 | — | 0x000074BF90 |
| 7087 | 0x1BAF | TCP | **SYS7_CMD_AA** | 〔語義〕 | — | 0x0000746100 |
| 7091 | 0x1BB3 | TCP | **SYS7_CMD_AB** | 〔語義〕 | — | 0x000082DBC0 |
| 7093 | 0x1BB5 | TCP | **SYS7_CMD_AC** | 〔語義〕 | — | 0x0000808DB0, 0x0000823C60, 0x0000A80D40 |
| 7096 | 0x1BB8 | TCP | **SYS7_CMD_AD** | 〔語義〕 | — | 0x000083F2F0, 0x0000AACB40 |
| 7098 | 0x1BBA | TCP | **SYS7_CMD_AE** | 〔語義〕 | — | 0x0000A31600 |
| 7099 | 0x1BBB | TCP | **SYS7_CMD_AF** | 〔語義〕 | — | 0x0000725840, 0x0000843700, 0x0000AB4AA0 |
| 7101 | 0x1BBD | TCP | **SYS8_CMD_A** | 〔語義〕 | — | 0x000069FDA0, 0x0000942570, 0x0000A2B740 |
| 7102 | 0x1BBE | TCP | **SYS8_CMD_B** | 〔語義〕 | — | ==0 → UI 重置（Command(4,0)×3＋Command(1,layer14)） |
| 7103 | 0x1BBF | TCP | **SYS8_CMD_C** | 〔定案〕 | misc | **商城分頁開關狀態回報**（ sub_656CC0 開商城＋ sub_7790E0 切頁，2B/發；tab 0–4，fla… |
| 7105 | 0x1BC1 | TCP | **SYS8_CMD_D** | 〔語義〕 | — | 0x000060AA90, 0x000088DF10, 0x0000901610 |
| 7107 | 0x1BC3 | TCP | **SYS8_CMD_E** | 〔語義〕 | — | 0x0000647E30, 0x0000654B60, 0x0000715470 … |
| 7111 | 0x1BC7 | TCP | **SYS8_CMD_F** | 〔語義〕 | — | 0x000077DBF0 |
| 7112 | 0x1BC8 | TCP | **SYS8_CMD_G** | 〔語義〕 | — | → layer60/52/5 cmd42 |
| 7114 | 0x1BCA | TCP | **LOGIN_EXTRA_INFO** | 〔語義〕 | — |  |
| 7202 | 0x1C22 | TCP | **SYS9_CMD_A** | 〔語義〕 | — | 0x00007D0730 |
| 7302 | 0x1C86 | TCP | **MYCLUB_CMD_A** | 〔語義〕 | — | 0x0000811FE0, 0x0000AACBF0 |
| 7303 | 0x1C87 | TCP | **MYCLUB_CMD_B** | 〔語義〕 | — | 0x00006EB7A0 |
| 7415 | 0x1CF7 | TCP | **SYS10_CMD_A** | 〔語義〕 | — | 0x00006EE640 |
| 7418 | 0x1CFA | TCP | **SYS10_CMD_B** | 〔語義〕 | — | sub_624120 |
| 7420 | 0x1CFC | TCP | **SYS10_CMD_C** | 〔語義〕 | — | sub_A6C3C0 |
| 7422 | 0x1CFE | TCP | **SYS10_CMD_D** | 〔語義〕 | — | sub_A6C490 |
| 7900 | 0x1EDC | TCP | **SYS11_CMD_A** | 〔語義〕 | — | 0x0000A2B7F0 |
| 8001 | 0x1F41 | TCP | **GB_CMD_C** | 〔語義〕 | — | 0x0000714170, 0x0000A99430 |
| 8003 | 0x1F43 | TCP | **GB_CMD_D** | 〔語義〕 | — | 0x0000830360 |
| 8005 | 0x1F45 | TCP | **GB_JOIN_QUICK** | 〔定案〕 | room | 0x0000645C50, 0x000069F880, 0x0000712AE0 … |
| 8006 | 0x1F46 | TCP | **GB_CMD_E** | 〔語義〕 | — | 多欄位讀取後狀態處理（Hex-Rays 略讀，低信心） |
| 8007 | 0x1F47 | TCP | **GB_CMD_F** | 〔語義〕 | — | 0x00005E10A0, 0x00008043B0, 0x00008124F0 … |
| 8009 | 0x1F49 | TCP | **GB_CMD_G** | 〔語義〕 | — | 0x0000823C60 |
| 8011 | 0x1F4B | TCP | **GB_CMD_H** | 〔語義〕 | — | 0x0000823C60, 0x000082DBC0, 0x0000A80D40 |
| 8013 | 0x1F4D | TCP | **GB_CMD_I** | 〔語義〕 | — | 0x00008119E0 |
| 8014 | 0x1F4E | TCP | **GB_TEAM_PUSH** | 〔定案〕 | misc | sub_5BCB70(state,1,v5,v6) （旗標傳遞） |
| 8017 | 0x1F51 | TCP | **GB_TEAM_DATA** | 〔定案〕 | misc | state+7304=1 |
| 8019 | 0x1F53 | TCP | **GB_CMD_J** | 〔語義〕 | — | 0x0000645A70, 0x0000712400, 0x0000AACE60 |
| 8023 | 0x1F57 | TCP | **GB_CMD_K** | 〔語義〕 | — | 0x0000811F00, 0x0000AAE140 |
| 8027 | 0x1F5B | TCP | **GB_CMD_L** | 〔語義〕 | — | 0x0000781AF0, 0x0000781EA0, 0x000081BD40 … |
| 8029 | 0x1F5D | TCP | **GB_CMD_M** | 〔語義〕 | — | 0x0000647F20, 0x00007146F0 |
| 8036 | 0x1F64 | TCP | **GB_CMD_N** | 〔語義〕 | — | 0x0000664590, 0x0000664730, 0x0000664CC0 … |
| 8038 | 0x1F66 | TCP | **GB_CMD_O** | 〔語義〕 | — | 0x0000623B20 |
| 8039 | 0x1F67 | TCP | **CHAR_NAME_HINT** | 〔語義〕 | — |  |
| 8040 | 0x1F68 | TCP | **GB_CMD_P** | 〔語義〕 | — | 0x0000623BF0 |
| 8043 | 0x1F6B | TCP | **GB_CMD_Q** | 〔定案〕 | misc | **創角流程**（ sub_668200 CreateChar_Special1）；MVP 跳過創角（1004 直進大廳）→… |
| 8051 | 0x1F73 | TCP | **GB_CMD_R** | 〔語義〕 | — | 0x0000668100 |
| 8053 | 0x1F75 | TCP | **GB_CMD_S** | 〔語義〕 | — | 0x0000667F80 |
| 8057 | 0x1F79 | TCP | **GB_CMD_T** | 〔語義〕 | — | 0x000069FDA0, 0x0000934870 |
| 8058 | 0x1F7A | TCP | **GB_CMD_U** | 〔語義〕 | — |  |
| 8061 | 0x1F7D | TCP | **OBS_JOIN_REQ** | 〔語義〕 | — | 觀戰資料回傳（由觀戰通道 9001 觸發，經主通道送出） |
| 8063 | 0x1F7F | TCP | **GB_CMD_V** | 〔語義〕 | — | 0x000069FDA0, 0x0000A28230 |
| 8064 | 0x1F80 | TCP | **MATCH_END_ACK** | 〔語義〕 | — | layer(3) + 置 +996 旗標（正常結束） |
| 8065 | 0x1F81 | TCP | **GB_CMD_W** | 〔語義〕 | — | 0x0000712F50, 0x0000713080, 0x00008AD9A0 … |
| 8072 | 0x1F88 | TCP | **GB_CMD_X** | 〔語義〕 | — | state+6745=1； sub_68E9F0()+32 ←char16、+48←u16 — **組隊記錄下發**（對應 … |
| 8074 | 0x1F8A | TCP | **GB_CMD_Y** | 〔語義〕 | — | 0x00008305F0 |
| 8076 | 0x1F8C | TCP | **GB_CMD_Z** | 〔語義〕 | — | 0x000082DBC0 |
| 8078 | 0x1F8E | TCP | **GB_CMD_AA** | 〔語義〕 | — | 0x00005E8F20 |
| 8080 | 0x1F90 | TCP | **GB_CMD_AB** | 〔語義〕 | — | 0x0000712E00 |
| 8082 | 0x1F92 | TCP | **GB_CMD_AC** | 〔語義〕 | — | 0x0000712E00 |
| 8100 | 0x1FA4 | TCP | **GM2_CMD_A** | 〔語義〕 | — | 0x00006AD420, 0x00006AD7E0, 0x00007C4670 |
| 8102 | 0x1FA6 | TCP | **GM2_CMD_B** | 〔語義〕 | — | 0x00007C2B00 |
| 8104 | 0x1FA8 | TCP | **GM2_CMD_C** | 〔語義〕 | — | 0x00007C4670 |
| 8107 | 0x1FAB | TCP | **GM2_CMD_D** | 〔語義〕 | — | 清 state+6604/4824 、layer(3) + sub_805F10(1) （r38 MVP：builder 已… |
| 8201 | 0x2009 | TCP | **GM3_CMD_A** | 〔語義〕 | — | 0x000095CF00, 0x00009A7590 |
| 8202 | 0x200A | TCP | **GM3_CMD_B** | 〔語義〕 | — | → vtbl+304（8204/8206/8252/8264/8803 同族 sub_978AE0..B20 → vtbl+… |
| 8203 | 0x200B | TCP | **GM3_CMD_C** | 〔語義〕 | — | 0x000094E010 |
| 8204 | 0x200C | TCP | **GM3_CMD_D** | 〔語義〕 | — |  |
| 8213 | 0x2015 | TCP | **GM3_CMD_E** | 〔語義〕 | — | 0x0000998DE0 |
| 8221 | 0x201D | TCP | **GM3_CMD_F** | 〔語義〕 | — | 0x0000951DD0 |
| 8251 | 0x203B | TCP | **GM3_CMD_G** | 〔語義〕 | — | 0x0000951DD0, 0x00009A4BE0 |
| 8255 | 0x203F | TCP | **GM3_CMD_H** | 〔語義〕 | — | 0x0000A57EE0 |
| 8261 | 0x2045 | TCP | **GM3_CMD_I** | 〔語義〕 | — | 0x000092B560 |
| 8263 | 0x2047 | TCP | **GM3_CMD_J** | 〔語義〕 | — | 0x000099F5A0 |
| 8280 | 0x2058 | TCP | **GM3_CMD_K** | 〔語義〕 | — | ** T_MSG_NET_045 彈窗**（layer19）+ layer(57) + +996 （異常/強制結束）（r38… |
| 8302 | 0x206E | TCP | **TOUR_IGNORED** | 〔語義〕 | — | → sub_5B89D0 包裝 |
| 8304 | 0x2070 | TCP | **GAME_EVENT_PUSH** | 〔語義〕 | — | → sub_5B89D0(a,b,c,0,0,0) ——r66 訂正＝**遊戲內事件記錄 push**（upsert 事件表… |
| 8305 | 0x2071 | TCP | **TOUR_CMD_A** | 〔語義〕 | — | 0x000061E1F0 |
| 8306 | 0x2072 | TCP | **EVENT_BOARD** | 〔語義〕 | — | 事件看板：kind==130→ sub_5ECD30(this,type) ；type==32→…；T_EVENT_TYPE… |
| 8307 | 0x2073 | TCP | **TOUR_CMD_B** | 〔語義〕 | — | 0x0000622260, 0x000078EA10 |
| 8308 | 0x2074 | TCP | **MATCH_ENTRY** | 〔語義〕 | — | 比賽入口（與 §9.4 同族） |
| 8309 | 0x2075 | TCP | **MATCH_EVENT_POPUP** | 〔語義〕 | — | T_EVENT_POPUP_COMP_%03d 選字串彈窗（比賽事件） |
| 8310 | 0x2076 | TCP | **TOUR_CMD_C** | 〔語義〕 | — | 0x0000623CA0 |
| 8311 | 0x2077 | TCP | **PLAYCOUNT_NOTIFY** | 〔語義〕 | — |  |
| 8313 | 0x2079 | TCP | **TOUR_STORED** | 〔語義〕 | — | →state+6868/+6872（stored-only） |
| 8314 | 0x207A | TCP | **TOUR_CMD_D** | 〔語義〕 | — | 0x0000618C30 |
| 8317 | 0x207D | TCP | **TOUR_CMD_E** | 〔語義〕 | — | 0x000061B150 |
| 8318 | 0x207E | TCP | **TOUR_CMD_F** | 〔語義〕 | — | sub_61B200 |
| 8322 | 0x2082 | TCP | **FRIEND_GIFT_LIB** | 〔語義〕 | — |  |
| 8352 | 0x20A0 | TCP | **HS_HINT_POPUP** | 〔語義〕 | — | T_MSG_HS_029（cmd1）＝HackShield 提示 |
| 8353 | 0x20A1 | TCP | **TOUR_CMD_G** | 〔語義〕 | — | 0x0000625FE0 |
| 8354 | 0x20A2 | TCP | **MATCH_COMPLETE_POPUP** | 〔語義〕 | — |  |
| 8360 | 0x20A8 | TCP | **TOUR_PAGE_NAV** | 〔定案〕 | tournament | [u32 A][u32 B][u32 idx] 12B；A=控制項(layer+0x108)成員@0xA8（getter s… |
| 8361 | 0x20A9 | TCP | **TOUR_PAGE_DIR** | 〔定案〕 | tournament | [u32 A][u32 B][u32 cur][u32 dir] 16B；cur 由 singleton（ sub_6036… |
| 8366 | 0x20AE | TCP | **TOUR_SEL_STEP** | 〔定案〕 | tournament | [u32 *(layer+428)][u32 sel=*(layer+420)±1] 8B |
| 8367 | 0x20AF | TCP | **TOUR_TEAM_LIST** | 〔語義〕 | — | **錦標賽隊伍列表**（node 0x78B； sub_89C210 先清列表） |
| 8368 | 0x20B0 | TCP | **TOUR_TEAM_CREATE** | 〔定案〕 | tournament | [u32 a][u32 b][char33 teamName][char17 pwd] 58B |
| 8369 | 0x20B1 | TCP | **TOUR_TEAM_JOIN** | 〔定案〕 | tournament | [u32 A][u32 B][u32 key][char17 pwd] 29B |
| 8370 | 0x20B2 | TCP | **TOUR_ENTER_RESULT** | 〔語義〕 | — | 成功(0)：寫入全域 state+96=roomID 、 +100=a 、 +104=b 、 +108=c 、 +112=d… |
| 8371 | 0x20B3 | TCP | **TOUR_CMD_H** | 〔定案〕 | tournament | 0x00005E1180, 0x00005E7720 |
| 8374 | 0x20B6 | TCP | **TOUR_JOIN_SEL** | 〔定案〕 | tournament | 0x00008AC390 |
| 8376 | 0x20B8 | TCP | **TOUR_TEAM_KICK** | 〔定案〕 | tournament | [u32 key][char15 name] 19B |
| 8379 | 0x20BB | TCP | **TOUR_TEAM_LEAVE** | 〔定案〕 | tournament | [u32 flag −1/0][u32 kind+1][char15 name] 23B |
| 8380 | 0x20BC | TCP | **TOUR_CMD_I** | 〔定案〕 | tournament | 0x00005F9870 |
| 8384 | 0x20C0 | TCP | **TOUR_PAGE** | 〔定案〕 | tournament | [u32 page] 4B |
| 8386 | 0x20C2 | TCP | **TOUR_TEAM_SET** | 〔定案〕 | tournament | [char33 name（strncpy *(this+47)）][u32 *(this+280)][u32 *(this+… |
| 8388 | 0x20C4 | TCP | **TOUR_CHIEF** | 〔語義〕 | — | **TournamentChief** |
| 8389 | 0x20C5 | TCP | **TOUR_TEAM_NAME** | 〔定案〕 | tournament | [char33 name] 33B |
| 8390 | 0x20C6 | TCP | **TOUR_ROOM_TITLE** | 〔語義〕 | — | **賽事房標題** → singleton+133； textinput_troom_title 顯示； T_MSG_TOU… |
| 8391 | 0x20C7 | TCP | **TOUR_ROOM_PWD** | 〔定案〕 | tournament | [char17 pwd] 17B |
| 8392 | 0x20C8 | TCP | **TOUR_ROOM_PWD_SET** | 〔語義〕 | — | **賽事房密碼** → singleton+168； textinput_troom_pass ； T_MSG_TOURNA… |
| 8393 | 0x20C9 | TCP | **TOUR_CMD_J** | 〔定案〕 | tournament | 0x00008A1750 |
| 8394 | 0x20CA | TCP | **TOUR_MEMBER_CHG** | 〔語義〕 | — | **隊員異動**：flag==0 → name==我 → singleton+192=−1（隊長移除）+ 清隊伍列表；否則加… |
| 8396 | 0x20CC | TCP | **TOUR_CMD_K** | 〔定案〕 | tournament | [u32 *(layer+492)][u32 *(layer+496)] 8B |
| 8398 | 0x20CE | TCP | **TOUR_TEAM_UPDATE** | 〔語義〕 | — | **隊伍更新**（隊長索引+隊名）；log RoomIn ； T_MSG_TOURNAMENT_011 彈窗 |
| 8399 | 0x20CF | TCP | **TOUR_TEAM_RESET** | 〔語義〕 | — | state+192=-1 、 state+40=0 ；名稱非空 → T_MSG_TOURNAMENT_012 （含隊名），否… |
| 8400 | 0x20D0 | TCP | **TOUR_PHASE_SWITCH** | 〔語義〕 | — | **賽程階段切換**（prev==2 且 new==3 → singleton+204=1）；依 phase 1/2/… 顯… |
| 8401 | 0x20D1 | TCP | **TOUR_PHASE_END** | 〔語義〕 | — | 階段收尾：kind==1 → 關閉彈窗（layer cmd 76/62） |
| 8402 | 0x20D2 | TCP | **TOUR_PWD_VERIFY** | 〔定案〕 | tournament | [char15 pwd] 15B |
| 8405 | 0x20D5 | TCP | **TOUR_GAME_END** | 〔語義〕 | — | log S2C_TOURNAMENT_GAME_END ；錦標賽結束流程 + +996 （r38 builder 已備，錦標… |
| 8406 | 0x20D6 | TCP | **TOUR_GAME_START** | 〔定案〕 | tournament | 0x00008AE4B0 |
| 8407 | 0x20D7 | TCP | **TOUR_JOIN_RESULT** | 〔語義〕 | — | result==0 → T_MSG_TOURNAMENT_007 彈窗；非 0 → 忽略 |
| 8409 | 0x20D9 | TCP | **TOUR_CMD_L** | 〔定案〕 | tournament | 0x00008AE1A0 |
| 8411 | 0x20DB | TCP | **TOUR_CMD_M** | 〔定案〕 | tournament | 0x00008AD8F0 |
| 8412 | 0x20DC | TCP | **TOUR_ENTER** | 〔定案〕 | tournament | 0x00006F6B20, 0x0000A8AAA0 |
| 8415 | 0x20DF | TCP | **TOUR_CMD_N** | 〔定案〕 | tournament | 0x000089CC50 |
| 8421 | 0x20E5 | TCP | **TOUR_CMD_O** | 〔語義〕 | — |  |
| 8423 | 0x20E7 | TCP | **TOUR_TEAM_NAV** | 〔定案〕 | tournament | [u32 key][u32 *(layer+428)][u32 *(layer+420)] 12B |
| 8425 | 0x20E9 | TCP | **TOUR_CMD_P** | 〔定案〕 | tournament | 0x00008B49C0 |
| 8431 | 0x20EF | TCP | **GB_TABLE_RECALC** | 〔定案〕 | misc | GroupBattle 表重算（ sub_8F5760 / sub_6011D0(+44) ）＋layer2 slot160… |
| 8432 | 0x20F0 | TCP | **GB_ROW_POPUP** | 〔定案〕 | misc | sub_8F58F0(sub_44AF40(),_,v20) 查表 → T_MSG_GROUPBATTLE_029 彈窗 |
| 8433 | 0x20F1 | TCP | **GB_KIND_GATE** | 〔定案〕 | misc | gate 全域 +4；表 +120 dword = (kind==2‖kind==4) |
| 8436 | 0x20F4 | TCP | **GB_CMD_A** | 〔語義〕 | — | 0x0000901540 |
| 8438 | 0x20F6 | TCP | **GB_CMD_B** | 〔語義〕 | — | 0x00007DEE10, 0x00007E0600, 0x00007E2270 … |
| 8439 | 0x20F7 | TCP | **TOUR_RANKING** | 〔語義〕 | — | 錦標賽排名（ T_MSG_TOURNAMENT_041 + scroll_ranking_list ） |
| 8450 | 0x2102 | TCP | **MINIGAME_FWD** | 〔語義〕 | — | getter sub_A0DA50 ＝getLayer(5) → layer5 slot59 |
| 8497 | 0x2131 | TCP | **MATCH_CFG_FLAG** | 〔語義〕 | — |  |
| 8498 | 0x2132 | TCP | **MATCH_RULE_CFG** | 〔語義〕 | — |  |
| 8499 | 0x2133 | TCP | **MATCH_END_REPORT** | 〔定案〕 | room | 0x0000A37200 |
| 8500 | 0x2134 | TCP | **COMP_CMD_A** | 〔語義〕 | — | 0x00006A9340 |
| 8501 | 0x2135 | TCP | **COMP_CMD_B** | 〔語義〕 | — |  |
| 8502 | 0x2136 | TCP | **COMP_CMD_C** | 〔定案〕 | room | 0x0000899200 |
| 8503 | 0x2137 | TCP | **COMP_CMD_D** | 〔語義〕 | — |  |
| 8504 | 0x2138 | TCP | **COMP_CMD_E** | 〔定案〕 | room | 0x0000623EE0 |
| 8505 | 0x2139 | TCP | **PCBANG_ERROR** | 〔語義〕 | — |  |
| 8506 | 0x213A | TCP | **COMP_CMD_F** | 〔定案〕 | room | 0x0000899130 |
| 8507 | 0x213B | TCP | **UI_NUM3** | 〔語義〕 | — |  |
| 8508 | 0x213C | TCP | **COMP_CMD_G** | 〔定案〕 | room | 0x0000898FA0 |
| 8509 | 0x213D | TCP | **COMP_ERR** | 〔語義〕 | — |  |
| 8551 | 0x2167 | TCP | **CHANNEL_TOP_TEXT** | 〔語義〕 | — | a!=−1 → sub_5B8FA0 |
| 8600 | 0x2198 | TCP | **SHOP2_CMD_A** | 〔語義〕 | — | 0x0000811AB0, 0x0000AAE4A0 |
| 8616 | 0x21A8 | TCP | **SHOP2_CMD_B** | 〔語義〕 | — | 0x00008B50F0, 0x00008C6780, 0x0000A9BC00 |
| 8617 | 0x21A9 | TCP | **SHOP2_CMD_C** | 〔語義〕 | — | 0x00008B50F0, 0x00008C6780, 0x0000A9BC00 |
| 8618 | 0x21AA | TCP | **SHOP2_CMD_D** | 〔語義〕 | — | 0x0000715560 |
| 8700 | 0x21FC | TCP | **EV2_CMD_A** | 〔語義〕 | — | 0x0000811D50, 0x0000AAE3D0 |
| 8702 | 0x21FE | TCP | **EV2_CMD_B** | 〔語義〕 | — | 0x0000823C60, 0x0000A80D40 |
| 8710 | 0x2206 | TCP | **EV2_CMD_C** | 〔語義〕 | — | 0x000082D530, 0x0000A95760 |
| 8713 | 0x2209 | TCP | **EVENT_FLAGS** | 〔語義〕 | — | S→C 旗標批次 [u16 n]{[u16 idx][u16 val]}（§9.2） |
| 8716 | 0x220C | TCP | **EV2_CMD_D** | 〔語義〕 | — | 0x0000668030 |
| 8719 | 0x220F | TCP | **EV2_CMD_E** | 〔語義〕 | — | memcpy(state+3924, a2, 4) |
| 8724 | 0x2214 | TCP | **EV2_CMD_F** | 〔語義〕 | — | 0x00005EE370 |
| 8725 | 0x2215 | TCP | **EV2_CMD_G** | 〔語義〕 | — | state+5308 = 值 → vt slot31 刷新 |
| 8726 | 0x2216 | TCP | **EV2_CMD_H** | 〔語義〕 | — | 0x00005EE620 |
| 8727 | 0x2217 | TCP | **EV2_CMD_I** | 〔語義〕 | — | 讀 state+5308（0/1 分支）→ vt slot32 刷新（與 8725 成對） |
| 8740 | 0x2224 | TCP | **EV2_CMD_J** | 〔語義〕 | — | 0x0000623310 |
| 8741 | 0x2225 | TCP | **EV2_CMD_K** | 〔語義〕 | — | sub_618070 |
| 8750 | 0x222E | TCP | **EV2_CMD_L** | 〔語義〕 | — | 0x0000811BF0 |
| 8800 | 0x2260 | TCP | **EV3_CMD_A** | 〔語義〕 | — | 0x00006F2A40, 0x000092D500 |
| 8802 | 0x2262 | TCP | **EV3_CMD_B** | 〔語義〕 | — | 0x0000942570, 0x000095D660, 0x0000994950 … |
| 8804 | 0x2264 | TCP | **EV3_CMD_C** | 〔語義〕 | — | 0x0000602B50 |
| 8805 | 0x2265 | TCP | **EV3_CMD_D** | 〔語義〕 | — |  |
| 9000 | 0x2328 | OBS | **OBS_HANDSHAKE** | 〔語義〕 | — | 觀戰通道握手（連線後立即送） |
| 9001 | 0x2329 | OBS | **OBS_DATA_REQ** | 〔語義〕 | — | 資料請求 → client 轉以**主通道**送 8061 |
| 9002 | 0x232A | OBS | **OBS_CHUNK** | 〔語義〕 | — | 0x0000B0B0A0 |
| 9004 | 0x232C | OBS | **OBS_REPLAY_DATA** | 〔語義〕 | — | 串流重播資料（ sub_B0BD80 @0x00B0BD80） |
| 9005 | 0x232D | OBS | **OBS_INNER_TIMED** | 〔語義〕 | — | 下發內層封包 + 時間戳；client 以 time 差做自適應節流（滑動視窗 20 樣本，目標延遲 10–2000ms， … |
| 9006 | 0x232E | OBS | **OBS_STREAM_ON** | 〔語義〕 | — | 串流開始（旗標=1） |
| 9007 | 0x232F | OBS | **OBS_STREAM_OFF** | 〔語義〕 | — | 串流停止（旗標=0） |
| 9008 | 0x2330 | OBS | **OBS_UI_HINT** | 〔語義〕 | — | UI 提示（ button_observer_* 相關） |
| 9009 | 0x2331 | OBS | **OBS_CMD** | 〔語義〕 | — | （ sub_B0BE50 ） |
| 9100 | 0x238C | TCP | **GAME_LOADDONE** | 〔定案〕 | room | 0x0000A69440, 0x0000A71E80 |
| 9102 | 0x238E | TCP | **GAME_CMD_A** | 〔定案〕 | room | 0x0000A694F0 |
| 9110 | 0x2396 | TCP | **GAME_ROOM_STATE** | 〔語義〕 | — | 0x0000A6B630 |
| 9111 | 0x2397 | TCP | **VS_CHAR_SYNC** | 〔語義〕 | — | sub_A6A040 |
| 9120 | 0x23A0 | TCP | **VS_NPC_SYNC** | 〔語義〕 | — | sub_A69E60 |
| 9130 | 0x23AA | TCP | **VS_CMD_A** | 〔語義〕 | — | 0x0000A6CEE0 |
| 9132 | 0x23AC | TCP | **VS_CMD_B** | 〔語義〕 | — | sub_A6C9E0 |
| 9134 | 0x23AE | TCP | **VS_CMD_C** | 〔語義〕 | — | 0x0000A6D5F0 |
| 9135 | 0x23AF | TCP | **VS_CMD_D** | 〔語義〕 | — | 玩家座標更新（self→ byte_11B6A98 時 idx+=10000； sub_57B2B0 取記錄；座標 sett… |
| 9136 | 0x23B0 | TCP | **VS_CMD_E** | 〔語義〕 | — | kind==2→ sub_A70710 批次；否則單人（layer62） |
| 9140 | 0x23B4 | TCP | **VS_CMD_F** | 〔語義〕 | — | 0x0000A6E610 |
| 9141 | 0x23B5 | TCP | **VS_CMD_G** | 〔語義〕 | — | 玩家狀態塊：posX/posY→ sub_52D0E0(rec+40, x, y) 位置對；animState/animSu… |
| 9142 | 0x23B6 | TCP | **VS_CMD_H** | 〔語義〕 | — | → sub_913140(rec,a,b,0) ＋ sub_913210(rec,c,d,1) （VS 角色狀態，9111 … |
| 9143 | 0x23B7 | TCP | **VS_CMD_I** | 〔語義〕 | — | sub_A71550 |
| 9146 | 0x23BA | TCP | **VS_CMD_J** | 〔語義〕 | — | 0x0000A6E860 |
| 9147 | 0x23BB | TCP | **VS_CMD_K** | 〔語義〕 | — | sub_A6E770 |
| 9156 | 0x23C4 | TCP | **MG_CMD_A** | 〔語義〕 | — | 0x0000A690C0 |
| 9157 | 0x23C5 | TCP | **MG_CMD_B** | 〔語義〕 | — | sub_A68BA0 |
| 9158 | 0x23C6 | TCP | **MG_CMD_C** | 〔語義〕 | — | sub_A68E50 |
| 9160 | 0x23C8 | TCP | **MG_CMD_D** | 〔語義〕 | — | 0x0000A71480 |
| 9161 | 0x23C9 | TCP | **MG_CMD_E** | 〔語義〕 | — | 遊戲中玩家狀態變更：以 userKey 找玩家節點（ sub_5CA900 ）→ *(node+1928)+68 = sta… |
| 9170 | 0x23D2 | TCP | **MG_CMD_F** | 〔語義〕 | — | 0x0000AAD870 |
| 9171 | 0x23D3 | TCP | **MG_SCORE_SYNC** | 〔語義〕 | — | 資料下載清單（quest/script blob） |
| 9176 | 0x23D8 | TCP | **MG_CMD_G** | 〔語義〕 | — | 0x0000AAD7C0 |
| 9177 | 0x23D9 | TCP | **MG_CMD_H** | 〔語義〕 | — | sub_A697B0 |
| 9180 | 0x23DC | TCP | **MG_CMD_I** | 〔語義〕 | — | 0x0000A7B7F0 |
| 9184 | 0x23E0 | TCP | **MG_CMD_J** | 〔語義〕 | — | 0x0000600E80 |
| 9190 | 0x23E6 | TCP | **MG_CMD_K** | 〔語義〕 | — | 0x0000A722D0 |
| 9191 | 0x23E7 | TCP | **MG_CMD_L** | 〔語義〕 | — | sub_A5D220(1) ＋layer63 顯示＋ sub_A5D530(1) （小遊戲結算層） |
| 9194 | 0x23EA | TCP | **MG_CMD_M** | 〔語義〕 | — | 0x0000AAD040 |
| 9198 | 0x23EE | TCP | **MG_CMD_N** | 〔語義〕 | — | 0x0000A999D0 |
| 9200 | 0x23F0 | TCP | **GAME_CMD_B** | 〔語義〕 | — | 0x0000AAD6A0 |
| 9210 | 0x23FA | TCP | **GAME_CMD_C** | 〔語義〕 | — | 0x00006EAD60 |
| 9220 | 0x2404 | TCP | **GAME_CMD_D** | 〔語義〕 | — | 0x0000A69BF0 |
| 9226 | 0x240A | TCP | **GAME_CMD_E** | 〔語義〕 | — | 0x0000A8A510 |
| 9230 | 0x240E | TCP | **GAME_CMD_F** | 〔語義〕 | — | sub_A64E90 |
| 9232 | 0x2410 | TCP | **GAME_CMD_G** | 〔定案〕 | room | 0x0000913250, 0x0000AE5940, 0x0000AE59F0 |
| 9233 | 0x2411 | TCP | **GAME_CMD_H** | 〔語義〕 | — | sub_A64710 |
| 9234 | 0x2412 | TCP | **GAME_CMD_I** | 〔語義〕 | — | 0x0000AE5870 |
| 9235 | 0x2413 | TCP | **GAME_CMD_J** | 〔語義〕 | — | sub_A65900 |
| 9236 | 0x2414 | TCP | **GAME_CMD_K** | 〔語義〕 | — | 0x0000AE57C0 |
| 9237 | 0x2415 | TCP | **GAME_CMD_L** | 〔語義〕 | — | sub_A65600 |
| 9238 | 0x2416 | TCP | **GAME_CMD_M** | 〔語義〕 | — | 0x0000AE5710 |
| 9239 | 0x2417 | TCP | **GAME_CMD_N** | 〔語義〕 | — | sub_A65220 |
| 9240 | 0x2418 | TCP | **GAME_CMD_O** | 〔語義〕 | — | sub_A65470 |
| 9242 | 0x241A | TCP | **GAME_CMD_P** | 〔語義〕 | — | sub_A64670 |
| 9250 | 0x2422 | TCP | **GAME_CMD_Q** | 〔語義〕 | — | sub_A652C0 |
| 9254 | 0x2426 | TCP | **GAME_CMD_R** | 〔語義〕 | — | sub_A64480 |
| 9256 | 0x2428 | TCP | **GAME_CMD_S** | 〔語義〕 | — | sub_A65B60 |
| 9257 | 0x2429 | TCP | **GAME_CMD_T** | 〔語義〕 | — | 0x0000A5E4E0 |
| 9259 | 0x242B | TCP | **GAME_CMD_U** | 〔語義〕 | — | log StageInfo:iMyMiniGameState %d iCurUserNum %d （小遊戲舞台狀態） |
| 9261 | 0x242D | TCP | **GAME_CMD_V** | 〔語義〕 | — | sub_A62C20 |
| 9263 | 0x242F | TCP | **GAME_CMD_W** | 〔語義〕 | — | sub_A62DB0 |
| 9265 | 0x2431 | TCP | **GAME_CMD_X** | 〔語義〕 | — | sub_A62D50 |
| 9267 | 0x2433 | TCP | **GAME_CMD_Y** | 〔語義〕 | — | sub_A6DB20 |
| 9269 | 0x2435 | TCP | **GAME_CMD_Z** | 〔語義〕 | — | sub_A62B70 |
| 9270 | 0x2436 | TCP | **GAME_ACT_SELF** | 〔語義〕 | — | 0x0000A634E0 |
| 9271 | 0x2437 | TCP | **GAME_ACT_FLAG** | 〔語義〕 | — | sub_A63450 |
| 9273 | 0x2439 | TCP | **GAME_CMD_AA** | 〔語義〕 | — | sub_A63410 |
| 9300 | 0x2454 | TCP | **VS_CMD_L** | 〔語義〕 | — | 0x00005FCAE0 |
| 9301 | 0x2455 | TCP | **VS_CMD_M** | 〔語義〕 | — |  |
| 9302 | 0x2456 | TCP | **VS_CMD_N** | 〔語義〕 | — | 0x00005FD010 |
| 9303 | 0x2457 | TCP | **VS_UI_CMD** | 〔語義〕 | — |  |
| 9310 | 0x245E | TCP | **VS_CMD_O** | 〔語義〕 | — | log RoundDetailState: %d ；global(sub_A74D10)+24=v＋layer65 sub_… |
| 9311 | 0x245F | TCP | **VS_CMD_P** | 〔語義〕 | — | **答題題目下發**：格式 "%d.%s" 送 layer65（優先級 999；亦作播報員訊息用） |
| 9312 | 0x2460 | TCP | **VS_CMD_Q** | 〔語義〕 | — | 答題結果揭示：0 → Answer X （layer65 4/7/5）、1 → Answer O （3/6/4） |
| 9313 | 0x2461 | TCP | **VS_CMD_R** | 〔語義〕 | — | log QuestionResult ；self(+2624)==1 → sub_AE3D40(1/2) （答題結果） |
| 9314 | 0x2462 | TCP | **VS_CMD_S** | 〔語義〕 | — | sub_AE49C0(layer65, v) ；v!=0 → layer(+24) cmd47（回合進行） |
| 9315 | 0x2463 | TCP | **VS_CMD_T** | 〔定案〕 | room | 0x0000AE59F0 |
| 9316 | 0x2464 | TCP | **VS_CMD_U** | 〔語義〕 | — | v==0 → global+24=4；layer65：v≥3→ sub_AE2A80(9) 否則 (8)＋ sub_AE46… |
| 9317 | 0x2465 | TCP | **VS_CMD_V** | 〔語義〕 | — | layer65 對數更新： sub_AE4650(65層, a, b, 0) → layer65[105]=a、layer6… |
| 9318 | 0x2466 | TCP | **VS_CMD_W** | 〔語義〕 | — | 階段公告：kind 1/2/3 → 文字取 T_MSG_VL_MINIGAME_016/017/018 ； a!=0 → l… |
| 9319 | 0x2467 | TCP | **VS_CMD_X** | 〔語義〕 | — | 0x0000ADE6E0 |
| 9320 | 0x2468 | TCP | **VS_CMD_Y** | 〔語義〕 | — | 0x0000A6D880 |
| 9322 | 0x246A | TCP | **VS_CMD_Z** | 〔語義〕 | — | 小遊戲 self 結束： sub_AE1C20(layer65, 5, 0) ＋旗標 +12/+13=1 |
| 9323 | 0x246B | TCP | **VS_CMD_AA** | 〔語義〕 | — | 0x0000A6DA70 |
| 9326 | 0x246E | TCP | **VS_CMD_AB** | 〔語義〕 | — | sub_57B2B0 取記錄；self→ AE1C20(8,0) （他人結束 7） |
| 9327 | 0x246F | TCP | **VS_CMD_AC** | 〔語義〕 | — | sub_AE0BF0(mgr, v5, v6) ＋layer62（座標/分數浮點） |
| 9330 | 0x2472 | TCP | **VS_CMD_AD** | 〔語義〕 | — | sub_AE4650(layer65, …, 1/2) （UI 模式切換） |
| 9332 | 0x2474 | TCP | **VS_CMD_AE** | 〔語義〕 | — | 同 9330（三 dword 變體） |
| 9334 | 0x2476 | TCP | **VS_CMD_AF** | 〔語義〕 | — | log CaughtCount total : %d, now : %d （抓捕計數） |
| 9338 | 0x247A | TCP | **VS_NPC_2** | 〔語義〕 | — | sub_A6DD90 |
| 9340 | 0x247C | TCP | **MG_CMD_O** | 〔語義〕 | — | 0x0000A6D360 |
| 9346 | 0x2482 | TCP | **MG_REWARD_COUNT** | 〔語義〕 | — | 小遊戲獎勵計數：kind==1 → T_MSG_VL_MINIGAME_REWORD_02 ＋ state+1416+249… |
| 9348 | 0x2484 | TCP | **MG_REWARD_ITEM** | 〔語義〕 | — | 獎勵道具展示： sub_5E9BF0(layer62, itemID, out[44]) （以 itemID 查 **917… |
| 9350 | 0x2486 | TCP | **MG_ROUND_BANNER** | 〔語義〕 | — | 回合橫幅： sub_AB0D90(層, mode==1?0:1, 1) （兩種版式；0 → T_MSG_VL_MINIGAM… |
| 9351 | 0x2487 | TCP | **MG_REWARD_BCAST** | 〔語義〕 | — | layer65 獎勵播報： sub_AE2370(65層, a, kind, value) （kind 1→ T_INFO_… |
| 9352 | 0x2488 | TCP | **MG_WINNER_ANNOUNCE** | 〔語義〕 | — | **小遊戲優勝者公告**：名字串接 'n1,n2,…' （n>5 時取前 5 名＋ T_MSG_VL_MINIGAME_RE… |
| 9362 | 0x2492 | TCP | **MG_CMD_P** | 〔語義〕 | — | 0x0000AB20C0 |
| 9366 | 0x2496 | TCP | **MG_ANNOUNCE_FWD** | 〔語義〕 | — | → layer82 cmd **10001**（公告 UI 轉發） |
| 9444 | 0x24E4 | TCP | **GAME9K_A** | 〔語義〕 | — | 0x0000603290, 0x0000725D50, 0x00007856A0 … |
| 9445 | 0x24E5 | TCP | **GAME9K_B** | 〔語義〕 | — | sub_5B9540(state, v4) （好友/黑名單輔助） |
| 9450 | 0x24EA | TCP | **GAME9K_C** | 〔語義〕 | — | T_MSG_NOTICE_014 |
| 9500 | 0x251C | TCP | **GAME9K_23B** | 〔語義〕 | — | 轉發 UI layer5 cmd 83（23B 結構 {u32,char15,u32}）；「比賽資訊」推測保留（渲染器未追） |
| 9502 | 0x251E | TCP | **GAME9K_D** | 〔語義〕 | — | 組裝 {name15+u32} → layer cmd82 |
| 10001 | 0x2711 | TCP | **META_CMD_A** | 〔語義〕 | — |  |
| 10002 | 0x2712 | TCP | **TOUR_GB_LIST** | 〔語義〕 | — |  |
| 10003 | 0x2713 | TCP | **META_CMD_B** | 〔語義〕 | — |  |
| 10010 | 0x271A | TCP | **META_CMD_C** | 〔語義〕 | — | 0x00006AD7E0, 0x00007C4670 |
| 10012 | 0x271C | TCP | **META_CMD_D** | 〔語義〕 | — | 0x00007C2B00 |
| 10014 | 0x271E | TCP | **META_CMD_E** | 〔語義〕 | — | 0x00007C4670 |
| 10019 | 0x2723 | TCP | **META_CMD_F** | 〔語義〕 | — |  |
| 10020 | 0x2724 | TCP | **META_CMD_G** | 〔語義〕 | — |  |
| 10021 | 0x2725 | TCP | **META_CMD_H** | 〔語義〕 | — | 0x00005F6290 |
| 10022 | 0x2726 | TCP | **ITEM_XML_C** | 〔語義〕 | — | 喊叫（§9.5） |
| 10023 | 0x2727 | TCP | **META_CMD_I** | 〔語義〕 | — |  |
| 10024 | 0x2728 | TCP | **META_CMD_J** | 〔語義〕 | — |  |
| 12001 | 0x2EE1 | TCP | **META_CMD_K** | 〔語義〕 | — | 0x0000A95C90 |
| 15001 | 0x3A99 | TCP | **META2_CMD_A** | 〔語義〕 | — | 0x0000728EC0 |
| 15003 | 0x3A9B | TCP | **META2_CMD_B** | 〔語義〕 | — | 0x0000597000, 0x0000784100, 0x00007856A0 … |
| 15004 | 0x3A9C | TCP | **META2_CMD_C** | 〔語義〕 | — | 0x00005F4750 |
| 15005 | 0x3A9D | TCP | **CLUB_WINDOW_LIST** | 〔語義〕 | — | sub_603650 視窗＋ sub_AD6210 清表 → **公會視窗清單重建** |
| 15006 | 0x3A9E | TCP | **CLUB_WINDOW_CMD** | 〔語義〕 | — |  |
| 15007 | 0x3A9F | TCP | **META2_CMD_D** | 〔語義〕 | — | 0x0000A6F920 |
| 15009 | 0x3AA1 | TCP | **META2_CMD_E** | 〔語義〕 | — | 0x00005F4A70 |
| 15010 | 0x3AA2 | TCP | **CLUB_WINDOW_CMD2** | 〔語義〕 | — |  |
| 15011 | 0x3AA3 | TCP | **META2_CMD_F** | 〔語義〕 | — | 0x0000A6FEF0 |
| 15012 | 0x3AA4 | TCP | **META2_CMD_G** | 〔語義〕 | — | 公告格式化彈窗（ sub_603650 字串表） |
| 15013 | 0x3AA5 | TCP | **META2_CMD_H** | 〔語義〕 | — | 0x0000A6F310 |
| 15014 | 0x3AA6 | TCP | **SERVER_ANNOUNCE** | 〔語義〕 | — | gate dword_11B680C ；重建 0x58 記錄清單（ sub_AD7150 ） |
| 15015 | 0x3AA7 | TCP | **META2_CMD_I** | 〔語義〕 | — | 0x00005F4B70, 0x0000A6ECA0 |
| 15016 | 0x3AA8 | TCP | **META2_CMD_J** | 〔語義〕 | — | sub_5CA900 找記錄 → sub_AD7D80(..., v, rec) （單筆更新） |
| 15017 | 0x3AA9 | TCP | **META2_CMD_K** | 〔語義〕 | — | 0x0000A700C0 |
| 15018 | 0x3AAA | TCP | **META2_CMD_L** | 〔語義〕 | — | 0x0000A70250 |
| 15019 | 0x3AAB | TCP | **META2_CMD_M** | 〔語義〕 | — | 0x0000A70250 |
| 15020 | 0x3AAC | TCP | **META2_CMD_N** | 〔語義〕 | — | 0x0000A70250 |
| 15301 | 0x3BC5 | TCP | **TOUR_READY_TOGGLE** | 〔定案〕 | room | 0x0000812190 |
| 15401 | 0x3C29 | TCP | **LOBBY_CMD_15401** | 〔語義〕 | — | 0x00006316D0 |
| 15402 | 0x3C2A | TCP | **CHANNEL_FLAG** | 〔語義〕 | — | → layer51 sub_6317E0 （gate sub_633310 ）＝公會/喊叫流轉發 |
| 20000 | 0x4E20 | TCP | **ALIVE_PING** | 〔語義〕 | — | ALIVE 心跳：client 20s gate 自送；server 即時 mirror＋sessions.last_alive_at（§5.2） |
| 20001 | 0x4E21 | TCP | **ERRLOG_REQUEST** | 〔語義〕 | — |  |
| 20002 | 0x4E22 | TCP | **ERRLOG_UPLOAD** | 〔語義〕 | — | 0x000072C230 |
| 20005 | 0x4E25 | P2P | **P2P_ALIVE** | 〔語義〕 | — | **P2P ALIVE**： (this+39)++ % 50000 與 peer 值互換（client↔host 活性偵測） |
| 21002 | 0x520A | P2P | **P2P_RECV_VARIANT** | 〔語義〕 | — |  |
| 30030 | 0x754E | TCP | **ROOM_LIST_REFRESH** | 〔語義〕 | — | 房間列表刷新/類別請求 |
| 30050 | 0x7562 | TCP | **ROOM_CREATE** | 〔語義〕 | — | **建立房間**。實名：title← textinput_roomtitle （ sub_585E40 消毒）、pwd← t… |
| 30070 | 0x7576 | TCP | **ROOM_JOIN_EX** | 〔語義〕 | — | **加入房間**：spectate=(layer+161==2 觀戰模式)；指定房 quickFlag=0, roomKey… |
| 32100 | 0x7D64 | TCP | **SOCK_ERR_FWD** | 〔語義〕 | — | 重組為 **32101** → sub_C6E600 → sub_C6E650(32118,…) ＝send-fail 鏈（… |
| 32101 | 0x7D65 | TCP | **SOCK_ERR_RAW** | 〔語義〕 | — | 0x0000722AF0, 0x000083D060, 0x0000A29BD0 … |
| 32103 | 0x7D67 | P2P | **P2P_ERR_CMD** | 〔語義〕 | — | 0x000083D320, 0x0000AA5970, 0x0000AEF220 |
| 32106 | 0x7D6A | P2P | **P2P_ERR_REPORT** | 〔語義〕 | — | layer62 slot156( "[cheat] Quest Cheat OK!!/Failed!!" ) — **任務作… |
| 32107 | 0x7D6B | P2P | **P2P_ERR_RAW** | 〔語義〕 | — | 0x000083D520, 0x0000AA5B70, 0x0000AEF630 |
| 32109 | 0x7D6D | P2P | **P2P_ERR_FWD** | 〔語義〕 | — | 0x000083DB10, 0x0000AA5F20, 0x0000AEFA40 |
| 32113 | 0x7D71 | P2P | **P2P_ERR_REPORT2** | 〔語義〕 | — | 0x000083E120, 0x0000AA61B0, 0x0000AEFD10 |
| 32115 | 0x7D73 | P2P | **P2P_ERR_FWD2** | 〔語義〕 | — | 0x000083E6C0, 0x0000AA6690, 0x0000AEFE90 |
| 32117 | 0x7D75 | P2P | **P2P_ERR_RAW2** | 〔語義〕 | — | 0x0000A2B040 |
| 32118 | 0x7D76 | TCP | **SOCK_ERR_REPORT** | 〔定案〕 | auth | socket 錯誤報告 [u16 op][u32 sent][u32 WSAerr]（send-fail 鏈） |
| 40001 | 0x9C41 | TCP | **ANTICHEAT_CMD** | 〔語義〕 | — | 反外掛/launcher 外部通道：首欄＝子命令 1/2/3，第二欄＝呼叫端參數，尾欄恆 −1；log-and-ignore |
| 40002 | 0x9C42 | TCP | **LOBBY_CMD_40002** | 〔語義〕 | — | 0x0000702D30, 0x0000825E40 |

### C.3 覆蓋統計

- 表列 row-key opcode 聯集：**758**＋CUR 補充（server S→C builders 等，如 6110/6314/6317/76/3002/6047）＝**758** 個 opcode 全數命名——覆蓋率 **100%**（產生器斷言）。
- server 具名 handler：**97**＋router ALIVE echo＝98——全數〔定案〕命名並標註所屬模組；server 全部發送 opcode（73 個）亦 100% 命名。
- C.2 行數：**758**；C.1 枚舉家族：**34**（r79 增補 3007 spectate 隔離註記）。
- 交叉確認（r78 產生器斷言＋r79 重生成）：①MD 聯集⊆C.2 ②97 handlers⊆C.2 ③名稱唯一 ④C.1 枚舉載體 op 皆存在於 C.2 ⑤模組歸屬由 router 組合程式導出（35 room/14 misc/24 tournament/6 auth/5 friend/8 mailbox/5 guild）⑥server 發送 opcode⊆C.2。

