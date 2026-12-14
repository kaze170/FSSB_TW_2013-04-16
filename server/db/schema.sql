-- FreeStyle DEVM MVP schema (spec §13.3 — consumed by src/state/store.ts;
-- seed.ts 降級為種子載入器（store.openInMemory 建 schema→INSERT 種子→handlers 讀真表；r63 演練已走通）.
-- 版序：r63 v3 基礎 15 表 → r73/r74 v4 增 friend_edges/err_reports → r80 v5 增 anticheat_reports
-- → r148 v6 增 tournament_teams ＝ **19 表**（store.ts 內 4 張 IF NOT EXISTS DDL 為舊庫升級鏡像——
--   audit check 9 守衛兩側同步；r176 註記）.
-- 對照：seed 常數 → 表 → wire op 見各表註解；欄位語義出處＝MD §9 各節。
CREATE TABLE accounts(            -- 登入憑證對應（cert 區塊原樣保存）
  id INTEGER PRIMARY KEY,
  login_name TEXT UNIQUE NOT NULL,
  cert_blob BLOB,                -- 205-byte 認證塊（1031/1003/1023 原樣）
  last_ip TEXT, created_at INTEGER, banned INTEGER DEFAULT 0
);
CREATE TABLE servers(            -- 5057 伺服器列表（MVP_SERVERS；r63 新增）
  server_id INTEGER PRIMARY KEY, load INTEGER,
  name TEXT, addr TEXT, port INTEGER             -- 未來真閘道端點
);
CREATE TABLE characters(
  id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  name TEXT UNIQUE NOT NULL,     -- 15-byte 名稱
  slot INTEGER, type INTEGER,    -- 位置/角色型
  level INTEGER, exp INTEGER,
  points INTEGER, cash INTEGER,  -- 遊戲幣/點數（6077 SP/BP 顯示）
  stats_json TEXT,               -- 6110 自我狀態：{base:12, equip:14, train:14}（MVP_PROFILE；§9.3.3）
  flags_json TEXT,               -- 5203 七面事件旗（MVP_FLAGS；r58 新增）
  team INTEGER, appearance_json TEXT
);
CREATE TABLE items(
  id INTEGER PRIMARY KEY, char_id INTEGER REFERENCES characters(id),
  item_no INTEGER, equipped INTEGER, duration_end INTEGER, bind INTEGER
);
CREATE TABLE rooms(
  id INTEGER PRIMARY KEY, title TEXT, mode INTEGER, map INTEGER,
  max_users INTEGER, password TEXT, host_session_id INTEGER, state INTEGER
);
CREATE TABLE room_members(
  room_id INTEGER REFERENCES rooms(id), session_id INTEGER,
  name TEXT, team INTEGER, ready INTEGER, PRIMARY KEY(room_id, session_id)
);
CREATE TABLE friends(            -- §9.9 全域示範名單（6300 seed 來源）。status enum（r73 容器分派定案
                                 -- 265256/66140：type==4→黑名單容器、1/5→好友容器）：1 線上/2 房內/
                                 -- 4 黑名單（sub_5B7610→+1400）/5 離線好友（6344 result=2 插入值）
  char_id INTEGER REFERENCES characters(id),
  friend_char_id INTEGER, status INTEGER DEFAULT 0,
  online INTEGER DEFAULT 0,      -- 獨立欄位（seed friend2: status1/online0——不可由 status 推導；r63）
  name TEXT,                     -- MVP 以名稱為鍵（真 db 用 char_id JOIN；r63 新增）
  level INTEGER,                 -- 6300/6340 顯示欄（r63 新增）
  icon INTEGER,                  -- 6300/6340 icon 欄（r58 新增）
  range_id INTEGER,              -- 8322 區間表 idx（MVP_RANGES；r58 新增）
  note TEXT,                     -- memo 欄（wire 尾 2×u32 同源，語義未定 r39）
  kind1 INTEGER, kind2 INTEGER,  -- 6300 尾 2×u32 同源欄（語義未定 r39；r63 補位）
  PRIMARY KEY(char_id, friend_char_id)
);
CREATE TABLE friend_ranges(      -- 8322 區間表本體（[u32 N][N×[idx][lo][hi]]；r58 新增）
  idx INTEGER PRIMARY KEY, lo INTEGER, hi INTEGER
);
CREATE TABLE clubs(              -- §9.11
  id INTEGER PRIMARY KEY, name TEXT, notice TEXT,
  leader TEXT,                   -- 6446 會長名（r63 新增）
  url TEXT, join_type INTEGER,   -- r76 v4：6450 建會攜帶（textinput_url／combo_jointype 1=公開 2=審核）
  emblem BLOB, grade INTEGER, uniform INTEGER, created_at INTEGER
);
CREATE TABLE club_members(
  club_id INTEGER REFERENCES clubs(id), char_id INTEGER,
  name TEXT,                     -- 成員名（真 db 用 characters JOIN；r63 新增）
  grade INTEGER,                 -- 1=會長…（§9.11；seed MVP_CLUB.members.grade；r58 由 role 改名對齊）
  level INTEGER,                 -- 成員等級（6441 顯示欄；r58 新增）
  points INTEGER, PRIMARY KEY(club_id, char_id)
);
CREATE TABLE mails(              -- §9.12 三庫：kind 0訊息/1禮物/6公會邀請
  id INTEGER PRIMARY KEY, char_id INTEGER REFERENCES characters(id),
  kind INTEGER, sender TEXT, title TEXT, body TEXT,
  gifts_json TEXT,               -- 禮物信：[{kind,val}]（kind20/21；seed Mail.gift；r58 取代 gift_kind/gift_value 單欄）
  gift_fields_json TEXT,         -- subkind1 的 [u32×6]（seed Mail.giftFields；r58 新增）
  club_id INTEGER,               -- 公會邀請信
  recipient TEXT,                -- r75 v4：收件角色名（NULL＝全域示範信；6310 寫信落庫）
  received_at INTEGER, claimed INTEGER DEFAULT 0
);
CREATE TABLE channels(           -- 8713 [u16 idx][u16 val] → state+76（val: -1/0，r31 定案）
  idx INTEGER PRIMARY KEY, val INTEGER,          -- r58：load → val 對齊 wire
  name TEXT, addr TEXT, port INTEGER             -- 未來真頻道端點
);
CREATE TABLE quest_progress(     -- 32106 Quest Cheat 驗證對象
  char_id INTEGER, quest_id INTEGER, flag INTEGER, PRIMARY KEY(char_id, quest_id)
);
CREATE TABLE match_results(
  id INTEGER PRIMARY KEY, room_id INTEGER, played_at INTEGER, mode INTEGER,
  score_a INTEGER, score_b INTEGER, replay_blob BLOB      -- 9004/9005 串流可存此
);
CREATE TABLE sessions(           -- 也可純記憶體；此表供斷線回溯（alive.ts lastAliveAt 持久化點）。
                                 -- r166：SESSIONS_CAP 500——insertSession 後淘汰最舊非 online 列（唯一無界成長表防護）
  session_id TEXT PRIMARY KEY, account_id INTEGER, char_id INTEGER,
  ip TEXT, port INTEGER, last_alive_at INTEGER, state TEXT
);
CREATE TABLE IF NOT EXISTS friend_edges(  -- r73 P1-6：owner 維度好友/黑名單邊（6335/6347/6349 寫入）
  owner TEXT NOT NULL,           -- 持有者角色名（_userName；15-byte 名稱）
  peer TEXT NOT NULL,            -- 對象角色名
  kind INTEGER NOT NULL DEFAULT 1,  -- 1=好友（sub_5B71C0→+1388）/4=黑名單（sub_5B7610→+1400）
  level INTEGER NOT NULL DEFAULT 1, -- 6344/6346 result=2 攜帶的顯示等級
  range_id INTEGER NOT NULL DEFAULT 1,  -- 8322 區間表 idx（MVP_RANGES）
  created_at INTEGER,
  PRIMARY KEY(owner, peer)
);
CREATE TABLE IF NOT EXISTS err_reports(   -- r74 P0-5：32118 錯誤回報落盤（in-memory ring 鏡像，cap 100）
  at INTEGER NOT NULL,           -- 收到時間（ms epoch）
  op INTEGER NOT NULL,           -- client 送出失敗的 opcode
  sent INTEGER NOT NULL,         -- client 計數的已送 bytes（u32）
  wsa_err INTEGER NOT NULL       -- client WSAError 代碼（u32）
);
CREATE TABLE IF NOT EXISTS anticheat_reports(  -- r80 P1-11：7072 驗證違規落盤（cap 100）
  at INTEGER NOT NULL,           -- 違規時間（ms epoch）
  user TEXT NOT NULL,            -- 違規者角色名
  kind TEXT NOT NULL,            -- LEN / UNSOLICITED / DUPLICATE / HASH_DOMAIN / HASH_MISMATCH
  detail TEXT NOT NULL           -- 人讀細節（長度、hash 對照等）
);
CREATE TABLE IF NOT EXISTS tournament_teams(  -- r148：8367 隊伍持久化（schema v6；seed=MVP_TOURNAMENT_TEAMS）
  key INTEGER PRIMARY KEY,       -- 隊伍 key（8368 max+1）
  idx INTEGER NOT NULL,          -- 8367 逐隊 idx（→node+0）
  f2 INTEGER NOT NULL DEFAULT 0, -- 8367 →node+2（語義低信心 §15.5 #4）
  name TEXT NOT NULL,            -- char33 隊名
  f48 INTEGER NOT NULL DEFAULT 0,-- 8367 →node+48
  f52 INTEGER NOT NULL DEFAULT 0,-- 8367 →node+52
  f56 INTEGER NOT NULL DEFAULT 0,-- 8367 →node+56
  members TEXT NOT NULL DEFAULT '[]' -- TourMember[] JSON（[u32 memberKey][char15]×M）
);
CREATE INDEX idx_members_room ON room_members(room_id);
CREATE INDEX idx_results_time ON match_results(played_at);
