// Store: thin SQLite repository over db/schema.sql（v3＋r73/r74 v4 friend_edges/err_reports）.
// seed.ts（九個 MVP_* 常數）＝種子載入器——open() 建 schema → 空庫 INSERT 種子 →
// handlers 全部經 store 讀寫真表（「唯一替換點」：真 db 落地只需換 seedAll() 來源）。
// 寫入面（r71 accounts/characters/sessions＋r64 match_results＋r73 friend_edges＋r74 err_reports）。
import { config } from '../config.ts';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  MVP_SERVERS, MVP_CHANNELS, MVP_FLAGS, MVP_PROFILE, MVP_FRIENDS, MVP_RANGES,
  MVP_MAILS, MVP_CLUB, MVP_TOURNAMENT_TEAMS, type FriendInfo, type SelfProfile, type Mail,
  type ServerLoad, type ChannelEntry, type ClubMember, type ClubSearch, type TourTeam,
} from './seed.ts';

export class Store {
  private db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
    // r118 crash recovery：boot sweep——檔案庫裡任何 state='online' 行必屬前個已死
    // 進程（SIGKILL/crash 殘留；優雅關機由 r111 shutdown 路徑收尾）。開機即標 closed，
    // 免稽核污染累積。:memory:（空庫）自然 no-op。
    this.db.prepare("UPDATE sessions SET state = 'closed' WHERE state = 'online'").run();
  }

  /** 建 :memory: db、跑 schema.sql、灌種子——MVP 預設入口。 */
  static openInMemory(): Store {
    const db = new DatabaseSync(':memory:');
    db.exec(readFileSync(new URL('../../db/schema.sql', import.meta.url), 'utf8'));
    const st = new Store(db);
    st.seedAll();
    return st;
  }

  /** r71 P0-1：檔案 db（DB_PATH env）。已存在→沿用既有 schema/資料；空/新庫→建 schema＋灌種子。 */
  static open(path: string): Store {
    mkdirSync(dirname(path), { recursive: true });
    const db = new DatabaseSync(path);
    // r124: busy_timeout 3s——SQLITE_BUSY 標準解（外部 reader/writer 瞬時競爭時
    // 等待而非立即 throw；chaos 輪實證 match_results INSERT 可撞 BUSY 靜默失落）
    db.exec('PRAGMA busy_timeout = 3000');
    const hasSchema = db.prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name='servers'",
    ).get();
    if (!hasSchema) db.exec(readFileSync(new URL('../../db/schema.sql', import.meta.url), 'utf8'));
    // r73/r74：schema v4 新表（friend_edges 好友寫操作、err_reports 錯誤回報落盤）——
    // 舊檔案庫（v3 已有 servers）補建（IF NOT EXISTS 冪等）
    db.exec(`CREATE TABLE IF NOT EXISTS friend_edges(
      owner TEXT NOT NULL, peer TEXT NOT NULL, kind INTEGER NOT NULL DEFAULT 1,
      level INTEGER NOT NULL DEFAULT 1, range_id INTEGER NOT NULL DEFAULT 1, created_at INTEGER,
      PRIMARY KEY(owner, peer))`);
    db.exec(`CREATE TABLE IF NOT EXISTS err_reports(
      at INTEGER NOT NULL, op INTEGER NOT NULL, sent INTEGER NOT NULL, wsa_err INTEGER NOT NULL)`);
    // r80：schema v5 anticheat_reports（7072 驗證違規落盤——P1-11 errReportLog 路徑）
    db.exec(`CREATE TABLE IF NOT EXISTS anticheat_reports(
      at INTEGER NOT NULL, user TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL)`);
    // r148：schema v6 tournament_teams（8367 隊伍持久化——r147 疑慮軸「模組級狀態非持久」解）；
    // members 落 JSON（TourMember[]）；seed 由 seedAll 灌 MVP_TOURNAMENT_TEAMS
    db.exec(`CREATE TABLE IF NOT EXISTS tournament_teams(
      key INTEGER PRIMARY KEY, idx INTEGER NOT NULL, f2 INTEGER NOT NULL DEFAULT 0,
      name TEXT NOT NULL, f48 INTEGER NOT NULL DEFAULT 0, f52 INTEGER NOT NULL DEFAULT 0,
      f56 INTEGER NOT NULL DEFAULT 0, members TEXT NOT NULL DEFAULT '[]')`);
    // r75：mails.recipient 欄（6310 寫信收件人）——舊庫 ALTER 補欄（冪等：有欄即跳過）
    const mailCols = db.prepare("PRAGMA table_info(mails)").all() as { name: string }[];
    if (!mailCols.some((c) => c.name === 'recipient')) {
      db.exec('ALTER TABLE mails ADD COLUMN recipient TEXT');
    if (!mailCols.some((c) => c.name === 'club_id'))
      db.exec('ALTER TABLE mails ADD COLUMN club_id INTEGER');   // r93: 公會邀請信
    }
    // r76：clubs.url／clubs.join_type 欄（6450 建會）——同上冪等補欄
    const clubCols = db.prepare("PRAGMA table_info(clubs)").all() as { name: string }[];
    if (!clubCols.some((c) => c.name === 'url')) db.exec('ALTER TABLE clubs ADD COLUMN url TEXT');
    if (!clubCols.some((c) => c.name === 'join_type')) db.exec('ALTER TABLE clubs ADD COLUMN join_type INTEGER');
    const st = new Store(db);
    const n = db.prepare('SELECT COUNT(*) AS n FROM characters').get() as any;
    if (Number(n.n) === 0) st.seedAll();          // 僅空庫灌種子——既有資料不覆蓋
    // r149：v6 tournament_teams 自癒——舊庫（v5 及更早建立·有資料）boot 時表空 →
    // 補種 demo 隊伍。無此閘：tournament.ts module load `teams[0].key` TypeError 崩潰
    const tn = db.prepare('SELECT COUNT(*) AS n FROM tournament_teams').get() as any;
    if (Number(tn.n) === 0) st.seedTournamentTeams();
    return st;
  }

  close(): void { this.db.close(); }

  /** seed.ts → INSERT（db 整合後唯一要替換的函式：改讀真資料來源）。 */
  seedAll(): void {
    const ins = (sql: string) => this.db.prepare(sql);
    // node:sqlite 預設 enableForeignKeyConstraints=true——characters.account_id 需先有 accounts 列
    ins('INSERT INTO accounts(id, login_name) VALUES (0, ?)').run('seed');
    const srv = ins('INSERT INTO servers(server_id, load) VALUES (?, ?)');
    for (const s of MVP_SERVERS) srv.run(s.serverId, s.load);
    const ch = ins('INSERT INTO channels(idx, val) VALUES (?, ?)');
    for (const c of MVP_CHANNELS) ch.run(c.idx, c.val);
    ins('INSERT INTO characters(id, account_id, name, level, stats_json, flags_json) VALUES (1, 0, ?, ?, ?, ?)')
      .run('Player1', MVP_PROFILE.level, JSON.stringify(MVP_PROFILE), JSON.stringify(MVP_FLAGS));
    const fr = ins('INSERT INTO friends(name, status, online, icon, level, range_id) VALUES (?, ?, ?, ?, ?, ?)');
    for (const f of MVP_FRIENDS) fr.run(f.name, f.status, f.online, f.icon, f.level, f.rangeId);
    const rg = ins('INSERT INTO friend_ranges(idx, lo, hi) VALUES (?, ?, ?)');
    for (const r of MVP_RANGES) rg.run(r.idx, r.lo, r.hi);
    const ml = ins('INSERT INTO mails(id, kind, sender, title, body, gifts_json, gift_fields_json, club_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    for (const m of MVP_MAILS) ml.run(m.id, m.clubId ? 6 : m.gift ? 1 : 0, m.from, m.title, m.text,
      m.gift ? JSON.stringify(m.gift) : null, m.giftFields ? JSON.stringify(m.giftFields) : null,
      m.clubId ?? null);
    ins('INSERT INTO clubs(id, name, notice, leader) VALUES (?, ?, ?, ?)')
      .run(MVP_CLUB.clubId, MVP_CLUB.name, MVP_CLUB.notice, MVP_CLUB.leader);
    const cm = ins('INSERT INTO club_members(club_id, char_id, name, grade, level) VALUES (?, ?, ?, ?, ?)');
    for (const m of MVP_CLUB.members) cm.run(MVP_CLUB.clubId, m.id, m.name, m.grade, m.level);
    this.seedTournamentTeams();
  }

  /** r149：錦標賽隊伍種子（seedAll 尾呼叫＋open() 對既有資料庫的自癒閘——
   *  舊庫有 characters 等資料但無 team 列 → boot 自動補種；其他表資料不動）。 */
  seedTournamentTeams(): void {
    const ins = (sql: string) => this.db.prepare(sql);
    const tt = ins('INSERT INTO tournament_teams(key, idx, f2, name, f48, f52, f56, members) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    for (const t of MVP_TOURNAMENT_TEAMS)
      tt.run(t.key, t.idx, t.f2, t.name, t.f48, t.f52, t.f56, JSON.stringify(t.members));
  }

  // ---------- getters（回傳形狀與 seed 常數完全一致） ----------

  servers(): ServerLoad[] {
    return this.db.prepare('SELECT server_id, load FROM servers ORDER BY server_id')
      .all().map((r: any) => ({ serverId: Number(r.server_id), load: Number(r.load) }));
  }

  channels(): ChannelEntry[] {
    return this.db.prepare('SELECT idx, val FROM channels ORDER BY idx')
      .all().map((r: any) => ({ idx: Number(r.idx), val: Number(r.val) }));
  }

  flags(): number[] {
    const r: any = this.db.prepare('SELECT flags_json FROM characters WHERE id = 1').get();
    return JSON.parse(r.flags_json) as number[];
  }

  profile(): SelfProfile {
    const r: any = this.db.prepare('SELECT stats_json FROM characters WHERE id = 1').get();
    return JSON.parse(r.stats_json) as SelfProfile;
  }

  friends(): FriendInfo[] {
    return this.db.prepare(
      'SELECT name, status, online, icon, level, range_id FROM friends ORDER BY rowid',
    ).all().map((r: any) => ({
      name: String(r.name), status: Number(r.status), online: Number(r.online),
      icon: Number(r.icon), level: Number(r.level), rangeId: Number(r.range_id),
    }));
  }

  ranges(): { idx: number; lo: number; hi: number }[] {
    return this.db.prepare('SELECT idx, lo, hi FROM friend_ranges ORDER BY idx')
      .all().map((r: any) => ({ idx: Number(r.idx), lo: Number(r.lo), hi: Number(r.hi) }));
  }

  mails(): Mail[] {
    return this.db.prepare(
      'SELECT id, kind, sender, title, body, gifts_json, gift_fields_json, recipient, claimed, club_id FROM mails ORDER BY id',
    ).all().map((r: any) => ({
      id: Number(r.id), from: String(r.sender), title: String(r.title), text: String(r.body),
      ...(r.gifts_json ? { gift: JSON.parse(r.gifts_json) } : {}),
      ...(r.gift_fields_json ? { giftFields: JSON.parse(r.gift_fields_json) } : {}),
      ...(r.recipient ? { to: String(r.recipient) } : {}),
      ...(Number(r.claimed) === 1 ? { claimed: true } : {}),
      ...(r.kind === 6 && r.club_id != null ? { clubId: Number(r.club_id) } : {}),
    }));
  }

  /** r93：公會邀請信（db kind=6，庫 1384）by id——6727 開信來源；無此信/非公會信 → undefined。 */
  clubMailById(id: number): { id: number; clubId: number; from: string; title: string; text: string } | undefined {
    const r: any = this.db.prepare(
      'SELECT id, club_id, sender, title, body FROM mails WHERE id = ? AND kind = 6',
    ).get(id & 0xff);
    if (!r || r.club_id == null) return undefined;
    return { id: Number(r.id), clubId: Number(r.club_id),
      from: String(r.sender), title: String(r.title), text: String(r.body) };
  }

  /** r75：owner 可見信箱（6301/6302/6773 與 6305/6307/6309/6316 皆以此為準）——
   *  無收件人＝全域示範信；有收件人＝僅收件人可見。 */
  mailsFor(owner: string): Mail[] {
    return this.mails().filter((m) => !m.to || m.to === owner);
  }

  /** r75 P1-7：刪信（6316 button_del_choice）；回傳是否真的有刪到。 */
  deleteMail(id: number): boolean {
    const r = this.db.prepare('DELETE FROM mails WHERE id = ?').run(id & 0xff);
    return Number(r.changes) > 0;
  }

  /** r75 P1-7：領禮落庫（6309 button_receive_gift；SQLite UPDATE changes 依 WHERE 命中計數
   *  → 重領回 true＝冪等友善；client 端按鈕領後自停用，重複 6309 屬不可觀察路徑）。 */
  claimMail(id: number): boolean {
    const r = this.db.prepare(
      'UPDATE mails SET claimed = 1 WHERE id = ? AND gifts_json IS NOT NULL',
    ).run(id & 0xff);
    return Number(r.changes) > 0;
  }

  /** r75 P1-7：寫信落庫（6310 發送）；id＝MIN(1..255 未用)（u8 載體；r104 修：原 MAX+1
   *  回繞 1 會撞 PK → UNIQUE 例外沿無守衛 router 直上 uncaughtException＝**server 崩潰**，
   *  滿盒（255 封）實證）。全滿 → 回 -1（6310 handler 記 log 不通知）。 */
  insertMail(from: string, title: string, text: string, to?: string): number {
    const used = new Set(
      (this.db.prepare('SELECT id FROM mails').all() as any[]).map((r) => Number(r.id)),
    );
    let id = -1;
    for (let i = 1; i <= 255; i++) {
      if (!used.has(i)) { id = i; break; }
    }
    if (id === -1) return -1;                       // 255 封全在：box full
    this.db.prepare(
      'INSERT INTO mails(id, kind, sender, title, body, recipient, received_at) VALUES (?, 0, ?, ?, ?, ?, ?)',
    ).run(id, from, title, text, to ?? null, Date.now());
    return id;
  }

  /** 指定公會完整記錄（6446/6441 來源）；無此會 → undefined。 */
  clubById(id: number): typeof MVP_CLUB | undefined {
    const c: any = this.db.prepare('SELECT id, name, notice, leader FROM clubs WHERE id = ?').get(id);
    if (!c) return undefined;
    const members: ClubMember[] = this.db.prepare(
      'SELECT char_id, name, grade, level FROM club_members WHERE club_id = ? ORDER BY rowid',
    ).all(id).map((r: any) => ({
      id: Number(r.char_id), name: String(r.name), grade: Number(r.grade), level: Number(r.level),
    }));
    return {
      clubId: Number(c.id), name: String(c.name), notice: String(c.notice),
      leader: String(c.leader), members, memberCount: members.length,
    };
  }

  /** 第一會（seed 展示 fallback；r76 前的 club() 行為）。 */
  club(): typeof MVP_CLUB {
    const c: any = this.db.prepare('SELECT id FROM clubs ORDER BY rowid').get();
    return this.clubById(Number(c.id))!;
  }

  /** r76：owner 的**可寫會籍** id——最新自建會（ORDER BY rowid DESC）。seed 展示會（MIN(id)，
   *  成員 Alice/Bob/Carol 為 demo 資料）**不可寫**：6450 只建新會、無入會 op，唯一可寫會籍＝自建會；
   *  排除後 seed 成員列永不被动（live 雙跑冪等）。未入自建會 → null。 */
  myClubId(owner: string): number | null {
    const r: any = this.db.prepare(
      'SELECT club_id FROM club_members WHERE name = ? ' +
      'AND club_id != (SELECT MIN(id) FROM clubs) ORDER BY rowid DESC LIMIT 1',
    ).get(owner);
    return r ? Number(r.club_id) : null;
  }

  /** r76：owner 視角的「我的公會」——有會用真會；未入會回退 seed 展示會（6440/6456）。 */
  myClub(owner: string): typeof MVP_CLUB {
    const id = this.myClubId(owner);
    return (id !== null ? this.clubById(id) : undefined) ?? this.club();
  }

  /** r76 P1-8：建會（6450 建會視窗送出；翻案——原誤記「入會申請」）。
   *  id = MAX+1（≥4000 時 回繞 43 起避開 seed 42 的鄰域衝突）；建會者＝會長 grade 1。回傳新會 id。 */
  createClub(name: string, leader: string, joinType: number, url: string, intro: string): number {
    const max = this.db.prepare('SELECT COALESCE(MAX(id), 42) AS n FROM clubs').get() as any;
    let id = Number(max.n) + 1;
    if (id >= 4000) {
      // r114 盤點 P1：原「回繞固定 43 起點」會撞活會（43..3999 若仍有成員未散即
      // UNIQUE throw -> router catch 吞 -> 6450 靜默失敗）。改線性探測最小空位
      // （mail hole-reuse 同型，r104 語義）；43..3999 全滿 -> 退化 MAX+1（維持
      // 全滿 throw 路徑）。
      const used = new Set(
        (this.db.prepare('SELECT id FROM clubs').all() as any[]).map((r) => Number(r.id)),
      );
      id = 43;
      while (used.has(id) && id < 4000) id++;
      if (id >= 4000) id = Number(max.n) + 1;
    }
    this.db.prepare(
      'INSERT INTO clubs(id, name, notice, leader, url, join_type, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).run(id, name, intro, leader, url || null, joinType || null, Date.now());
    const chr: any = this.db.prepare('SELECT id, level FROM characters WHERE name = ?').get(leader);
    this.db.prepare(
      'INSERT INTO club_members(club_id, char_id, name, grade, level) VALUES (?, ?, ?, 1, ?)',
    ).run(id, chr ? Number(chr.id) : 0, leader, chr ? Number(chr.level) : 1);
    return id;
  }

  /** r76 P1-8：退會（6452）；最後一名成員離開 → 連會刪除（自建會自然消亡）。
   *  回傳 { removed, clubDeleted }（seed 展示會成員不在 club_members → removed=false）。 */
  leaveClub(owner: string): { removed: boolean; clubDeleted: boolean } {
    const clubId = this.myClubId(owner);
    if (clubId === null) return { removed: false, clubDeleted: false };
    this.db.prepare('DELETE FROM club_members WHERE club_id = ? AND name = ?').run(clubId, owner);
    const left: any = this.db.prepare('SELECT COUNT(*) AS n FROM club_members WHERE club_id = ?').get(clubId);
    if (Number(left.n) === 0) {
      this.db.prepare('DELETE FROM clubs WHERE id = ?').run(clubId);
      return { removed: true, clubDeleted: true };
    }
    return { removed: true, clubDeleted: false };
  }

  /** 公會清單/搜尋（6440 翻頁/6444 搜尋共用；r161：name 過濾——6444＝搜尋 by 名稱、
   *  6440 kind1/2 名稱欄＝this+301 當前搜尋字串（r76 RE）；filter 空字串＝全清單。
   *  r162：LIKE 萬用字元逸出——原廠 C 端＝字面子串比對（client 搜尋 '%','_' 須按
   *  字面解讀，非 SQL 萬用字元）；ESCAPE '\' 對齊語意。 */
  clubSearch(filter?: string): ClubSearch[] {
    if (filter && filter.length > 0) {
      const esc = filter.replace(/[\\%_]/g, (ch) => '\\' + ch);
      return this.db.prepare(
        'SELECT c.id, c.name, COUNT(m.char_id) AS n FROM clubs c ' +
        'LEFT JOIN club_members m ON m.club_id = c.id ' +
        'WHERE c.name LIKE \'%\' || ? || \'%\' ESCAPE \'\\\' GROUP BY c.id ORDER BY c.id',
      ).all(esc).map((r: any) => ({ id: Number(r.id), name: String(r.name), count: Number(r.n) }));
    }
    return this.db.prepare(
      'SELECT c.id, c.name, COUNT(m.char_id) AS n FROM clubs c ' +
      'LEFT JOIN club_members m ON m.club_id = c.id GROUP BY c.id ORDER BY c.id',
    ).all().map((r: any) => ({ id: Number(r.id), name: String(r.name), count: Number(r.n) }));
  }

  // ---------- r148 tournament_teams（8367 隊伍持久化；schema v6） ----------

  /** 讀全部隊伍（idx 序；members 由 JSON 還原）——tournament.ts 模組初始化載入。 */
  tournamentTeams(): TourTeam[] {
    return this.db.prepare(
      'SELECT key, idx, f2, name, f48, f52, f56, members FROM tournament_teams ORDER BY idx, key',
    ).all().map((r: any) => ({
      key: Number(r.key), idx: Number(r.idx), f2: Number(r.f2), name: String(r.name),
      f48: Number(r.f48), f52: Number(r.f52), f56: Number(r.f56),
      members: JSON.parse(String(r.members)) as TourTeam['members'],
    }));
  }

  /** upsert 單隊（8368 建隊／8369·8374 加入／8411 退出／8389 改名後呼叫；8391 密碼不落盤＝r144 釘死行為）。 */
  saveTournamentTeam(t: TourTeam): void {
    this.db.prepare(
      'INSERT INTO tournament_teams(key, idx, f2, name, f48, f52, f56, members) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?) ' +
      'ON CONFLICT(key) DO UPDATE SET idx=excluded.idx, f2=excluded.f2, name=excluded.name, ' +
      'f48=excluded.f48, f52=excluded.f52, f56=excluded.f56, members=excluded.members',
    ).run(t.key, t.idx, t.f2, t.name, t.f48, t.f52, t.f56, JSON.stringify(t.members));
  }

  /** 3408 51B 不透明記錄（§9.1/r42）——name 取自 friends 表第 i 列。 */
  friendRecord(i: number): Uint8Array {
    const r: any = this.db.prepare('SELECT name FROM friends ORDER BY rowid LIMIT 1 OFFSET ?').get(i);
    const rec = new Uint8Array(51);
    rec[0] = i + 1;
    rec.set(new TextEncoder().encode(r ? String(r.name) : `friend${i + 1}`), 4);
    return rec;
  }

  // ---------- r71 P0-2：accounts / characters / sessions 持久化 ----------

  /** 登入 upsert：cert 區塊原樣保存（schema cert_blob 註＝205B，1031 實送 172B 同為原樣）；回傳 account id。 */
  upsertAccount(loginName: string, certBlob: Uint8Array, ip: string): number {
    this.db.prepare(
      `INSERT INTO accounts(login_name, cert_blob, last_ip, created_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(login_name) DO UPDATE SET cert_blob = excluded.cert_blob, last_ip = excluded.last_ip`,
    ).run(loginName, certBlob, ip, Date.now());
    const r = this.db.prepare('SELECT id FROM accounts WHERE login_name = ?').get(loginName) as any;
    return Number(r.id);
  }

  /** 角色按名 upsert（MVP 每帳號同名單角；新角帶 seed 預設值）；回傳 character id。 */
  upsertCharacter(name: string, accountId: number, level = 1): number {
    this.db.prepare(
      `INSERT OR IGNORE INTO characters(account_id, name, level, points, cash, stats_json, flags_json)
       VALUES (?, ?, ?, 100000, 0, ?, ?)`,
    ).run(accountId, name, level, JSON.stringify(MVP_PROFILE), JSON.stringify(MVP_FLAGS));
    const r = this.db.prepare('SELECT id FROM characters WHERE name = ?').get(name) as any;
    return Number(r.id);
  }

  /** 登入建 session 列（診斷/回溯用；state='online'）。
   *  r166 P2-17: **插入後淘汰舊 closed 列**——sessions 是唯一無界成長表（每 login
   *  一列、closeSession 只 UPDATE state），長時運行無界；淘汰僅針對非 online 列
   *  （alive-kick 依賴 online 列 last_alive_at）保最新 SESSIONS_CAP。 */
  insertSession(sessionId: string, accountId: number, charId: number, ip: string): void {
    this.db.prepare(
      'INSERT OR REPLACE INTO sessions(session_id, account_id, char_id, ip, last_alive_at, state) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(sessionId, accountId, charId, ip, Date.now(), 'online');
    this.pruneSessions();
  }

  /** r166 P2-17: sessions 保留上限（rowid 序保最新；online 列永不淘汰）。 */
  static readonly SESSIONS_CAP = 500;
  private pruneSessions(): void {
    this.db.prepare(
      `DELETE FROM sessions WHERE state != 'online' AND session_id NOT IN ` +
      `(SELECT session_id FROM sessions WHERE state != 'online' ORDER BY rowid DESC LIMIT ${Store.SESSIONS_CAP})`,
    ).run();
  }

  /** ALIVE echo 時更新 last_alive_at（router onAliveTouch hook 呼叫）。 */
  touchSession(sessionId: string): void {
    this.db.prepare('UPDATE sessions SET last_alive_at = ? WHERE session_id = ?').run(Date.now(), sessionId);
  }

  /** 連線關閉（含踢除）→ state 收尾。 */
  closeSession(sessionId: string, state = 'closed'): void {
    this.db.prepare('UPDATE sessions SET state = ? WHERE session_id = ?').run(state, sessionId);
  }

    // ---------- r73 P1-6：friend_edges（owner 維度好友/黑名單邊；6335/6347/6349 寫入） ----------

  /** 某角色的 edge 清單（kind→status 直映：1=好友/4=黑名單，與 6300 type 分派一致）。 */
  friendEdges(owner: string): FriendInfo[] {
    return this.db.prepare(
      'SELECT peer, kind, level, range_id FROM friend_edges WHERE owner = ? ORDER BY rowid',
    ).all(owner).map((r: any) => ({
      name: String(r.peer), status: Number(r.kind), online: 0,
      icon: 0, level: Number(r.level), rangeId: Number(r.range_id),
    }));
  }

  /** 6300/6385 名單來源：有 edge 用真資料；無 edge 回退全域示範名單（friends 表 seed）。 */
  friendListOf(owner: string): FriendInfo[] {
    const edges = this.friendEdges(owner);
    return edges.length > 0 ? edges : this.friends();
  }

  /** 新增/更新 edge（6335 重加即解除黑名單——upsert kind=1，對應 client sub_5B71C0 內建 un-blacklist）。 */
  upsertFriendEdge(owner: string, peer: string, kind: 1 | 4, level: number, rangeId = 1): void {
    this.db.prepare(
      `INSERT INTO friend_edges(owner, peer, kind, level, range_id, created_at) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(owner, peer) DO UPDATE SET kind = excluded.kind, level = excluded.level,
                                              range_id = excluded.range_id`,
    ).run(owner, peer, kind, level, rangeId, Date.now());
  }

  /** 刪除 edge；回傳是否真的有刪到（6349/6347 對端清民用）。 */
  deleteFriendEdge(owner: string, peer: string): boolean {
    const r = this.db.prepare('DELETE FROM friend_edges WHERE owner = ? AND peer = ?')
      .run(owner, peer);
    return Number(r.changes) > 0;
  }

  /** 角色等級（6344/6346 result=2 攜帶值）；無此角色 → null（呼叫端給 1）。 */
  characterLevel(name: string): number | null {
    const r: any = this.db.prepare('SELECT level FROM characters WHERE name = ?').get(name);
    return r ? Number(r.level) : null;
  }

  /** r74 P0-5：32118 錯誤回報落盤（in-memory ring 的持久鏡像；cap 100 保留最新）。 */
  recordErrReport(op: number, sent: number, wsaErr: number): void {
    this.db.prepare('INSERT INTO err_reports(at, op, sent, wsa_err) VALUES (?, ?, ?, ?)')
      .run(Date.now(), op, sent, wsaErr);
    this.db.prepare(
      `DELETE FROM err_reports WHERE rowid NOT IN (SELECT rowid FROM err_reports ORDER BY rowid DESC LIMIT ${config.ringCap})`,
    ).run();
  }

  errReports(): { at: number; op: number; sent: number; wsaErr: number }[] {
    return this.db.prepare('SELECT at, op, sent, wsa_err FROM err_reports ORDER BY rowid')
      .all().map((r: any) => ({
        at: Number(r.at), op: Number(r.op), sent: Number(r.sent), wsaErr: Number(r.wsa_err),
      }));
  }

  /** r80 P1-11：7072 驗證違規落盤（anticheat_reports；cap 100 保留最新，同 err_reports）。 */
  recordAnticheat(user: string, kind: string, detail: string): void {
    this.db.prepare('INSERT INTO anticheat_reports(at, user, kind, detail) VALUES (?, ?, ?, ?)')
      .run(Date.now(), user, kind, detail);
    this.db.prepare(
      `DELETE FROM anticheat_reports WHERE rowid NOT IN (SELECT rowid FROM anticheat_reports ORDER BY rowid DESC LIMIT ${config.ringCap})`,
    ).run();
  }

  anticheatReports(): { at: number; user: string; kind: string; detail: string }[] {
    return this.db.prepare('SELECT at, user, kind, detail FROM anticheat_reports ORDER BY rowid')
      .all().map((r: any) => ({
        at: Number(r.at), user: String(r.user), kind: String(r.kind), detail: String(r.detail),
      }));
  }

  // ---------- r64: match_results（8499 比賽結束落庫；schema 該表首次啟用） ----------

  static readonly MATCH_CAP = 50;

  /** 比賽結束 → INSERT match_results；replay_blob = **FSRE 容器**（內部儲存格式，非 wire）：
   *  **v2（r88）**＝`[u32 'FSRE'=0x45525346][u32 ver=2][u32 count]`＋count×
   *  `[u32 op][u32 time][u32 len][payload]`（time＝相對節奏用 ms 時戳；v1（r64–r87，無 time 欄）
   *  由 parseFsre 版本分派向後相容）——幀來源＝RoomManager playing 期 broadcast 鏡像（8304/
   *  8072/8499 前 playing 幀等）＋觀戰 9004 上傳（r84；time＝client GetTickCount 差值）。
   *  cap：保留最新 MATCH_CAP 列（超出刪最舊）。回傳新列 id。 */
  recordMatchResult(roomKey: number, mode: number, scoreA: number, scoreB: number,
                    frames: { op: number; payload: Uint8Array; time?: number }[]): number {
    let size = 12;
    for (const f of frames) size += 12 + f.payload.length;
    const blob = new Uint8Array(size);
    const dv = new DataView(blob.buffer);
    dv.setUint32(0, 0x45525346, true);              // 'FSRE' LE
    dv.setUint32(4, 2, true);                       // version (r88: per-frame time)
    dv.setUint32(8, frames.length, true);
    let off = 12;
    for (const f of frames) {
      dv.setUint32(off, f.op, true);
      dv.setUint32(off + 4, f.time ?? 0, true);
      dv.setUint32(off + 8, f.payload.length, true);
      blob.set(f.payload, off + 12);
      off += 12 + f.payload.length;
    }
    const r = this.db.prepare(
      'INSERT INTO match_results(room_id, played_at, mode, score_a, score_b, replay_blob) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(roomKey, Date.now(), mode, scoreA, scoreB, blob);
    this.db.prepare(
      `DELETE FROM match_results WHERE id NOT IN
       (SELECT id FROM match_results ORDER BY played_at DESC, id DESC LIMIT ${Store.MATCH_CAP})`,
    ).run();
    return Number(r.lastInsertRowid);
  }

  /** 查戰績（blob 解出 FSRE header 驗證＋幀數）；含 frames 欄＝解碼後幀陣列（v2 含 time）。 */
  matchResults(): { id: number; roomId: number; mode: number; scoreA: number; scoreB: number;
    frames: { op: number; payload: Uint8Array; time: number }[] }[] {
    return this.db.prepare(
      'SELECT id, room_id, mode, score_a, score_b, replay_blob FROM match_results ORDER BY id',
    ).all().map((r: any) => ({
      id: Number(r.id), roomId: Number(r.room_id), mode: Number(r.mode),
      scoreA: Number(r.score_a), scoreB: Number(r.score_b),
      frames: this.parseFsre(new Uint8Array(r.replay_blob), Number(r.id)),
    }));
  }

  /** r85 P2-15: 單列戰績（replay 回放器取材；id 不存在 → undefined）。 */
  matchResult(id: number): { roomId: number; mode: number; scoreA: number; scoreB: number;
    frames: { op: number; payload: Uint8Array; time: number }[] } | undefined {
    const r: any = this.db.prepare(
      'SELECT room_id, mode, score_a, score_b, replay_blob FROM match_results WHERE id = ?',
    ).get(id);
    if (!r) return undefined;
    return { roomId: Number(r.room_id), mode: Number(r.mode),
      scoreA: Number(r.score_a), scoreB: Number(r.score_b),
      frames: this.parseFsre(new Uint8Array(r.replay_blob), id) };
  }

  /** FSRE 容器 decode（r64 編碼鏡像；r85 提取共用；r88 版本分派）：[u32 'FSRE'][u32 ver]
   *  [u32 count]＋count×（ver1：[u32 op][u32 len][payload]／ver2：[u32 op][u32 time]
   *  [u32 len][payload]）——magic 驗證、幀序保留；v1 幀 time=0。 */
  private parseFsre(blob: Uint8Array, rowId: number):
      { op: number; payload: Uint8Array; time: number }[] {
    const dv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
    if (dv.getUint32(0, true) !== 0x45525346) throw new Error(`bad replay magic @${rowId}`);
    const ver = dv.getUint32(4, true);
    const n = dv.getUint32(8, true);
    const frames: { op: number; payload: Uint8Array; time: number }[] = [];
    let off = 12;
    for (let i = 0; i < n; i++) {
      const op = dv.getUint32(off, true);
      const time = ver >= 2 ? dv.getUint32(off + 4, true) : 0;
      const len = dv.getUint32(off + (ver >= 2 ? 8 : 4), true);
      const hoff = off + (ver >= 2 ? 12 : 8);
      frames.push({ op, payload: blob.slice(hoff, hoff + len), time });
      off = hoff + len;
    }
    return frames;
  }

}

/** MVP 共用單例（handler 直接 import；測試用 Store.openInMemory() 自建）。
 *  r71 P0-1：設 DB_PATH → 檔案 db（空庫自動灌種子）；未設 → :memory:（測試/冒煙預設，零副作用）。 */
export const store = config.dbPath ? Store.open(config.dbPath) : Store.openInMemory();
