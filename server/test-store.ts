// Unit tests for the SQLite store (r63 repository + r64 match_results persistence).
// Run: node --experimental-strip-types test-store.ts   (from server/)
import { Store, store } from './src/state/store.ts';
import { mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}

function main(): void {
  // --- singleton + in-memory store: seed shapes mirror seed.ts constants ---
  const st = Store.openInMemory();
  assert(store !== st, 'store singleton separate from test instance');
  assert(JSON.stringify(st.servers()) === JSON.stringify([{ serverId: 1, load: 10 }, { serverId: 2, load: 5 }]),
    `servers=${JSON.stringify(st.servers())}`);
  assert(st.channels().length === 7 && st.channels()[4].val === -1, 'channels 7 rows, idx4 val=-1');
  assert(st.flags().length === 7 && st.flags().every((v) => v === 0), 'flags 7×0');
  assert(st.profile().base.length === 12 && st.profile().equip.length === 14 && st.profile().train.length === 14,
    'profile 12/14/14');
  const fr = st.friends();
  assert(fr.length === 2 && fr[0].name === 'friend1' && fr[0].status === 1 && fr[0].online === 1
    && fr[1].status === 1 && fr[1].online === 0, `friends=${JSON.stringify(fr)}`);
  assert(st.ranges().length === 2 && st.ranges()[1].lo === 11, 'ranges 2 rows');
  assert(st.mails().length === 4 && st.mails()[2].gift?.length === 2 && st.mails()[2].giftFields?.length === 6,
    'mails 4 rows (gift mail #3)');
  assert(st.mails()[3].clubId === 42 && st.mails()[3].from === 'MyClub',
    'mails: r93 club mail #4 (clubId=42)');
  assert(!!st.clubMailById(4) && st.clubMailById(4)!.clubId === 42
    && st.clubMailById(4)!.text === 'Welcome to MyClub!',
    'clubMailById(4) lookup');
  assert(st.clubMailById(1) === undefined, 'clubMailById: text mail not a club mail');
  const club = st.club();
  assert(club.clubId === 42 && club.name === 'MyClub' && club.leader === 'Leader1'
    && club.members.length === 3 && club.members[0].grade === 1, `club=${club.name}`);
  assert(JSON.stringify(st.clubSearch()) === JSON.stringify([{ id: 42, name: 'MyClub', count: 3 }]),
    `clubSearch=${JSON.stringify(st.clubSearch())}`);
  assert(Buffer.from(st.friendRecord(0)).subarray(4, 11).toString('latin1') === 'friend1',
    'friendRecord(0) name from friends table');

  // --- r64: recordMatchResult — FSRE container roundtrip ---
  const frames = [
    { op: 8304, payload: new Uint8Array(12).fill(1) },
    { op: 8072, payload: new Uint8Array(0) },
    { op: 8064, payload: new Uint8Array(5).fill(7) },
  ];
  const id1 = st.recordMatchResult(9, 4, 21, 14, frames);
  const rows = st.matchResults();
  assert(rows.length === 1 && rows[0].id === id1, `one row id=${id1}`);
  assert(rows[0].roomId === 9 && rows[0].mode === 4 && rows[0].scoreA === 21 && rows[0].scoreB === 14,
    `row fields=${JSON.stringify(rows[0])}`);
  assert(rows[0].frames.length === 3 && rows[0].frames[0].op === 8304
    && rows[0].frames[0].payload.length === 12 && rows[0].frames[2].op === 8064
    && rows[0].frames[2].payload[0] === 7, 'FSRE blob roundtrip (ops + payloads intact)');
  const id0 = st.recordMatchResult(1, 1, 0, 0, []);   // empty match (no playing frames)
  assert(st.matchResults().length === 2 && st.matchResults()[1].frames.length === 0, 'empty-frames row ok');

  // --- r88: FSRE v2 per-frame time + v1 backward compat ---
  const vframes = [
    { op: 8304, payload: new Uint8Array(12).fill(2), time: 1000 },
    { op: 8064, payload: new Uint8Array(1).fill(9), time: 1250 },
  ];
  const idv = st.recordMatchResult(55, 1, 3, 2, vframes);
  const vrow = st.matchResult(idv)!;
  assert(vrow.frames.length === 2 && vrow.frames[0].time === 1000 && vrow.frames[1].time === 1250,
    'FSRE v2: per-frame time roundtrip');
  const v1 = new Uint8Array(12 + 8 + 3);
  const vdv = new DataView(v1.buffer);
  vdv.setUint32(0, 0x45525346, true); vdv.setUint32(4, 1, true); vdv.setUint32(8, 1, true);
  vdv.setUint32(12, 8064, true); vdv.setUint32(16, 3, true);
  v1.set(new Uint8Array([1, 2, 3]), 20);
  (st as any).db.prepare(
    'INSERT INTO match_results(room_id, played_at, mode, score_a, score_b, replay_blob) VALUES (?,?,?,?,?,?)',
  ).run(66, Date.now(), 1, 0, 0, v1);
  const v1row = st.matchResults().find((r) => r.roomId === 66)!;
  assert(!!v1row && v1row.frames.length === 1 && v1row.frames[0].op === 8064 &&
    v1row.frames[0].time === 0 &&
    Buffer.from(v1row.frames[0].payload).equals(Buffer.from([1, 2, 3])),
    'FSRE v1 blob backward-compatible decode (time=0)');

  // --- r64: cap — keep newest 50 ---
  for (let i = 0; i < 60; i++) st.recordMatchResult(100 + i, 1, i, 0, [{ op: 8064, payload: new Uint8Array(0) }]);
  const capped = st.matchResults();
  assert(capped.length === Store.MATCH_CAP, `cap ${capped.length} rows`);
  assert(capped[capped.length - 1].roomId === 159 && capped[0].roomId === 110,
    `newest kept roomId=${capped[capped.length - 1].roomId}, oldest evicted (first now 110)`);
  assert(id1 < capped[0].id, 'early rows evicted by cap');

  // --- r166 P2-17: sessions cap（唯一無界成長表——每 login 一列；淘汰僅非 online 列） ---
  {
    const sdb = Store.openInMemory();
    for (let i = 0; i < 520; i++) {
      sdb.insertSession(`sx${i}`, 0, 1, '127.0.0.1');
      sdb.closeSession(`sx${i}`);
    }
    sdb.insertSession('sx-live', 0, 1, '127.0.0.1');   // online 列不淘汰
    const n = (sdb as any).db.prepare('SELECT COUNT(*) AS n FROM sessions').get() as any;
    assert(Number(n.n) === Store.SESSIONS_CAP + 1,
      `sessions capped ${Store.SESSIONS_CAP}+1 online (got ${n.n})`);
    const live = (sdb as any).db.prepare(
      'SELECT state FROM sessions WHERE session_id = ?').get('sx-live') as any;
    assert(!!live && live.state === 'online', 'r166 online row never evicted');
    const newest = (sdb as any).db.prepare(
      "SELECT session_id AS id FROM sessions WHERE state != 'online' ORDER BY rowid DESC LIMIT 1").get() as any;
    assert(newest.id === 'sx519', `r166 newest closed retained (got ${newest.id})`);
    const oldest = (sdb as any).db.prepare(
      "SELECT session_id AS id FROM sessions WHERE state != 'online' ORDER BY rowid ASC LIMIT 1").get() as any;
    assert(oldest.id === 'sx20', `r166 oldest closed evicted (rowid keeps 500; got ${oldest.id})`);
    sdb.close();
  }

  // --- r71 P0-1/P0-2: file-db mode + account/character/session persistence ---
  const dir = mkdtempSync(join(tmpdir(), 'fsstore-'));
  const fdb = Store.open(join(dir, 'freestyle.db'));
  const acc1 = fdb.upsertAccount('PersistUser', new Uint8Array(172).fill(7), '127.0.0.1');
  const chr1 = fdb.upsertCharacter('PersistUser', acc1);
  fdb.insertSession('s1', acc1, chr1, '127.0.0.1');
  fdb.touchSession('s1');
  fdb.closeSession('s1');
  fdb.recordMatchResult(5, 4, 9, 9, []);
  fdb.close();
  const fdb2 = Store.open(join(dir, 'freestyle.db'));
  assert(fdb2.upsertAccount('PersistUser', new Uint8Array(172), '1.2.3.4') === acc1,
    'file db: account id stable across reopen (upsert, not insert)');
  assert(fdb2.upsertCharacter('PersistUser', acc1) === chr1,
    'file db: character id stable across reopen (INSERT OR IGNORE)');
  assert(fdb2.matchResults().length === 1, 'file db: match_results persisted');
  // seed NOT re-applied on reopen (friends still 2 rows)
  assert(fdb2.friends().length === 2, 'file db: seed not re-applied on reopen (friends=2)');
  // r73/r74: schema v4 tables (friend_edges write ops + err_reports persistence) survive reopen
  fdb2.upsertFriendEdge('PersistUser', 'friend2', 1, 3, 1);
  assert(fdb2.friendEdges('PersistUser').length === 1 && fdb2.friendEdges('PersistUser')[0].name === 'friend2',
    'friend_edges: upsert + read');
  assert(fdb2.deleteFriendEdge('PersistUser', 'friend2') === true && fdb2.friendEdges('PersistUser').length === 0,
    'friend_edges: delete returns changed=true');
  assert(fdb2.characterLevel('PersistUser') === 1 && fdb2.characterLevel('nobody') === null,
    'characterLevel: known name → level, unknown → null');
  fdb2.recordErrReport(8064, 24, 10054);
  fdb2.recordErrReport(6022, 8, 0);
  fdb2.close();
  const fdb3 = Store.open(join(dir, 'freestyle.db'));
  const rr = fdb3.errReports();
  assert(rr.length === 2 && rr[0].op === 8064 && rr[1].wsaErr === 0, 'err_reports persisted across reopen');
  // r149：v6 tournament_teams 自癒——刪空 team 列（模擬 r148 前舊庫）→ reopen 自動補種；
  // 其他表（friends）不重灌。無此閘：tournament.ts module load `teams[0].key` TypeError 崩潰
  {
    const raw = new DatabaseSync(join(dir, 'freestyle.db'));
    raw.exec('DELETE FROM tournament_teams');
    raw.close();
    const fdb4 = Store.open(join(dir, 'freestyle.db'));
    const tt = fdb4.tournamentTeams();
    assert(tt.length === 2 && tt[0].name === 'TeamAlpha' && tt[1].name === 'TeamBravo',
      `tournament_teams self-heal on legacy db (got ${tt.length} rows)`);
    assert(fdb4.friends().length === 2, 'legacy self-heal touches only tournament_teams (friends untouched)');
    fdb4.close();
  }
  fdb3.close();

  // r104: insertMail id = smallest free in 1..255 (u8 載體) — hole reuse；滿盒 → -1
  // （舊 MAX+1 回繞 1 會撞 PK → UNIQUE 例外＝server 崩潰向量，r104 實證後修）
  const mdb = Store.openInMemory();
  for (const m of mdb.mailsFor('seed')) mdb.deleteMail(m.id);   // clear seed mails (ids 1-4)
  const ids: number[] = [];
  for (let i = 0; i < 255; i++) ids.push(mdb.insertMail('f', 'm' + i, 'b', 'r'));
  assert(ids[0] === 1 && ids[254] === 255, 'insertMail: ids 1..255 sequential when empty');
  assert(mdb.insertMail('f', 'full', 'b') === -1, 'insertMail: box full (255) -> -1, no throw');
  mdb.deleteMail(7);
  assert(mdb.insertMail('f', 'reuse', 'b') === 7, 'insertMail: hole reuse after delete (smallest free)');
  mdb.deleteMail(1); mdb.deleteMail(255);
  assert(mdb.insertMail('f', 'low', 'b') === 1, 'insertMail: prefers lowest hole (1)');
  assert(mdb.insertMail('f', 'high', 'b') === 255, 'insertMail: next hole (255)');
  assert(mdb.insertMail('f', 'again', 'b') === -1, 'insertMail: full again -> -1');

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL STORE TESTS PASSED');
}

main();
