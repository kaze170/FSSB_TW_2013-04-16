// Guild-family tests (§13.4 item 12): builders + 6440/6444/6450/6452 flows.
// Run: node --experimental-strip-types server/src/test-guild.ts
import { Router } from './handlers/router.ts';
import { RoomManager } from './state/rooms.ts';
import { roomHandlers } from './handlers/lobby.ts';
import {
  build6441, build6443, build6446, build6451, build6453, build6457, build6009,
} from './handlers/guild.ts';
import { MVP_CLUB, MVP_CLUB_SEARCH } from './state/seed.ts';
import { makeClient, login, assert, finish, type TestClient } from './test-support.ts';


function unitTests(): void {
  const m = MVP_CLUB.members;
  {
    const f = build6441(m, MVP_CLUB.notice);
    assert(f.length === 1 + 45 * 3 + 1 + MVP_CLUB.notice.length,
      `6441 3 members = ${1 + 135 + 1 + 17}B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(f[0] === 3, '6441 n=3');
    assert(dv.getUint32(1, true) === 1, '6441 rec0 id@1');
    assert(new TextDecoder().decode(f.slice(5, 12)).replace(/\0+$/, '') === 'Leader1', '6441 rec0 name@5');
    assert(dv.getUint32(22, true) === 1, '6441 rec0 grade@22');
    assert(f[26] === 0, '6441 rec0 nicklen@26');
    const tail = 1 + 135;
    assert(f[tail] === MVP_CLUB.notice.length, '6441 notice len@tail');
    assert(new TextDecoder().decode(f.slice(tail + 1)) === MVP_CLUB.notice, '6441 notice text');
  }
  {
    const f = build6443(MVP_CLUB_SEARCH, '');
    assert(f.length === 1 + 26 + 1, `6443 1 record len=0 = 28B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint32(1, true) === 42 && dv.getUint32(22, true) === 3, '6443 rec id=42 count=3');
    assert(f[26] === 0, '6443 rec strlen=0');
  }
  {
    const f = build6446(0, 42, 'MyClub', 3, 'Leader1', MVP_CLUB.notice);
    // 1+4+17+4+15+1+4+4(u8×4) + (1+17 notice) + (1+0) + 1 + 1 = 71
    assert(f.length === 54 + MVP_CLUB.notice.length, `6446 kind0 = 54+notice (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(f[0] === 0 && dv.getUint32(1, true) === 42, '6446 kind=0 clubId=42');
    assert(new TextDecoder().decode(f.slice(5, 11)).replace(/\0+$/, '') === 'MyClub', '6446 name@5');
    assert(dv.getUint32(22, true) === 3, '6446 memberCount@22');
    assert(new TextDecoder().decode(f.slice(26, 33)).replace(/\0+$/, '') === 'Leader1', '6446 leader@26');
    const nOff = 50;
    assert(f[nOff] === MVP_CLUB.notice.length, '6446 notice len@50');
  }
  {
    const f = build6446(1, 42, 'MyClub', 3, 'Leader1', '');
    assert(f.length === 74, `6446 kind1 = 74B (got ${f.length})`);
  }
  assert(build6451('Alice', 1).length === 16, '6451 = 16B');
  assert(build6453().length === 0, '6453 empty');
  assert(build6457(0).length === 1, '6457 = 1B');
  {
    const f = build6009(1, 'Alice', 42);
    assert(f.length === 39, `6009 = 39B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getInt32(0, true) === 1, '6009 result@0');
    assert(new TextDecoder().decode(f.slice(4, 9)).replace(/\0+$/, '') === 'Alice', '6009 name@4');
    assert(dv.getUint32(35, true) === 42, '6009 clubId@35');
  }
}


let GUILD_ID = 0;

async function main(): Promise<void> {
  unitTests();

  const mgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
  const allSessions = new Set<any>();
  const router = new Router().register(roomHandlers(mgr, allSessions));
  const A = makeClient(router, { register: allSessions });
  login(A, 'Alice');
  A.sendRaw(3001);

  // 6440 → 6446 + 6441
  {
    const before = A.got.length;
    A.sendRaw(6440, new Uint8Array([42, 0, 0, 0, 0, 0]));
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6446, 6441]), `A 6440 ops=${JSON.stringify(ops)}`);
    const info = A.got[before].payload;
    assert(info.length === 54 + MVP_CLUB.notice.length, `6446 len (got ${info.length})`);
    const list = A.got[before + 1].payload;
    assert(list[0] === 3, '6441 n=3');
  }
  // 6444 → 6443
  {
    const before = A.got.length;
    A.sendRaw(6444, new Uint8Array([0, 0, 0, 0]));
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6443]), `A 6444 ops=${JSON.stringify(ops)}`);
  }
  // 6456 → 6446 + 6441（r76：我的公會資訊刷新，未入會 → seed 展示會）
  {
    const before = A.got.length;
    A.sendRaw(6456);
    assert(A.got.slice(before).map((f) => f.opcode).join(',') === '6446,6441', 'A 6456 ops=6446,6441');
  }
  // 6450（r76 建會）→ 6451(name,1) + 6009(1, name, newId)；clubs 落庫
  {
    const before = A.got.length;
    const url = new TextEncoder().encode('www');
    const intro = new TextEncoder().encode('good one');
    const p = new Uint8Array(19 + url.length + 1 + intro.length);
    p.set(new TextEncoder().encode('MyGuild'), 0);       // char17 name
    p[17] = 1;                                            // jointype=1 公開
    p[18] = url.length;                                   // url len
    p.set(url, 19);                                       // url
    p[19 + url.length] = intro.length;                    // intro len
    p.set(intro, 20 + url.length);                        // intro
    A.sendRaw(6450, p);
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6451, 6009]), `A 6450 ops=${JSON.stringify(ops)}`);
    const r1 = A.got[before].payload;
    assert(new TextDecoder().decode(r1.slice(0, 7)).replace(/\0+$/, '') === 'MyGuild' && r1[15] === 1,
      '6451 [MyGuild][1]');
    const dv9 = new DataView(A.got[before + 1].payload.buffer, A.got[before + 1].payload.byteOffset, 39);
    assert(dv9.getInt32(0, true) === 1
      && new TextDecoder().decode(A.got[before + 1].payload.slice(4, 11)).replace(/\0+$/, '') === 'MyGuild',
      '6009 result=1 name=MyGuild');
    GUILD_ID = dv9.getUint32(35, true);
    assert(GUILD_ID > 42, `6009 clubId=${GUILD_ID} (new club > seed 42)`);
  }
  // 6440 after create → myClub = MyGuild（id/會長/人數）
  {
    const before = A.got.length;
    A.sendRaw(6440, new Uint8Array([GUILD_ID, 0, 0, 0, 0, 0]));
    const info = A.got[before].payload;
    const dv = new DataView(info.buffer, info.byteOffset, info.byteLength);
    assert(dv.getUint32(1, true) === GUILD_ID, '6446 clubId=new');
    assert(new TextDecoder().decode(info.slice(5, 12)).replace(/\0+$/, '') === 'MyGuild',
      '6446 name=MyGuild');
    assert(dv.getUint32(22, true) === 1, '6446 memberCount=1');
    const list = A.got[before + 1].payload;
    assert(list[0] === 1, `6441 n=1 (got ${list[0]})`);
  }
  // 6444 with search name → 6443 含兩會（seed + MyGuild）
  {
    const before = A.got.length;
    A.sendRaw(6444, Uint8Array.of(7, ...new TextEncoder().encode('MyGuild')));
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6443]), `A 6444 ops=${JSON.stringify(ops)}`);
    assert(A.got[before].payload[0] === 2, `6443 n=2 (got ${A.got[before].payload[0]})`);
  }
  // 6452 退會（r76 落庫）→ 6457 kind0；唯一成員離開 → 會刪除；6440 回退 seed
  {
    const before = A.got.length;
    A.sendRaw(6452);
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6457]), `A 6452 ops=${JSON.stringify(ops)}`);
    assert(A.got[before].payload[0] === 0, '6457 kind=0');
    const before2 = A.got.length;
    A.sendRaw(6440, new Uint8Array([42, 0, 0, 0, 0, 0]));
    const dv = new DataView(A.got[before2].payload.buffer, A.got[before2].payload.byteOffset, 54);
    assert(dv.getUint32(1, true) === 42 && dv.getUint32(22, true) === 3,
      '6440 after leave -> seed MyClub 42 n=3');
    const before3 = A.got.length;
    A.sendRaw(6444, Uint8Array.of(7, ...new TextEncoder().encode('MyGuild')));
    assert(A.got[before3].payload[0] === 1, '6443 after leave -> n=1 (club deleted)');
  }

  // ---------- r158 guild 深挖矩陣：reject 邊界＋同名雙建＋多重會籍 ----------
  {
    // 6450 空名（17×\0＋jointype）→ rejected 零回幀
    const before = A.got.length;
    A.sendRaw(6450, new Uint8Array(18));
    assert(A.got.length === before, '6450 empty name = rejected (no reply)');
    // 6450 short（10B <17B name 欄）→ rejected 零回幀
    A.sendRaw(6450, new Uint8Array(10));
    assert(A.got.length === before, '6450 short 10B = rejected (no reply)');
    // 同名雙建：clubs.name 無 UNIQUE → 同名兩會 id 相鄰（MAX+1）；雙重會籍成立
    function mk18(name: string): Uint8Array {
      const p = new Uint8Array(18);
      p.set(new TextEncoder().encode(name), 0);
      p[17] = 1;
      return p;
    }
    const c1 = A.got.length;
    A.sendRaw(6450, mk18('G2a'));
    const id1 = new DataView(A.got[c1 + 1].payload.buffer, A.got[c1 + 1].payload.byteOffset, 39).getUint32(35, true);
    A.sendRaw(6450, mk18('G2a'));
    const id2 = new DataView(A.got[A.got.length - 1].payload.buffer, A.got[A.got.length - 1].payload.byteOffset, 39).getUint32(35, true);
    assert(id2 === id1 + 1, `same-name create ids adjacent (${id2} = ${id1}+1)`);
    // 6440 → latest 會籍勝出（rowid DESC LIMIT 1）
    A.sendRaw(6440, new Uint8Array([id2 & 0xff, id2 >> 8, 0, 0, 0, 0]));
    let dv = new DataView(A.got[A.got.length - 2].payload.buffer, A.got[A.got.length - 2].payload.byteOffset, 54);
    assert(dv.getUint32(1, true) === id2, '6440 after 2nd create -> latest club wins');
    // 退最新 → 舊會籍浮出（多會籍殘留面）
    A.sendRaw(6452);
    assert(A.got[A.got.length - 1].opcode === 6457, '6452 leave latest -> 6457');
    A.sendRaw(6440, new Uint8Array([id1 & 0xff, id1 >> 8, 0, 0, 0, 0]));
    dv = new DataView(A.got[A.got.length - 2].payload.buffer, A.got[A.got.length - 2].payload.byteOffset, 54);
    assert(dv.getUint32(1, true) === id1, '6440 after leave -> older membership surfaces');
    // 退舊會（唯一成員）→ 會刪除；搜尋回到 seed-only
    A.sendRaw(6452);
    assert(A.got[A.got.length - 1].opcode === 6457, '6452 leave older -> 6457');
    const before4 = A.got.length;
    A.sendRaw(6444, Uint8Array.of(3, ...new TextEncoder().encode('G2a')));
    assert(A.got[before4].payload[0] === 1, '6443 after both leaves -> n=1 (both deleted)');
    // 無會籍 6452 → removed=false 仍回 6457 kind0（r76 語義釘死）
    A.sendRaw(6452);
    const last = A.got[A.got.length - 1];
    assert(last.opcode === 6457 && last.payload[0] === 0, '6452 no-membership -> still 6457 kind0');
  }

finish('GUILD');
}
await main();
