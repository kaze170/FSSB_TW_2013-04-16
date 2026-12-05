// Friend-family tests (§13.4 item 10 + r73 P1-6): builder byte-exactness +
// 6067/6385 window flows + 6335/6347/6349 write ops with edge persistence + peer pushes.
// Run: node --experimental-strip-types server/src/test-friend.ts
import { Router } from './handlers/router.ts';
import { RoomManager } from './state/rooms.ts';
import { roomHandlers } from './handlers/lobby.ts';
import {
  build6300, build6331, build6340, build8322,
  build6344, build6346, build6336, build6348, build6350,
} from './handlers/friend.ts';
import { MVP_FRIENDS, MVP_RANGES } from './state/seed.ts';

import {
  makeClient, login, assert, finish, nameOf, name15, opsSince, type TestClient,
} from './test-support.ts';

// ---------- unit ----------
function unitTests(): void {
  const list = MVP_FRIENDS;
  assert(build6300(list).length === 4 + 56, `6300 2 entries = 60B (got ${build6300(list).length})`);
  {
    const f = build6300(list);
    const dv = new DataView(f.buffer);
    assert(dv.getUint32(0, true) === 2, '6300 n=2');
    assert(nameOf(f, 4) === 'friend1', '6300 rec0 name@4');
    assert(f[19] === 1, '6300 rec0 type@19 (=1 好友容器)');
    assert(nameOf(f, 32) === 'friend2', '6300 rec1 name@32');
    assert(f[47] === 1, '6300 rec1 type@47');
  }
  assert(build6331(0, 'friend1').length === 16, '6331 flag=0 = 16B');
  {
    const f = build6331(1, 'friend1', 1, 0, 0, 7, 8);
    assert(f.length === 27, `6331 flag=1 = 27B (got ${f.length})`);
    assert(f[0] === 1 && f[16] === 1, '6331 flag=1 subkind@16=1');
    assert(new DataView(f.buffer).getUint32(19, true) === 7, '6331 w1@19');
    assert(new DataView(f.buffer).getUint32(23, true) === 8, '6331 w2@23');
  }
  {
    const f = build6340(MVP_FRIENDS[0]);
    assert(f.length === 28, `6340 = 28B (got ${f.length})`);
    assert(nameOf(f) === 'friend1', '6340 name@0');
    assert(f[15] === 1 && f[16] === 1, '6340 status@15 online@16');
    assert(f[19] === 5, '6340 level@19');
    assert(new DataView(f.buffer).getUint32(24, true) === 1, '6340 rangeId u32@24');
  }
  {
    const f = build8322(MVP_RANGES);
    assert(f.length === 4 + 24, `8322 2 ranges = 28B (got ${f.length})`);
    const dv = new DataView(f.buffer);
    assert(dv.getUint32(0, true) === 2, '8322 N=2');
    assert(dv.getUint32(4, true) === 1 && dv.getUint32(8, true) === 1 && dv.getUint32(12, true) === 10,
      '8322 wire idx→lo→hi');
  }
  {
    const f = build6344('friend3', 2, 7, 3);          // 成功 → 18B
    assert(f.length === 18, `6344 result=2 = 18B (got ${f.length})`);
    assert(nameOf(f) === 'friend3' && f[15] === 2 && f[16] === 7 && f[17] === 3,
      '6344 result=2 name+level@16+rangeId@17');
    const g = build6344('friend3', 3);                 // 失敗 → 16B
    assert(g.length === 16 && g[15] === 3, '6344 result=3 = 16B');
  }
  {
    const f = build6346('friend3', 2, 7);              // 成功 → 17B
    assert(f.length === 17, `6346 result=2 = 17B (got ${f.length})`);
    assert(nameOf(f) === 'friend3' && f[15] === 2 && f[16] === 7, '6346 result=2 name+level@16');
    const g = build6346('friend3', 5);
    assert(g.length === 16 && g[15] === 5, '6346 result=5 = 16B');
  }
  for (const [op, build] of [[6336, build6336], [6348, build6348], [6350, build6350]] as const) {
    const f = build('friend3');
    assert(f.length === 15, `${op} = 15B (got ${f.length})`);
    assert(nameOf(f) === 'friend3', `${op} name@0`);
  }
}

async function main(): Promise<void> {
  unitTests();

  const mgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
  const allSessions = new Set<any>();
  const router = new Router().register(roomHandlers(mgr, allSessions));

  const A = makeClient(router);
  allSessions.add(A.session);
  login(A, 'Alice');
  const i = A.got.map((f) => f.opcode).lastIndexOf(1497);
  assert(A.got[i - 1].opcode === 1004, 'A login 1004+1497');
  A.sendRaw(3001);
  {
    const ops = opsSince(A, i + 1);
    assert(JSON.stringify(ops) === JSON.stringify([5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315]),
      `A entry ops=${JSON.stringify(ops)}`);
    const f = A.got[i + 9].payload;
    assert(f.length === 60, `A 6300 60B seed fallback (got ${f.length})`);
  }

  // 6067 → 8322 + 6302（禮物庫批次；測試 store 無禮物 → 5B）
  {
    const before = A.got.length;
    A.sendRaw(6067, new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    const ops = opsSince(A, before);
    assert(JSON.stringify(ops) === JSON.stringify([8322, 6302]), `A 6067 ops=${JSON.stringify(ops)}`);
    const r = A.got[before].payload;
    assert(r.length === 28, `8322 28B (got ${r.length})`);
    const dv = new DataView(r.buffer, r.byteOffset, r.byteLength);
    assert(dv.getUint32(0, true) === 2 && dv.getUint32(4, true) === 1 && dv.getUint32(8, true) === 1
      && dv.getUint32(12, true) === 10, '8322 wire idx→lo→hi');
    const l = A.got[before + 1].payload;
    assert(l.length === 47, `6302 禮物庫 47B（seed 1 禮物）(got ${l.length})`);
    assert(new DataView(l.buffer, l.byteOffset, 4).getUint32(0, true) === 1 && l[4] === 1,
      '6302 flag=1 N=1');
    assert(nameOf(l, 7) === 'GM', '6302 rec0 sender=GM');
  }

  // B enters → A receives 6340 presence push; B receives 6300
  const B = makeClient(router);
  allSessions.add(B.session);
  login(B, 'Bob');
  B.sendRaw(3001);
  {
    const pushes = A.got.filter((f) => f.opcode === 6340);
    assert(pushes.length === 1, `A got exactly 1 6340 (got ${pushes.length})`);
    const p = pushes[0].payload;
    assert(nameOf(p) === 'friend1' && p[15] === 1 && p[16] === 1, 'A 6340 friend1 status=1 online=1');
    const bops = B.got.filter((f) => f.opcode === 6300);
    assert(bops.length === 1 && bops[0].payload.length === 60, 'B got 6300 60B');
    assert(!B.got.some((f) => f.opcode === 6340), 'B got no 6340 echo');
  }

  // A 6067 again → same bundle (idempotent handler)
  {
    const before = A.got.length;
    A.sendRaw(6067);
    assert(opsSince(A, before).join(',') === '8322,6302', 'A 6067 again ok');
  }

  // 6385 → 6300 + 8322 + 6302（名單重整；seed 回退名單）
  {
    const before = A.got.length;
    A.sendRaw(6385);
    assert(opsSince(A, before).join(',') === '6300,8322,6302', 'A 6385 ops=6300,8322,6302');
    assert(A.got[before].payload.length === 60, 'A 6385 6300 60B（尚無 edge → seed）');
  }

  // 6335 自加 → 6344(3) 16B invalid
  {
    const before = A.got.length;
    A.sendRaw(6335, name15('Alice'));   // 5B：name@0 起始
    const ops = opsSince(A, before);
    assert(ops.join(',') === '6344', `A 6335 self ops=${ops.join(',')}`);
    const p = A.got[before].payload;
    assert(p.length === 16 && p[15] === 3 && nameOf(p) === 'Alice', '6335 self -> 6344(3) 16B');
  }

  // 6335 加離線 friend2 → 6344(2) 18B；6385 名單變 1 筆（edge 生效）
  {
    const before = A.got.length;
    A.sendRaw(6335, name15('friend2'));
    const ops = opsSince(A, before);
    assert(ops.join(',') === '6344', `A 6335 friend2 ops=${ops.join(',')}`);
    const p = A.got[before].payload;
    assert(p.length === 18 && p[15] === 2 && p[16] === 1 && p[17] === 1,
      '6335 friend2 -> 6344(2) 18B level=1 rangeId=1');
    const before2 = A.got.length;
    A.sendRaw(6385);
    const f = A.got[before2].payload;
    assert(f.length === 32, `6385 edge list 32B (got ${f.length})`);
    assert(nameOf(f, 4) === 'friend2' && f[19] === 1, '6385 rec0 friend2 type=1');
  }

  // 6335 重複加 → 6344(4) 16B already-friend
  {
    const before = A.got.length;
    A.sendRaw(6335, name15('friend2'));
    const p = A.got[before].payload;
    assert(p.length === 16 && p[15] === 4 && nameOf(p) === 'friend2', '6335 dup -> 6344(4) 16B');
  }

  // 6335 加在線 Bob → 6344(2)；B 推 6340 [Alice status=5]（B 名單長出我方）
  {
    const before = A.got.length;
    const bBefore = B.got.length;
    A.sendRaw(6335, name15('Bob'));
    const p = A.got[before].payload;
    assert(A.got[before].opcode === 6344 && p.length === 18 && p[15] === 2 && p[16] === 1,
      '6335 Bob -> 6344(2) 18B level=1');
    const pushes = B.got.slice(bBefore).filter((f) => f.opcode === 6340);
    assert(pushes.length === 1, `B got 1 6340 (got ${pushes.length})`);
    const q = pushes[0].payload;
    assert(nameOf(q) === 'Alice' && q[15] === 5 && q[16] === 0 && q[19] === 1
      && new DataView(q.buffer, q.byteOffset, q.byteLength).getUint32(24, true) === 1,
      'B 6340 Alice status=5 online=0 level=1 rangeId=1');
  }

  // B 6335 加 Alice（反向邊）→ B 6344(2)；A 推 6340 [Bob status=5]
  {
    const before = B.got.length;
    const aBefore = A.got.length;
    B.sendRaw(6335, name15('Alice'));
    const p = B.got[before].payload;
    assert(B.got[before].opcode === 6344 && p.length === 18 && p[15] === 2 && p[16] === 1,
      'B 6335 Alice -> 6344(2) 18B');
    const pushes = A.got.slice(aBefore).filter((f) => f.opcode === 6340);
    assert(pushes.length === 1 && nameOf(pushes[0].payload) === 'Bob'
      && pushes[0].payload[15] === 5, 'A got 6340 Bob status=5');
  }

  // 6349 刪除（雙向邊）→ A 6348 ACK；B 推 6336；6385 名單回縮
  {
    const before = A.got.length;
    const bBefore = B.got.length;
    A.sendRaw(6349, name15('Bob'));
    const ops = opsSince(A, before);
    assert(ops.join(',') === '6348', `A 6349 ops=${ops.join(',')}`);
    const p = A.got[before].payload;
    assert(p.length === 15 && nameOf(p) === 'Bob', 'A 6348 [Bob] 15B');
    const dels = B.got.slice(bBefore).filter((f) => f.opcode === 6336);
    assert(dels.length === 1 && nameOf(dels[0].payload) === 'Alice', 'B got 6336 [Alice] 15B');
    const before2 = A.got.length;
    A.sendRaw(6385);
    assert(A.got[before2].payload.length === 32 && nameOf(A.got[before2].payload, 4) === 'friend2',
      'A 6385 edge 剩 friend2 32B');
    const bBefore2 = B.got.length;
    B.sendRaw(6385);
    assert(B.got[bBefore2].payload.length === 60, 'B 6385 無 edge → seed 60B');
  }

  // 6347 黑名單 friend2 → 6346(2) 17B；6385 rec type=4（黑名單容器分派）
  {
    const before = A.got.length;
    A.sendRaw(6347, name15('friend2'));
    const ops = opsSince(A, before);
    assert(ops.join(',') === '6346', `A 6347 ops=${ops.join(',')}`);
    const p = A.got[before].payload;
    assert(p.length === 17 && p[15] === 2 && p[16] === 1 && nameOf(p) === 'friend2',
      '6347 friend2 -> 6346(2) 17B level=1');
    const before2 = A.got.length;
    A.sendRaw(6385);
    const f = A.got[before2].payload;
    assert(f.length === 32 && f[19] === 4, `6385 rec0 type=4 黑名單 (got ${f[19]})`);
  }

  // 6335 重加 → 解除黑名單（upsert kind=1）→ 6385 rec type=1
  {
    const before = A.got.length;
    A.sendRaw(6335, name15('friend2'));
    assert(A.got[before].opcode === 6344 && A.got[before].payload[15] === 2,
      '6335 re-add blocked -> 6344(2)');
    const before2 = A.got.length;
    A.sendRaw(6385);
    assert(A.got[before2].payload.length === 32 && A.got[before2].payload[19] === 1,
      '6385 re-add 解除黑名單 type=1');
  }

  finish('FRIEND');
}
await main();
