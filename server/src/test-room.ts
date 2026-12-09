// Room-flow tests (§13.4 items 4–6): builder byte-exactness + full lobby/room flow
// over in-memory pipes (two clients, one shared Router).
// Run: node --experimental-strip-types server/src/test-room.ts
import { Router } from './handlers/router.ts';
import { TcpSession } from './transport/tcpSession.ts';
import { RoomManager } from './state/rooms.ts';
import { roomHandlers } from './handlers/lobby.ts';
import {
  build6017Kind1, build6017Kind2, build6017Kind3, build6017Kind4,
  build6030, build4010, build3002, build5002, build6110Lobby, build6110Room,
  build6199, build4006, build8498, build8501, build8503, build8505, build8507, build8509,
} from './handlers/room.ts';
import { build6077, build5555, build6135 } from './handlers/roomView.ts';
import { handleDisconnect } from './handlers/rejoin.ts';
import { packFlags, expectedHashes } from './anticheat.ts';
import { store } from './state/store.ts';
import { build9111, build9132, build9132npc, build9317, build9318, build15016 } from './handlers/minigame.ts';
import { build6901, build8306, build8309 } from './handlers/event.ts';
import { build6350 } from './handlers/friend.ts';
import { build6013 } from './handlers/login.ts';
import { build8401 } from './handlers/tournament.ts';
import {
  makeClient, login, assert, finish, type TestClient,
} from './test-support.ts';


// ---------- unit: builder lengths (§9.2/§9.3.1/§9.9 r25 更正) ----------
function unitTests(): void {
  const mem = {
    name: 'Alice', team: 1, chief: true, ready: false,
    newMail: 3, actGate: 1, sex: 1, inPCRoom: 0,
    level: 7, iClass: 2, unknown1: 0, position: 1,
    charType: 1, face: 2, height: 175, items: [111, 222, 333],
    clubNum: 4, emblemNum: 5, clubGrade: 1, uniformNum: 2,
    clubName: 'CLAN', missions: [1, 2, 3, 4, 5, 6], clubLogo: 9, slotNum: 3,
    unknown2: 0, titleID: 12, pcbangItemType: 0, pcbangItemID: 0,
  };
  assert(build6017Kind1(mem).length === 150 + 12, '6017 kind1 = 150+4N (N=3)');
  assert(build6017Kind1({ ...mem, items: [] }).length === 150, '6017 kind1 = 150 (N=0)');
  assert(build6017Kind2({ name: 'Bob', team: 0, chief: false, ready: true, newMail: 1, clubLogo: 2, slotNum: 3 }).length === 43, '6017 kind2 = 43');
  assert(build6017Kind3('Bob', 1).length === 23, '6017 kind3 = 23');
  assert(build6017Kind4().length === 8, '6017 kind4 = 8');
  const ps = { name: 'Alice', boostCount: 1, boostFlag: 2, eventFlag: 3, mailCount: 4, team: 0, height: 180, unknown: 0,
    abilities: [1,2,3,4,5,6,7,8,9,10,11,12,13,14],
    slot186_3: 21, slot186_4: 22, slot202_0: 23, slot202_1: 24, slot202_2: 25 };
  assert(build6030([ps]).length === 4 + 113 + 4 + 4, '6030 1 user = 129B');
  assert(build6030([ps, ps], [[1, 2]]).length === 4 + 226 + 4 + 8 + 4, '6030 2 users+1 pair = 246B');
  const r4010 = {
    roomKey: 7, title: 'T', pwd: '', roomNo: 3, capacity: 8,
    winW: 800, winH: 600, f66: 0, f70: 0, f74: 0, f83: 0, f87: 0, f89: 0,
    subMode: 2, pcbangExtra: null,
  };
  assert(build4010(r4010, 0).length === 91 + 20, '4010 P=0 = 111B');
  assert(build4010(r4010, 5).length === 91 + 50 + 20, '4010 P=5 = 161B');
  const rec = { roomKey: 1, title: 'r', mapName: 'm', roomNo: 2, playerCount: 3, filledSeats: 3,
    unknown17: 0, specialState: 0, hasPwd: false, listIcon: 0, unknown41: 0, unknown19: 0,
    state1: 0, state2: 0, seats: [0, 1, 2] };
  assert(build3002(rec).length === 8 + 91 + 30, '3002 P=3 = 129B');
  assert(build3002({ ...rec, seats: [] }, 0).length === 8 + 91, '3002 action=0 P=0 = 99B');
  assert(build6077(1, 2, 3).length === 12, '6077 = 12B');
  assert(build6135(1, 2, 3, 4).length === 16, '6135 = 16B');
  assert(build5555([]).length === 1, '5555 N=0 = 1B');
  assert(build5555([{ slot: 1, blob: new Uint8Array(10) }]).length === 1 + 301, '5555 N=1 = 302B');
  const prof = { name: 'Alice', level: 3, unk1: 0, unk2: 0,
    base: [1,2,3,4,5,6,7,8,9,10,11,12], equip: new Array(14).fill(0), train: new Array(14).fill(0) };
  assert(build6110Lobby(prof).length === 159, '6110 lobby = 159B');
  assert(build6110Room(prof).length === 155, '6110 room = 155B');
  {
    const pk = build6110Lobby(prof);
    const dv = new DataView(pk.buffer);
    assert(new TextDecoder().decode(pk.slice(0, 5)).replace(/\0+$/, '') === 'Alice', '6110 name@0');
    assert(dv.getUint32(15, true) === 3, '6110 lobby level@15');
    assert(dv.getUint32(27, true) === 1, '6110 lobby base0@27');
    const pr = build6110Room(prof);
    assert(new DataView(pr.buffer).getUint32(23, true) === 1, '6110 room base0@23');
    assert(pr[23 + 48 + 56] === 0, '6110 train u16 tail');
  }
  assert(build6199([{ name: 'A', team: 0 }, { name: 'B', team: 1 }]).length === 4 + 32, '6199 2P=36B');
  assert(build4006('Alice', 'Bob').length === 30, '4006 = 30B');
  {
    const c = build5002(1, 0, 'Alice', 0, 'hi');
    assert(c.length === 4 + 1 + 15 + 4 + 3, `5002 kind1 'hi' = 27B (got ${c.length})`);
    assert(new TextDecoder().decode(c.slice(24, 26)) === 'hi' && c[26] === 0, '5002 asciiz text@24');
    const c5 = build5002(5, 1, 'Bob', 7, 'yo', 9);
    assert(c5.length === 4 + 1 + 4 + 15 + 4 + 3, '5002 kind5 has extra u32');
    assert(new DataView(c5.buffer).getUint32(5, true) === 9, '5002 kind5 extra@5');
  }
  // kind1 欄位 offset 抽查（§9.3.1 wire 序）
  const k1 = build6017Kind1(mem);
  const dv = new DataView(k1.buffer);
  assert(dv.getUint32(0, true) === 1, 'kind1 [0]=kind');
  assert(dv.getUint32(4, true) === 1, 'kind1 [4]=team');
  assert(new TextDecoder().decode(k1.slice(8, 23)).replace(/\0+$/, '') === 'Alice', 'kind1 name@8');
  assert(dv.getUint32(23, true) === 1, 'kind1 chief@23');
  assert(dv.getUint32(27, true) === 0, 'kind1 ready@27');
  assert(dv.getUint16(31, true) === 3, 'kind1 newMail@31');
  assert(dv.getUint16(33, true) === 1, 'kind1 actGate@33');
  assert(k1[35] === 1 && k1[36] === 0, 'kind1 sex@35 inPCRoom@36');
  assert(dv.getUint32(37, true) === 7, 'kind1 level@37');
  assert(dv.getUint32(41, true) === 2, 'kind1 iClass@41');
  assert(dv.getUint32(45, true) === 0, 'kind1 unk@45');
  assert(dv.getUint32(49, true) === 1, 'kind1 position@49');
  assert(dv.getUint32(53, true) === 1, 'kind1 charType@53');
  assert(dv.getUint32(57, true) === 2, 'kind1 face@57');
  assert(dv.getUint32(61, true) === 175, 'kind1 height@61');
  assert(dv.getUint32(65, true) === 3, 'kind1 itemCount@65');
  assert(dv.getUint32(69, true) === 111, 'kind1 item0@69');
  assert(dv.getUint32(81, true) === 4, 'kind1 clubNum@81');
  assert(new TextDecoder().decode(k1.slice(97, 114)).replace(/\0+$/, '') === 'CLAN', 'kind1 clubName@97');
  assert(dv.getUint32(114, true) === 1, 'kind1 Mission1@114');
  assert(dv.getUint32(138, true) === 9, 'kind1 clubLogo@138');
  assert(dv.getUint32(142, true) === 3, 'kind1 slotNum@142');
  assert(dv.getUint32(146, true) === 0, 'kind1 unk@146');
  assert(dv.getUint32(150, true) === 12, 'kind1 titleID@150');
  // 6030 slot dword wire 序：93=+186 slot3 / 97=+186 slot4 / 101..109=+202 slot0/1/2
  const r6 = build6030([ps]);
  const dv6 = new DataView(r6.buffer);
  assert(dv6.getUint32(97, true) === 21 && dv6.getUint32(101, true) === 22
      && dv6.getUint32(105, true) === 23 && dv6.getUint32(109, true) === 24
      && dv6.getUint32(113, true) === 25, '6030 slot dword wire order');
  assert(dv6.getUint32(0, true) === 1, '6030 count@0');
  assert(dv6.getUint32(117, true) === 0, '6030 pairs count@117');
  assert(dv6.getUint32(121, true) === 0, '6030 singleton@121');
}


async function main(): Promise<void> {
  unitTests();

  const mgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
  const router = new Router().register(roomHandlers(mgr, new Set()));
  const log: string[] = [];

  const A = makeClient(router, { name: 'A', log });
  const B = makeClient(router, { name: 'B', log });
  const allSessions = new Set<any>([A.session, B.session]);
  router.register(roomHandlers(mgr, allSessions));

  // 1. A login → 1004 + app 1497
  {
    const i = login(A, 'Alice');
    assert(A.got[i].opcode === 1004, 'A got 1004');
    assert(A.got[i + 1].opcode === 1497, 'A got app 1497');
  }

  // 2. A 3001（進大廳）→ 5057/6077/5555/6135（無房 → 無 3002）
  {
    const before = A.got.length;
    A.sendRaw(3001);
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315]),
      `A lobby entry ops=${JSON.stringify(ops)}`);
    assert(A.got[before + 5].payload.length === 2 + 28, `8713 7 channels = 30B (got ${A.got[before + 5].payload.length})`);
    assert(A.got[before + 6].payload.length === 28, `5203 7 flags = 28B (got ${A.got[before + 6].payload.length})`);
    assert(A.got[before + 7].payload.length === 2, `15014 n=0 = 2B (got ${A.got[before + 7].payload.length})`);
    assert(A.got[before + 8].payload.length === 4 + 56, `6300 2 friends = 60B (got ${A.got[before + 8].payload.length})`);
    assert(A.got[before + 9].payload.length === 1 + 84, `6301 mail rebuild 2 mails = 85B (got ${A.got[before + 9].payload.length})`);
    assert(A.got[before + 10].payload.length === 5 + 42, `6302 gift batch 1 mail = 47B (got ${A.got[before + 10].payload.length})`);
    assert(A.got[before + 11].payload.length === 8 + 96, `6773 type1 shop list = 104B (got ${A.got[before + 11].payload.length})`);
    assert(A.got[before + 12].payload.length === 8 + 20, `6773 type2 shop list = 28B (got ${A.got[before + 12].payload.length})`);
    assert(A.got[before + 13].payload.length === 41, `6315 41B (got ${A.got[before + 13].payload.length})`);
    assert(A.got[before + 0].payload.length === 0, '5057 empty');
    assert(A.got[before + 1].payload.length === 12, '6077 12B');
    assert(A.got[before + 2].payload.length === 1, '5555 1B (N=0)');
    assert(A.got[before + 3].payload.length === 16, '6135 16B');
    assert(A.got[before + 4].payload.length === 159, `6110 lobby 159B (got ${A.got[before + 4].payload.length})`);
    {
      const dv = new DataView(A.got[before + 4].payload.buffer, A.got[before + 4].payload.byteOffset, 19);
      const name = new TextDecoder().decode(A.got[before + 4].payload.slice(0, 15)).replace(/\0+$/, '');
      assert(name === 'Alice' && dv.getUint32(15, true) === 1, '6110 lobby name+level');
    }
  }

  // 3. A 3005 建房 → 4010(115B)+6017 kind1(150B)+6030(129B)+3002(109B)
  {
    const before = A.got.length;
    const p = new Uint8Array(75);
    const dv0 = new DataView(p.buffer);
    dv0.setUint32(58, 4, true);          // mode=4 → capacity 8
    dv0.setInt32(62, -1, true);          // levelLimit
    A.sendRaw(3005, p);
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([4010, 6017, 6030, 6199, 6110, 3002]),
      `A 3005 ops=${JSON.stringify(ops)}`);
    assert(A.got[before + 3].payload.length === 4 + 16, '6199 1P=20B');
    assert(A.got[before + 4].payload.length === 155, `6110 room 155B (got ${A.got[before + 4].payload.length})`);
    assert(A.got[before + 0].payload.length === 121, `4010 1P=121B (got ${A.got[before + 0].payload.length})`);
    assert(A.got[before + 1].payload.length === 150, '6017 kind1 chief 150B');
    {
      const dv = new DataView(A.got[before + 1].payload.buffer, A.got[before + 1].payload.byteOffset, 8);
      assert(dv.getUint32(0, true) === 1 && dv.getUint32(4, true) === 0, '6017 kind=1 team=0');
      const name = new TextDecoder().decode(A.got[before + 1].payload.slice(8, 23)).replace(/\0+$/, '');
      assert(name === 'Alice', `6017 chief name=${name}`);
    }
    assert(A.got[before + 2].payload.length === 125, '6030 1P=125B');
    assert(A.got[before + 5].payload.length === 109, '3002 1P=109B');
    {
      const dv = new DataView(A.got[before + 5].payload.buffer, A.got[before + 5].payload.byteOffset,
        A.got[before + 5].payload.byteLength);
      assert(dv.getUint32(0, true) === 1, '3002 action=1');
      assert(dv.getUint32(4, true) === 1, '3002 listKind=1');
      assert(dv.getUint32(8, true) === 1, '3002 roomKey=1');
      assert(dv.getUint32(66, true) === 1, '3002 playerCount@66=1');
      assert(dv.getUint32(70, true) === 1, '3002 filledSeats@70=1');
    }
  }

  // 4. B login + 3001 → lobby entry + 3002（看到 A 的房）
  {
    const i = login(B, 'Bob');
    assert(B.got[i].opcode === 1004 && B.got[i + 1].opcode === 1497, 'B login ok');
    const before = B.got.length;
    B.sendRaw(3001);
    const ops = B.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315, 3002]),
      `B lobby entry ops=${JSON.stringify(ops)}`);
    {
      const f = B.got[before + 8].payload;
      assert(f.length === 4 + 56, `B 6300 60B (got ${f.length})`);
      assert(f[0] === 2 && f[4] === 102 && f[6] === 105 && f[19] === 1, 'B 6300 n=2 friend1 type=1');
      // presence: B 進大廳 → A 收 6340 friend1（online=1）
      const pf = A.got.filter((x) => x.opcode === 6340);
      assert(pf.length === 1 && pf[0].payload.length === 28, `A got 6340 28B (got ${pf.length} frames)`);
      assert(new TextDecoder().decode(pf[0].payload.slice(0, 7)).replace(/\0+$/, '') === 'friend1'
        && pf[0].payload[15] === 1 && pf[0].payload[16] === 1, '6340 friend1 status=1 online=1');
    }
    {
      const rec = B.got.slice(before).find((x) => x.opcode === 3002)!;
      const dv = new DataView(rec.payload.buffer, rec.payload.byteOffset, rec.payload.byteLength);
      assert(dv.getUint32(8, true) === 1, 'B sees roomKey=1');
    }
    const title = new TextDecoder().decode(B.got[before + 6].payload.slice(12, 45)).replace(/\0+$/, '');
    assert(title === '', `3002 title empty (MVP) got="${title}"`);
  }

  // 5. B 3007 加入房 1 → B: 4010(127)+6017×2+6030(242)+3002；A: 6017 kind1(Bob)+3002
  {
    const bBefore = B.got.length;
    const aBefore = A.got.length;
    const p = new Uint8Array(20);
    const dv0 = new DataView(p.buffer);
    dv0.setUint32(0, 0, true);   // spectate=0
    dv0.setUint32(4, 0, true);   // quickFlag=0
    dv0.setUint32(8, 1, true);   // roomKey=1
    dv0.setInt32(12, -1, true);
    dv0.setInt32(16, -1, true);
    B.sendRaw(3007, p);
    const bOps = B.got.slice(bBefore).map((f) => f.opcode);
    assert(JSON.stringify(bOps) === JSON.stringify([4010, 6017, 6017, 6030, 6199, 6110, 3002]),
      `B 3007 ops=${JSON.stringify(bOps)}`);
    assert(B.got[bBefore + 4].payload.length === 4 + 32, '6199 2P=36B');
    assert(B.got[bBefore + 5].payload.length === 155, '6110 room 155B for joiner');
    {
      const dv9 = new DataView(B.got[bBefore + 4].payload.buffer, B.got[bBefore + 4].payload.byteOffset,
        B.got[bBefore + 4].payload.byteLength);
      assert(dv9.getUint32(0, true) === 2, '6199 count=2');
      const n0 = new TextDecoder().decode(B.got[bBefore + 4].payload.slice(4, 19)).replace(/\0+$/, '');
      assert(n0 === 'Alice' && B.got[bBefore + 4].payload[19] === 0, '6199 first=Alice team0');
    }
    assert(B.got[bBefore + 0].payload.length === 131, `4010 2P=131B (got ${B.got[bBefore + 0].payload.length})`);
    assert(B.got[bBefore + 1].payload.length === 150, 'B gets chief kind1 150B');
    assert(B.got[bBefore + 2].payload.length === 150, 'B gets own kind1 150B');
    assert(B.got[bBefore + 3].payload.length === 238, `6030 2P=238B (got ${B.got[bBefore + 3].payload.length})`);
    assert(B.got[bBefore + 6].payload.length === 119, 'B 3002 2P=119B');
    const aOps = A.got.slice(aBefore).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([6017, 3002]), `A after join ops=${JSON.stringify(aOps)}`);
    assert(A.got[aBefore + 0].payload.length === 150, 'A got Bob kind1 150B');
    const name = new TextDecoder().decode(A.got[aBefore + 0].payload.slice(8, 23)).replace(/\0+$/, '');
    assert(name === 'Bob', `A got kind1 for "${name}"`);
  }

  // 6. B 15301 準備 toggle → A/B 各收 6017 kind2 43B
  {
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    B.sendRaw(15301);
    assert(A.got.length === aBefore + 1 && A.got[aBefore].opcode === 6017
      && A.got[aBefore].payload.length === 43, 'A got kind2 43B');
    assert(B.got.length === bBefore + 1 && B.got[bBefore].payload.length === 43, 'B got kind2 43B');
    const dv = new DataView(A.got[aBefore].payload.buffer, A.got[aBefore].payload.byteOffset, 43);
    assert(dv.getUint32(0, true) === 2, 'kind2 kind=2');
    assert(dv.getUint32(4, true) === 1, 'kind2 team=1 (join balancing)');
    const name = new TextDecoder().decode(A.got[aBefore].payload.slice(8, 23)).replace(/\0+$/, '');
    assert(name === 'Bob', 'kind2 name=Bob');
    assert(dv.getUint32(27, true) === 1, 'kind2 ready=1');
  }

  // 6.5 r79 觀戰者隔離：E 3007 spectate=1 → 進 sessions 不進 members
  let E: TestClient | null = null;
  {
    E = makeClient(router, { register: allSessions });
    login(E, 'Eve');
    E.sendRaw(3001);
    const aBefore = A.got.length;
    const eBefore = E.got.length;
    const p = new Uint8Array(20);
    const dv0 = new DataView(p.buffer);
    dv0.setUint32(0, 1, true);   // spectate=1
    dv0.setUint32(4, 0, true);   // quickFlag=0
    dv0.setUint32(8, 1, true);   // roomKey=1
    dv0.setInt32(12, -1, true);
    dv0.setInt32(16, -1, true);
    E.sendRaw(3007, p);
    const eOps = E.got.slice(eBefore).map((f) => f.opcode);
    assert(JSON.stringify(eOps) === JSON.stringify([4010, 6017, 6017, 6030, 6199, 6110, 3002]),
      `E spectate join ops=${JSON.stringify(eOps)}`);
    const aOps = A.got.slice(aBefore).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([3002]), `A on spectator join ops=${JSON.stringify(aOps)} (no kind1)`);
    assert(!mgr.roomOf(E.session)!.members.has('Eve'), 'spectator not in members');
    const aBefore2 = A.got.length;
    const bBefore2 = B.got.length;
    E.sendRaw(6020, new Uint8Array([0, 0, 0, 0]));     // 觀戰者換隊 → 無效果
    E.sendRaw(15301);                                   // 觀戰者 ready → 無效果
    E.sendRaw(9100);                                    // 觀戰者載入回報 → 無效果
    assert(A.got.length === aBefore2 && B.got.length === bBefore2, 'spectator ops are no-ops');
  }

  // 7. A（房主）15301 → 無變化（房主無 ready toggle）
  {
    const aBefore = A.got.length;
    A.sendRaw(15301);
    assert(A.got.length === aBefore, 'chief 15301 = no-op');
  }

  // 8. B 15301 再 toggle（取消準備）→ kind2 ready=0
  {
    const aBefore = A.got.length;
    B.sendRaw(15301);
    const dv = new DataView(A.got[aBefore].payload.buffer, A.got[aBefore].payload.byteOffset, 43);
    assert(dv.getUint32(27, true) === 0, 'kind2 ready=0 after re-toggle');
  }

  // 9. B 6020 [u32 0] 換隊 → A/B 各收 kind2 + 6030
  {
    const aBefore = A.got.length;
    B.sendRaw(6020, new Uint8Array([0, 0, 0, 0]));
    const aOps = A.got.slice(aBefore).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([6017, 6030]), `A 6020 ops=${JSON.stringify(aOps)}`);
    const dv = new DataView(A.got[aBefore].payload.buffer, A.got[aBefore].payload.byteOffset, 43);
    assert(dv.getUint32(4, true) === 0, 'kind2 team=0 after 6020');
    assert(A.got[aBefore + 1].payload.length === 238, '6030 refreshed 2P=238B');
  }

  // 10. r79 RE 定案：ready 成員「可」換隊（button_teamchange UI 閘＝開賽鎖 room+1853 而非 ready；
  //     客端只自查目標隊 sub_834A00<3）→ 換隊後 ready 持續（6017 kind2 權威）
  {
    B.sendRaw(15301);                                  // B ready=1
    const aBefore = A.got.length;
    B.sendRaw(6020, new Uint8Array([1, 0, 0, 0]));     // B team0 → team1
    const aOps = A.got.slice(aBefore).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([6017, 6030]), `ready member CAN team change ops=${JSON.stringify(aOps)}`);
    const dv = new DataView(A.got[aBefore].payload.buffer, A.got[aBefore].payload.byteOffset, 43);
    assert(dv.getUint32(4, true) === 1, 'kind2 team=1 after 6020');
    assert(dv.getUint32(27, true) === 1, 'kind2 ready persists=1');
    B.sendRaw(6020, new Uint8Array([0, 0, 0, 0]));     // B 回 team0（10.6 名冊仍雙 team0）
    const dv2 = new DataView(A.got[aBefore + 2].payload.buffer, A.got[aBefore + 2].payload.byteOffset, 43);
    assert(dv2.getUint32(4, true) === 0, 'kind2 team=0 back');
  }

  // 10.1 r79 換隊人數閘：capacity 6 房 perTeam=3（server 鏡像客端 sub_834A00<3）
  {
    const Ps: TestClient[] = [];
    for (let i = 0; i < 4; i++) {
      const P = makeClient(router, { register: allSessions });
      login(P, `P${i}`);
      P.sendRaw(3001);
      Ps.push(P);
    }
    const r2 = mgr.createRoom(Ps[0].session, 'cap', '', 'map', 4, -1, 6)!;
    for (let i = 1; i < 4; i++) mgr.joinRoom(Ps[i].session, r2.roomKey, false);
    const teams = [...r2.members.values()].map((m) => m.team);
    assert(JSON.stringify(teams) === JSON.stringify([0, 1, 0, 1]), `balanced join teams=${JSON.stringify(teams)}`);
    const p3Before = Ps[3].got.length;
    Ps[2].sendRaw(6020, new Uint8Array([1, 0, 0, 0]));  // t0→t1（t1=2<3 OK）
    const p3Ops = Ps[3].got.slice(p3Before).map((f) => f.opcode);
    assert(JSON.stringify(p3Ops) === JSON.stringify([6017, 6030]), `P2 switch ok ops=${JSON.stringify(p3Ops)}`);
    const p3Before2 = Ps[3].got.length;
    Ps[1].sendRaw(6020, new Uint8Array([1, 0, 0, 0]));  // t1 已滿(3) → 靜默拒絕
    Ps[0].sendRaw(6020, new Uint8Array([1, 0, 0, 0]));  // 同上
    assert(Ps[3].got.length === p3Before2, 'team-full 6020 rejected silently');
    for (const P of Ps) mgr.leave(P.session);
    mgr.rooms.delete(r2.roomKey);                       // 清場——不污染後續房列表
  }

  // 10.5 聊天：A 6330 [u32 receiver=0][char15 "hello"] → A/B 各收 5002 kind1
  {
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    const p = new Uint8Array(16);
    p.set(new TextEncoder().encode('hello'), 1);   // [u8 receiver=0][char15 text]
    A.sendRaw(6330, p);
    for (const [c, label] of [[A, 'A'], [B, 'B']] as const) {
      const f = c.got[c === A ? aBefore : bBefore];
      assert(f.opcode === 5002, `${label} got 5002`);
      assert(f.payload.length === 30, `5002 len 30 (got ${f.payload.length})`);
      const dv = new DataView(f.payload.buffer, f.payload.byteOffset, f.payload.byteLength);
      assert(dv.getUint32(0, true) === 1 && f.payload[4] === 0, '5002 kind=1 flag=0');
      const sender = new TextDecoder().decode(f.payload.slice(5, 20)).replace(/\0+$/, '');
      assert(sender === 'Alice', `5002 sender=${sender}`);
      const text = new TextDecoder().decode(f.payload.slice(24, 29)).replace(/\0+$/, '');
      assert(text === 'hello' && f.payload[29] === 0, `5002 text="${text}"`);
    }
    // r35 item 8: 6343 guild chat [char15 text] → 5002 kind2 廣播；6345 whisper [char15][flag] → 5002 kind3 回送發送者
    {
      const pg = new Uint8Array(15);
      pg.set(new TextEncoder().encode('gg'), 0);
      const aBefore2 = A.got.length;
      const bBefore2 = B.got.length;
      A.sendRaw(6343, pg);
      for (const [c, label] of [[A, 'A'], [B, 'B']] as const) {
        const f = c.got[c === A ? aBefore2 : bBefore2];
        assert(f.opcode === 5002, `${label} 6343 -> 5002`);
        assert(f.payload[0] === 2, `${label} 5002 kind=2`);
        const text = new TextDecoder().decode(f.payload.slice(24, 26)).replace(/\0+$/, '');
        assert(text === 'gg', `${label} 5002 text="${text}"`);
      }
      const pw = new Uint8Array(16);
      pw.set(new TextEncoder().encode('hi'), 0);
      pw[15] = 1;
      A.sendRaw(6345, pw);
      assert(A.got[aBefore2 + 1].opcode === 5002 && A.got[aBefore2 + 1].payload[0] === 3, 'A 6345 -> 5002 kind3');
      assert(B.got.length === bBefore2 + 1, 'B gets no whisper echo');
    }

    // r77: 5001 chat main channel (RE 定案) — kind0 lobby -> 5002 kind1 broadcast;
    // kind3 whisper [u32 3][char15 target][u32 len][asciiz text] routed via onlineByName:
    // target online -> 5002 kind3 [sender][text]; sender gets NO frame; offline -> silence.
    {
      const p0 = new Uint8Array(8 + 5);
      const dv = new DataView(p0.buffer);
      dv.setUint32(0, 0, true);                        // kind 0 = lobby
      dv.setUint32(4, 5, true);                        // textLen
      p0.set(new TextEncoder().encode('yohey'), 8);
      const aB = A.got.length; const bB = B.got.length;
      A.sendRaw(5001, p0);
      assert(A.got[aB].opcode === 5002 && A.got[aB].payload[0] === 1, 'A 5001 kind0 -> 5002 kind1');
      assert(B.got[bB].opcode === 5002 && B.got[bB].payload[0] === 1, 'B 5001 kind0 -> 5002 kind1');
      const txt = new TextDecoder().decode(A.got[aB].payload.slice(24, 29)).replace(/\0+$/, '');
      assert(txt === 'yohey', `broadcast text="${txt}"`);
    }
    {
      const text = new TextEncoder().encode('secret msg');
      const p3 = new Uint8Array(19 + 4 + text.length + 1);
      const dv = new DataView(p3.buffer);
      dv.setUint32(0, 3, true);                        // kind 3 = whisper
      p3.set(new TextEncoder().encode('Bob'), 4);      // char15 target
      dv.setUint32(19, text.length, true);             // u32 textLen
      p3.set(text, 23);
      const aB = A.got.length; const bB = B.got.length;
      A.sendRaw(5001, p3);
      assert(A.got.length === aB, 'A whisper -> no echo frame (client renders locally)');
      const f = B.got[bB];
      assert(f && f.opcode === 5002 && f.payload[0] === 3, 'B whisper -> 5002 kind3');
      const sender = new TextDecoder().decode(f.payload.slice(5, 10)).replace(/\0+$/, '');
      assert(sender === 'Alice', `whisper sender=${sender}`);
      const txt = new TextDecoder().decode(f.payload.slice(24, 24 + text.length)).replace(/\0+$/, '');
      assert(txt === 'secret msg', `whisper text="${txt}"`);
      const pOff = new Uint8Array(19 + 4 + 3);
      const dv2 = new DataView(pOff.buffer);
      dv2.setUint32(0, 3, true);
      pOff.set(new TextEncoder().encode('Nobody'), 4);
      dv2.setUint32(19, 3, true);
      pOff.set(new TextEncoder().encode('yo?'), 23);
      const aB2 = A.got.length; const bB2 = B.got.length;
      A.sendRaw(5001, pOff);
      assert(A.got.length === aB2 && B.got.length === bB2, 'whisper offline target -> silence');
    }
  }

  // 10.6 比賽流：A 6022 → 6301 名冊（1+42×2）→ 9100×2 → 8304 → 8499 → 8064
  // r64: 比賽結束落庫 hook 捕獲（8499 → onMatchEnd；異常結束路徑在 10.7 驗證棄錄）
  const matchEnds: { roomKey: number; mode: number; a: number; b: number; half: number; n: number }[] = [];
  mgr.onMatchEnd = (info) => matchEnds.push({ ...info, n: info.frames.length });
  {
    // B 此刻 ready=1（step 10 結尾）；A 房主
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    A.sendRaw(6022, new Uint8Array([0, 0, 0, 0]));
    const aOps = A.got.slice(aBefore).map((f) => f.opcode);
    const bOps = B.got.slice(bBefore).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([6301]) && JSON.stringify(bOps) === JSON.stringify([6301]),
      `A/B 6022 ops=${JSON.stringify(aOps)}/${JSON.stringify(bOps)}`);
    assert(A.got[aBefore].payload.length === 1 + 84, `6301 2P=85B (got ${A.got[aBefore].payload.length})`);
    {
      const r = A.got[aBefore].payload;
      assert(r[0] === 2, '6301 N=2');
      assert(r[3] === 65 && r[4] === 108 && r[5] === 105, '6301 rec0 name=Alice @3');
      assert(r[1] === 0 && r[43] === 0, '6301 a=team0 both');
      assert(r[45] === 66 && r[46] === 111, '6301 rec1 name=Bob @45');
    }
    // r79：觀戰者 E 不在名冊（n=2 已證）且離場＝靜默（無 kind3）
    {
      const aBefore2 = A.got.length;
      const bBefore2 = B.got.length;
      E.sendRaw(6069);
      assert(A.got.length === aBefore2 && B.got.length === bBefore2, 'spectator leave silent');
      E = null;
    }
    // 未全載入 → 無 8304
    B.sendRaw(9100);
    assert(A.got.length === aBefore + 1, 'no 8304 before all loaded');
    A.sendRaw(9100);
    {
      const aOps2 = A.got.slice(aBefore + 1).map((f) => f.opcode);
      assert(JSON.stringify(aOps2) === JSON.stringify([8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]), `A after loads ops=${JSON.stringify(aOps2)}`);
      assert(A.got[aBefore + 2].payload.length === 0, '7071 empty challenge');
      {
        // r33 item 15：6140(35B idx0/slot1 Alice → idx1/slot2 Bob) + 9135 8B + 9141/9142 20B + 8072 18B
        const r0 = A.got[aBefore + 2].payload;
        const six = A.got[aBefore + 5].payload;
        const dv0 = new DataView(six.buffer, six.byteOffset, six.byteLength);
        assert(six.length === 47 && dv0.getUint32(0, true) === 0 && dv0.getUint32(4, true) === 1
          && six[8] === 65 && six[9] === 108, '6140 rec0 47B idx=0 slot=1 Alice (r39)');
        assert(A.got[aBefore + 9].payload.length === 47
          && new DataView(A.got[aBefore + 9].payload.buffer, A.got[aBefore + 9].payload.byteOffset, 8).getUint32(0, true) === 1,
          '6140 rec1 47B idx=1');
        assert(A.got[aBefore + 6].payload.length === 8, '9135 8B');
        assert(A.got[aBefore + 7].payload.length === 20 && A.got[aBefore + 8].payload.length === 20, '9141/9142 20B');
        const af = A.got[aBefore + 13].payload;
        assert(af.length === 18 && af[0] === 84, '8072 18B Team0');
      }
      const dv = new DataView(A.got[aBefore + 1].payload.buffer, A.got[aBefore + 1].payload.byteOffset, 12);
      assert(A.got[aBefore + 1].payload.length === 12, '8304 12B');
      assert(dv.getUint32(0, true) === 1 && dv.getUint32(4, true) === 1
        && dv.getUint32(8, true) === 2, '8304 keys roomKey=1 roomNo=1 count=2');
    }
    assert(B.got[bBefore + 1].opcode === 8304, 'B got 8304');
    assert(B.got[bBefore + 2].opcode === 7071 && B.got[bBefore + 2].payload.length === 0, 'B got 7071');
    assert(B.got[bBefore + 13].payload.length === 18
      && new DataView(B.got[bBefore + 13].payload.buffer, B.got[bBefore + 13].payload.byteOffset, 18).getUint16(16, true) === 0,
      'B 8072 18B v16=0 (team0)');
    // 7072 統計回應（80B，r32 定案；r80 P1-11 驗證）：stats/f32 僅稽核記錄，
    // 5×hash 須符 mirror 重算（基線全 0）→ 全 0 hash 通過、無回覆；長度不符＝LEN 違規（§16）
    {
      const cBefore = A.got.length;
      const p72 = new Uint8Array(80);
      new DataView(p72.buffer).setUint32(0, 7, true);
      new DataView(p72.buffer).setFloat32(56, 1.5, true);
      B.sendRaw(7072, p72);
      assert(A.got.length === cBefore, '7072 valid (hash=mirror zeros) no response');
    }
    // host 回報 8499（43B）→ 8064 廣播 + 回 idle
    const rep = new Uint8Array(43);
    const dv8 = new DataView(rep.buffer);
    dv8.setUint32(0, 1, true);           // f1 = this+1228
    dv8.setUint32(8, 3, true);           // round
    dv8.setUint32(12, 2, true);          // half
    rep.set(new TextEncoder().encode('Alice'), 16);
    dv8.setUint32(35, 21, true);         // a
    dv8.setUint32(39, 14, true);         // b
    A.sendRaw(8499, rep);
    {
      const aOps3 = A.got.slice(aBefore + 14).map((f) => f.opcode);
      assert(JSON.stringify(aOps3) === JSON.stringify([8064]), `A after 8499 ops=${JSON.stringify(aOps3)}`);
      assert(A.got[aBefore + 14].payload.length === 0, '8064 empty');
      assert(mgr.rooms.get(1)!.matchState === 'idle', 'match back to idle');
      // r64: onMatchEnd fired once with parsed scores + recorded playing frames (8304+…)
      assert(matchEnds.length === 1 && matchEnds[0].a === 21 && matchEnds[0].b === 14
        && matchEnds[0].half === 2 && matchEnds[0].roomKey === 1,
        `onMatchEnd capture=${JSON.stringify(matchEnds)}`);
      assert(matchEnds[0].n >= 3, `onMatchEnd frames=${matchEnds[0].n} (8304/7071/8064…)`);
      assert(mgr.takeMatchRecord(mgr.rooms.get(1)!).length === 0, 'record drained by 8499 path');
    }
    assert(B.got[bBefore + 14].opcode === 8064, 'B got 8064');
    // 6047 拒絕路徑：B 取消準備 → A 6022 → A 收 6047 kind2
    B.sendRaw(15301);                    // ready 1→0
    const aBefore2 = A.got.length;
    A.sendRaw(6022, new Uint8Array([0, 0, 0, 0]));
    {
      const aOps4 = A.got.slice(aBefore2).map((f) => f.opcode);
      assert(JSON.stringify(aOps4) === JSON.stringify([6047]), `A 6022-not-ready ops=${JSON.stringify(aOps4)}`);
      assert(A.got[aBefore2].payload.length === 1 && A.got[aBefore2].payload[0] === 2, '6047 kind=2');
    }
    // 6046 取消：A 6022（B 重新 ready）→ loading → A 6046 → idle
    B.sendRaw(15301);                    // ready 0→1
    A.sendRaw(6022, new Uint8Array([0, 0, 0, 0]));
    A.sendRaw(6046);
    assert(mgr.rooms.get(1)!.matchState === 'idle', '6046 cancel -> idle');
  }

  // 10.7 中場換邊（r32 item 14）：再開賽 → 8499 half=1 → 7019 [0][1] + 8064
  {
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    A.sendRaw(6022, new Uint8Array([0, 0, 0, 0]));
    assert(JSON.stringify(A.got.slice(aBefore).map((f) => f.opcode)) === JSON.stringify([6301]), '10.7 A 6301');
    assert(JSON.stringify(B.got.slice(bBefore).map((f) => f.opcode)) === JSON.stringify([6301]), '10.7 B 6301');
    A.sendRaw(9100);
    assert(A.got.length === aBefore + 1, '10.7 no 8304 before all loaded');
    B.sendRaw(9100);
    assert(JSON.stringify(A.got.slice(aBefore + 1).map((f) => f.opcode)) === JSON.stringify([8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]),
      '10.7 A playing bundle');
    assert(JSON.stringify(B.got.slice(bBefore + 1).map((f) => f.opcode)) === JSON.stringify([8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]),
      '10.7 B playing bundle');
    const rep = new Uint8Array(43);
    const dv = new DataView(rep.buffer);
    dv.setUint32(0, 1, true);
    dv.setUint32(8, 2, true);            // round
    dv.setUint32(12, 1, true);           // half=1 → 中場換邊
    rep.set(new TextEncoder().encode('Alice'), 16);
    A.sendRaw(8499, rep);
    const aOps = A.got.slice(aBefore + 14).map((f) => f.opcode);
    const bOps = B.got.slice(bBefore + 14).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([7019, 8064]), `10.7 A ops=${JSON.stringify(aOps)}`);
    assert(JSON.stringify(bOps) === JSON.stringify([7019, 8064]), `10.7 B ops=${JSON.stringify(bOps)}`);
    {
      const dv9 = new DataView(A.got[aBefore + 14].payload.buffer, A.got[aBefore + 14].payload.byteOffset, 8);
      assert(A.got[aBefore + 14].payload.length === 8 && dv9.getUint32(0, true) === 0 && dv9.getUint32(4, true) === 1,
        '7019 8B [0][1]');
    }
    assert(mgr.rooms.get(1)!.matchState === 'idle', '10.7 match idle after halftime end');
  }

  // 10.7b 9102 變體（r148 Task B；r142 H4/H4b offline 對照）：末位載入者送 9102 ≡ 9100——
  // memberLoaded 全滿 → PLAYING_BUNDLE；playing 後再送 → matchState 閘靜默
  {
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    A.sendRaw(6022, new Uint8Array([0, 0, 0, 0]));
    assert(JSON.stringify(A.got.slice(aBefore).map((f) => f.opcode)) === JSON.stringify([6301]), '10.7b A 6301');
    assert(JSON.stringify(B.got.slice(bBefore).map((f) => f.opcode)) === JSON.stringify([6301]), '10.7b B 6301');
    A.sendRaw(9100);
    assert(A.got.length === aBefore + 1, '10.7b no bundle before all loaded');
    B.sendRaw(9102);
    assert(JSON.stringify(A.got.slice(aBefore + 1).map((f) => f.opcode)) === JSON.stringify([8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]),
      '10.7b A bundle via B 9102 (last loader)');
    assert(JSON.stringify(B.got.slice(bBefore + 1).map((f) => f.opcode)) === JSON.stringify([8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]),
      '10.7b B bundle');
    const aMark = A.got.length;
    const bMark = B.got.length;
    A.sendRaw(9102);
    assert(A.got.length === aMark && B.got.length === bMark, '10.7b playing-after 9102 silent (matchState gate)');
    A.sendRaw(6046);
    assert(mgr.rooms.get(1)!.matchState === 'idle', '10.7b 6046 -> idle');
  }

  // 10.8 問答示範鏈（r34 item 16）：9232 → 9310→9311(305B)→9312→9313→9314→9316→9322→9326→9334→9191→9259
  {
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    const QUIZ = [9310, 9311, 9312, 9313, 9314, 9316, 9322, 9326, 9334, 9191, 9259];
    A.sendRaw(9232);
    assert(JSON.stringify(A.got.slice(aBefore).map((f) => f.opcode)) === JSON.stringify(QUIZ),
      '10.8 A quiz chain');
    assert(JSON.stringify(B.got.slice(bBefore).map((f) => f.opcode)) === JSON.stringify(QUIZ),
      '10.8 B quiz chain');
    assert(A.got[aBefore + 1].payload.length === 305, '9311 305B');
    assert(A.got[aBefore + 2].payload.length === 1, '9312 1B');
    assert(A.got[aBefore + 3].payload.length === 8, '9313 8B');
    assert(A.got[aBefore + 4].payload.length === 4 && A.got[aBefore + 5].payload.length === 4,
      '9314/9316 4B');
    assert(A.got[aBefore + 6].payload.length === 0, '9322 empty');
    assert(A.got[aBefore + 7].payload.length === 4, '9326 4B');
    assert(A.got[aBefore + 8].payload.length === 8, '9334 8B');
    assert(A.got[aBefore + 9].payload.length === 0, '9191 empty');
    assert(A.got[aBefore + 10].payload.length === 12
      && new DataView(A.got[aBefore + 10].payload.buffer, A.got[aBefore + 10].payload.byteOffset, 12).getUint32(8, true) === 2,
      '9259 12B curUserNum=2');
    A.sendRaw(9315);
    assert(A.got.length === aBefore + 11 && B.got.length === bBefore + 11, '9315 giveup no response');
  }

  // 10.9 邀請/踢人（r37）：4003 → target 4014 err=0；5503（房主）→ target 4014 err=-1 + 強制離開
  {
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    const p = new Uint8Array(19);
    new DataView(p.buffer).setUint32(0, 4, true);      // roomKind=4
    p.set(new TextEncoder().encode('Bob'), 4);
    A.sendRaw(4003, p);
    assert(JSON.stringify(B.got.slice(bBefore).map((f) => f.opcode)) === JSON.stringify([6039]),
      '10.9 B 4003 -> 6039 (FRIEND_007 invite popup)');
    {
      const dv = new DataView(B.got[bBefore].payload.buffer, B.got[bBefore].payload.byteOffset, 4);
      assert(dv.getUint32(0, true) === 0, '10.9 6039 flag=0');
    }
    assert(A.got.length === aBefore, '10.9 inviter gets nothing');
    // kick: A (chief) 5503 Bob -> B 4014 err=-1 + forced leave (A gets kind3 + 3002)
    const pk = new Uint8Array(15);
    pk.set(new TextEncoder().encode('Bob'), 0);
    const aBefore2 = A.got.length;
    const bBefore2 = B.got.length;
    A.sendRaw(5503, pk);
    assert(JSON.stringify(B.got.slice(bBefore2).map((f) => f.opcode)) === JSON.stringify([4014, 3002]),
      '10.9 B 5503 -> 4014 + lobby roomlist refresh');
    {
      const dv = new DataView(B.got[bBefore2].payload.buffer, B.got[bBefore2].payload.byteOffset, 23);
      assert(dv.getInt32(4, true) === -1 && B.got[bBefore2].payload[8] === 65, '10.9 4014 err=-1 Alice');
    }
    assert(JSON.stringify(A.got.slice(aBefore2).map((f) => f.opcode)) === JSON.stringify([6017, 3002]),
      '10.9 A gets kind3 + 3002 after kick');
    assert(mgr.rooms.get(1)!.members.size === 1, '10.9 room back to 1 member');
    // 還原房態（A chief + B member）供後續 11–13 段
    {
      const q = new Uint8Array(20);
      new DataView(q.buffer).setUint32(8, 1, true);          // roomKey=1
      q.fill(0xff, 12, 20);
      B.sendRaw(3007, q);
      const bOps = B.got.slice(bBefore2 + 2).map((f) => f.opcode);
      assert(JSON.stringify(bOps) === JSON.stringify([4010, 6017, 6017, 6030, 6199, 6110, 3002]),
        `10.9 B rejoin ops=${JSON.stringify(bOps)}`);
      const aOps = A.got.slice(aBefore2 + 2).map((f) => f.opcode);
      assert(JSON.stringify(aOps) === JSON.stringify([6017, 3002]), '10.9 A kind1(Bob rejoin) + 3002');
    }
  }

  // 10.9c 3003 大廳進場 offline（r148 Task B）：新客端 → rejoin 閘不中 → 房列表條目（≥1×3002）
  {
    const F = makeClient(router, { register: allSessions, name: 'F' });
    login(F, 'Frank');
    F.got.length = 0;
    F.sendRaw(3003);
    const opsF = F.got.map((f) => f.opcode);
    assert(opsF.filter((op) => op === 3002).length >= 1,
      `10.9c F 3003 -> room list entries (got ${JSON.stringify(opsF)}）`);
    assert(mgr.rooms.get(1)!.members.size === 2, '10.9c room untouched by 3003');
  }

  // 11. B 6069 離開 → A 收 kind3 23B + 3002(109B)
  {
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    B.sendRaw(6069);
    const aOps = A.got.slice(aBefore).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([6017, 3002]), `A after leave ops=${JSON.stringify(aOps)}`);
    assert(A.got[aBefore].payload.length === 23, 'A got kind3 23B');
    const name = new TextDecoder().decode(A.got[aBefore].payload.slice(8, 23)).replace(/\0+$/, '');
    assert(name === 'Bob', 'kind3 name=Bob');
    // 離開者回到大廳 → 收刷新後的房列表（playerCount=1）
    const bOps = B.got.slice(bBefore).map((f) => f.opcode);
    assert(JSON.stringify(bOps) === JSON.stringify([3002]), `B after leave ops=${JSON.stringify(bOps)}`);
    {
      const dv = new DataView(B.got[bBefore].payload.buffer, B.got[bBefore].payload.byteOffset,
        B.got[bBefore].payload.byteLength);
      assert(dv.getUint32(66, true) === 1, '3002 playerCount back to 1');
    }
  }

  // 12. A 6069 離開（最後一人）→ 房解散；其後 3001 無 3002
  {
    const aBefore = A.got.length;
    A.sendRaw(6069);
    assert(A.got.length === aBefore, 'last leaver gets no broadcast');
    const before = A.got.length;
    A.sendRaw(3001);
    assert(A.got.length === before, 'room list empty after dissolve');
    assert(mgr.rooms.size === 0, 'room dissolved');
  }

  // 13. 房主移交：A 建房 → B 加入 → A 6069 → B 收 kind3+4006(Alice→Bob)+kind2(chief=Bob)+3002
  {
    const p75 = new Uint8Array(75);
    new DataView(p75.buffer).setUint32(58, 4, true);
    A.sendRaw(3005, p75);
    assert(A.got.length >= 6, 'A create frames');
    {
      const join20 = new Uint8Array(20);
      const dv0 = new DataView(join20.buffer);
      const key = [...mgr.rooms.values()][0].roomKey;
      dv0.setUint32(8, key, true);
      dv0.setInt32(12, -1, true); dv0.setInt32(16, -1, true);
      B.sendRaw(3007, join20);
    }
    const bBefore = B.got.length;
    A.sendRaw(6069);
    const bOps = B.got.slice(bBefore).map((f) => f.opcode);
    assert(JSON.stringify(bOps) === JSON.stringify([6017, 4006, 6017, 3002]),
      `B handover ops=${JSON.stringify(bOps)}`);
    assert(B.got[bBefore + 0].payload.length === 23, 'kind3 23B (Alice removed)');
    const p6 = B.got[bBefore + 1].payload;
    assert(p6.length === 30, `4006 30B (got ${p6.length})`);
    {
      const n1 = new TextDecoder().decode(p6.slice(0, 15)).replace(/\0+$/, '');
      const n2 = new TextDecoder().decode(p6.slice(15, 30)).replace(/\0+$/, '');
      assert(n1 === 'Alice' && n2 === 'Bob', `4006 myName=${n1} newChief=${n2}`);
    }
    {
      const dv = new DataView(B.got[bBefore + 2].payload.buffer, B.got[bBefore + 2].payload.byteOffset, 43);
      const name = new TextDecoder().decode(B.got[bBefore + 2].payload.slice(8, 23)).replace(/\0+$/, '');
      assert(dv.getUint32(0, true) === 2 && name === 'Bob' && dv.getUint32(23, true) === 1,
        'kind2 chief=Bob chiefFlag=1');
    }
    // B 6069（最後一人）→ 解散、無廣播
    const bBefore2 = B.got.length;
    B.sendRaw(6069);
    assert(B.got.length === bBefore2, 'dissolve: no frames to leaver');
    assert(mgr.rooms.size === 0, 'rooms empty after dissolve');
  }

  // 14. 3007 快速加入（quickFlag=1 無 roomKey）→ 無房時忽略
  {
    const before = A.got.length;
    const p = new Uint8Array(20);
    const dv0 = new DataView(p.buffer);
    dv0.setUint32(4, 1, true);
    A.sendRaw(3007, p);
    assert(A.got.length === before, 'quick join with no rooms = ignored');
  }

  // 15. 比賽中離場 → 76 強制結束（r38：線路 opcode 0x4C → 8280 T_MSG_NET_045）+ kind3 + 3002
  {
    const p75 = new Uint8Array(75);
    new DataView(p75.buffer).setUint32(58, 4, true);
    A.sendRaw(3005, p75);
    const key = [...mgr.rooms.values()][0].roomKey;
    {
      const join20 = new Uint8Array(20);
      new DataView(join20.buffer).setUint32(8, key, true);
      join20.fill(0xff, 12, 20);
      B.sendRaw(3007, join20);
      A.got.length -= 2;                    // discard kind1+3002 (join side handled)
      B.got.length -= 7;
    }
    B.sendRaw(15301);
    A.got.length -= 1; B.got.length -= 1;   // kind2 refresh
    A.sendRaw(6022, new Uint8Array([0, 0, 0, 0]));
    A.got.length -= 1; B.got.length -= 1;   // 6301
    A.sendRaw(9100);
    B.sendRaw(9100);
    A.got.length -= 11; B.got.length -= 11; // playing bundle
    const room = mgr.rooms.get(key)!;
    assert(room.matchState === 'playing', '15.1 match playing');
    const aBefore = A.got.length;
    const bBefore = B.got.length;
    B.sendRaw(6069);
    const aOps = A.got.slice(aBefore).map((f) => f.opcode);
    assert(JSON.stringify(aOps) === JSON.stringify([76, 6017, 3002]),
      `15.2 A forced-end ops=${JSON.stringify(aOps)}`);
    assert(room.matchState === 'idle', '15.2 match reset to idle');
    assert(B.got.length === bBefore + 1, '15.2 leaver gets roomlist only');
    A.sendRaw(6069);
    assert(mgr.rooms.size === 0, '15.3 dissolve');
  }

  // 16. r80 P1-11 防作弊落地：packFlags 單元向量＋7072 驗證（DUPLICATE/HASH_MISMATCH/UNSOLICITED/LEN）
  //     → anticheat_reports 落盤＋7043 [-3][name15]（sub_A2D2A0 踢除流程）＋50ms 拆線
  {
    const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
    const name15 = (n: string) => [...new TextEncoder().encode(n.slice(0, 15))];
    // 16.0 sub_5BA950 逐位鏡像向量：bit i 成立 iff byte==1（非 1 值不設位）；區塊窗
    // blk0/3→base0（32B）、blk1/4→base32、blk2→base64（僅 20B）；sub_A2A940 基底 v5=+672 blk3/4、v7=+736 blk0/1/2
    {
      const z = new Uint8Array(148);
      assert(JSON.stringify(expectedHashes(z)) === JSON.stringify([0, 0, 0, 0, 0]), '16.0 zero flags -> 0×5');
      const f = new Uint8Array(148);
      f[0] = 1; f[31] = 1;              // h3 = rec+672..703 → bit0, bit31（a1[i]→bit i）
      f[32] = 1;                        // h4 = rec+704..735 bit 0
      f[64] = 1; f[95] = 1;             // h0 = rec+736..767 → bit0, bit31
      f[96] = 1;                        // h1 = rec+768..799 bit 0
      f[128] = 1; f[147] = 1;           // h2 = rec+800..819 → bit0, bit19（20B 窗）
      f[5] = 2;                         // 非 1 值不設位
      const [h3, h4, h0, h1, h2] = expectedHashes(f);
      assert(h3 === ((1 | (1 << 31) >>> 0) >>> 0) && h4 === 1
        && h0 === ((1 | (1 << 31) >>> 0) >>> 0) && h1 === 1
        && h2 === ((1 | 1 << 19) >>> 0), `16.0 packFlags vectors ${h3}/${h4}/${h0}/${h1}/${h2}`);
      assert((h2 & 0xFFF00000) === 0, '16.0 h2 domain ≤ 20 bits');
      assert(packFlags(f.subarray(64), 2) === h2, '16.0 h2 = pack(rec+736, blk2) 基底對齊');
      assert(packFlags(f.subarray(0), 3) === packFlags(f.subarray(0), 0), '16.0 blk0/3 同窗（decompile 共體）');
    }
    // 16.1 建房＋B 入場 ready → 6022（空 payload）→ 9100×2 → playing（7071 廣播 → A/B armed）
    const p75 = new Uint8Array(75);
    new DataView(p75.buffer).setUint32(58, 4, true);
    A.sendRaw(3005, p75);
    const key = [...mgr.rooms.values()][0].roomKey;
    {
      const join20 = new Uint8Array(20);
      new DataView(join20.buffer).setUint32(8, key, true);
      join20.fill(0xff, 12, 20);
      B.sendRaw(3007, join20);
      A.got.length -= 2; B.got.length -= 7;
    }
    B.sendRaw(15301);
    A.got.length -= 1; B.got.length -= 1;   // kind2 refresh
    A.sendRaw(6022);
    A.got.length -= 1; B.got.length -= 1;   // 6301
    A.sendRaw(9100); B.sendRaw(9100);
    A.got.length -= 11; B.got.length -= 11; // playing bundle（8304/7071/6140,9135,9141,9142×2/8072）
    const room = mgr.rooms.get(key)!;
    assert(room.matchState === 'playing', '16.1 playing (7071 armed A/B)');
    const reports = () => store.anticheatReports();
    const n0 = reports().length;
    // 16.2 合規回報：80B 全 0 hash＝mirror 基線 → 通過、無回覆
    const cBefore = A.got.length;
    B.sendRaw(7072, new Uint8Array(80));
    assert(A.got.length === cBefore, '16.2 valid 7072 silent');
    // 16.3 DUPLICATE：同輪挑戰第二筆 → 7043 [-3][Bob]＋拆線＋落盤
    B.sendRaw(7072, new Uint8Array(80));
    {
      const bf = B.got.at(-1)!;
      const nm = name15('Bob');
      assert(bf.opcode === 7043 && bf.payload.length === 19
        && new DataView(bf.payload.buffer, bf.payload.byteOffset, 19).getInt32(0, true) === -3
        && [...bf.payload.slice(4, 7)].every((b, i) => b === nm[i]), '16.3 B 7043 [-3][Bob] 19B');
    }
    await sleep(100);
    assert(log.includes('B destroyed'), '16.3 B destroyed (50ms)');
    assert(reports().at(-1)?.kind === 'DUPLICATE' && reports().at(-1)?.user === 'Bob', '16.3 report DUPLICATE/Bob');
    // 16.4 HASH_MISMATCH：A armed 未答；h3 填非鏡像值（h2 合法）→ mirror 重算比對不符 → 踢除
    {
      const p = new Uint8Array(80);
      new DataView(p.buffer).setUint32(60, 0xdeadbeef, true);
      A.sendRaw(7072, p);
    }
    {
      const af = A.got.at(-1)!;
      const nm = name15('Alice');
      assert(af.opcode === 7043 && [...af.payload.slice(4, 9)].every((b, i) => b === nm[i]), '16.4 A 7043 [-3][Alice]');
    }
    await sleep(100);
    assert(log.includes('A destroyed'), '16.4 A destroyed');
    assert(reports().at(-1)?.kind === 'HASH_MISMATCH' && reports().at(-1)?.user === 'Alice', '16.4 report HASH_MISMATCH/Alice');
    // 16.5 UNSOLICITED：全新 session（從未 armed）合規形 80B → 踢除
    const C = makeClient(router, { name: 'C', log });
    login(C, 'Cindy');
    C.sendRaw(3001); C.got.length -= 14;
    C.sendRaw(7072, new Uint8Array(80));
    {
      const cf = C.got.at(-1)!;
      const nm = name15('Cindy');
      assert(cf.opcode === 7043 && [...cf.payload.slice(4, 9)].every((b, i) => b === nm[i]), '16.5 C 7043 [-3][Cindy]');
    }
    await sleep(100);
    assert(log.includes('C destroyed'), '16.5 C destroyed');
    assert(reports().at(-1)?.kind === 'UNSOLICITED' && reports().at(-1)?.user === 'Cindy', '16.5 report UNSOLICITED/Cindy');
    // 16.6 LEN：10B → 第一線檢查（UNSOLICITED 之前）→ 踢除
    const D = makeClient(router, { name: 'D', log });
    login(D, 'Dave');
    D.sendRaw(3001); D.got.length -= 14;
    D.sendRaw(7072, new Uint8Array(10));
    assert(D.got.at(-1)!.opcode === 7043 && D.got.at(-1)!.payload.length === 19, '16.6 D 7043 (LEN) 19B');
    await sleep(100);
    assert(log.includes('D destroyed'), '16.6 D destroyed');
    assert(reports().at(-1)?.kind === 'LEN' && reports().at(-1)?.user === 'Dave', '16.6 report LEN/Dave');
    assert(reports().length - n0 === 4, `16.7 4 violations logged (got ${reports().length - n0})`);
    A.sendRaw(6069);                              // 16.8 清場（session 已被踢除但 harness 仍可送）
    B.sendRaw(6069);
    assert(mgr.rooms.size === 0 && !mgr.ghosts.size, '16.8 cleaned');
  }

  // 17. r81 P2-12 重連完整流：比賽中斷線＝ghost（席位保留、比賽繼續不 76）＋ 3001 同名 rejoin
  //     （restore bundle＝join bundle＋8304/7071(arm)/gamesync unicast）＋ grace sweep（逾時除名語義）
  {
    const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
    const opsOf = (c: TestClient, from: number) => c.got.slice(from).map((f) => f.opcode);
    // 17.1 建房＋B 入場 ready → 6022 → 9100×2 → playing（樣板同 §16）
    const p75 = new Uint8Array(75);
    new DataView(p75.buffer).setUint32(58, 4, true);
    A.sendRaw(3005, p75);
    const key = [...mgr.rooms.values()][0].roomKey;
    {
      const join20 = new Uint8Array(20);
      new DataView(join20.buffer).setUint32(8, key, true);
      join20.fill(0xff, 12, 20);
      B.sendRaw(3007, join20);
      A.got.length -= 2; B.got.length -= 7;
    }
    B.sendRaw(15301);
    A.got.length -= 1; B.got.length -= 1;
    A.sendRaw(6022);
    A.got.length -= 1; B.got.length -= 1;
    A.sendRaw(9100); B.sendRaw(9100);
    A.got.length -= 11; B.got.length -= 11;
    const room = mgr.rooms.get(key)!;
    assert(room.matchState === 'playing', '17.1 playing');
    // 17.2 B 斷線（handleDisconnect＝TCP close 路徑）→ ghost：比賽繼續、A 無新幀（無 76/kind3）
    process.env.RECONNECT_GRACE_MS = '2000';      // 17.3 rejoin 前不觸發 sweep（lazy 讀）
    const aBefore = A.got.length;
    handleDisconnect(mgr, allSessions, B.session);
    assert(room.matchState === 'playing', '17.2 match continues after ghost');
    assert(mgr.ghosts.get('Bob') === room.roomKey, '17.2 ghost registered');
    assert(A.got.length === aBefore, '17.2 A got no frames (no 76/kind3)');
    assert(!room.sessions.has(B.session), '17.2 dead session detached');
    // 17.3 B2 同名 re-login → 3001 → restore bundle：4010+kind1×2+6030+6199+6110+8304+7071+gamesync(8)+8072
    const B2 = makeClient(router, { name: 'B2', register: allSessions });
    const b0 = login(B2, 'Bob');
    B2.sendRaw(3001);
    const rb = opsOf(B2, b0);
    // login 尾（1004+1497）＋ restore bundle（join bundle＋8304/7071(arm)/gamesync unicast）
    assert(JSON.stringify(rb) === JSON.stringify([1004, 1497, 4010, 6017, 6017, 6030, 6199, 6110,
      8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]),
      `17.3 restore bundle ops=${JSON.stringify(rb)}`);
    assert(!mgr.ghosts.has('Bob') && room.sessions.has(B2.session), '17.3 ghost cleared, B2 bound');
    assert(room.matchState === 'playing', '17.3 still playing after rejoin');
    {
      const cBefore = A.got.length;
      const p72 = new Uint8Array(80);             // 合規 7072（hash=mirror 0）→ 靜默
      B2.sendRaw(7072, p72);
      assert(A.got.length === cBefore && B2.got.at(-1)!.opcode !== 7043, '17.3 B2 7072 silent (no kick)');
    }
    // 17.4 比賽正常收尾（A 房主）：8499 → A/B2 各 8064 → idle；ghost 無殘留
    const rep = new Uint8Array(43);
    new DataView(rep.buffer).setUint32(0, 1, true);
    new DataView(rep.buffer).setUint32(8, 3, true);
    rep.set(new TextEncoder().encode('Alice'), 16);
    const ab = A.got.length; const bb = B2.got.length;
    A.sendRaw(8499, rep);
    assert(JSON.stringify(opsOf(A, ab)) === JSON.stringify([8064])
      && JSON.stringify(opsOf(B2, bb)) === JSON.stringify([8064]), '17.4 8499 -> 8064 both');
    assert(room.matchState === 'idle' && !mgr.ghosts.size, '17.4 idle, ghosts empty');
    A.sendRaw(6069);                              // 清場：chief 移交 Bob → Bob 離開 → 解散
    B2.sendRaw(6069);
    assert(mgr.rooms.size === 0, '17.4 rooms cleaned');
    // 17.5 idle 斷線＝原離場語義（不 ghost）：A solo 建房 → 斷線 → 解散
    process.env.RECONNECT_GRACE_MS = '100';
    A.sendRaw(3005, p75);
    assert(mgr.rooms.size === 1, '17.5 room created');
    handleDisconnect(mgr, allSessions, A.session);
    assert(mgr.rooms.size === 0 && !mgr.ghosts.size, '17.5 idle close -> leave semantics (dissolved, no ghost)');
    // 17.6 grace sweep（2P playing）：B 斷線 → 逾時除名 → A 收 [76, kind3, 3002]（比賽強制結束）
    A.sendRaw(3005, p75);
    const key6 = [...mgr.rooms.values()][0].roomKey;
    {
      const join20 = new Uint8Array(20);
      new DataView(join20.buffer).setUint32(8, key6, true);
      join20.fill(0xff, 12, 20);
      B.sendRaw(3007, join20);
      A.got.length -= 2; B.got.length -= 7;
    }
    B.sendRaw(15301); A.got.length -= 1; B.got.length -= 1;
    A.sendRaw(6022); A.got.length -= 1; B.got.length -= 1;
    A.sendRaw(9100); B.sendRaw(9100);
    A.got.length -= 11; B.got.length -= 11;
    process.env.RECONNECT_GRACE_MS = '120';
    handleDisconnect(mgr, allSessions, B.session);
    assert(mgr.rooms.get(key6)!.matchState === 'playing', '17.6 playing before sweep');
    await sleep(300);
    const aOps6 = A.got.slice(A.got.length - 3).map((f) => f.opcode);
    assert(JSON.stringify(aOps6) === JSON.stringify([76, 6017, 3002]), `17.6 sweep -> A ops=${JSON.stringify(aOps6)}`);
    assert(mgr.rooms.get(key6)!.matchState === 'idle' && !mgr.ghosts.has('Bob'), '17.6 idle after sweep');
    A.sendRaw(6069);
    assert(mgr.rooms.size === 0, '17.6 cleaned');
    delete process.env.RECONNECT_GRACE_MS;
  }

  // ---------- r160 GameEND 四變體 wire 演練（§9.4：線路 opcode 決定分支、皆空 payload）----------
  // 8064（正常結束 r27/r158）與 76（強制結束 r38）生產路徑已釘死；8107/201 無 server 觸發源 RE
  // ——此處以 session 直送證 codec/f wire 路徑（離線演練），生產接線時機留實機 §15.5 #4。
  {
    const GE = makeClient(router, { name: 'GE' });
    for (const op of [8064, 8107, 76, 201]) GE.session.send(op);
    const got = GE.got;
    assert(got.map((f) => f.opcode).join(',') === '8064,8107,76,201',
      `r160 GameEND variants wire traversal=${got.map((f) => f.opcode).join(',')}`);
    assert(got.every((f) => f.payload.length === 0), 'r160 all GameEND variants = empty payload');
  }

  // ---------- r161 builder-only 族 wire 演練（§9.8/§9.14/§9.10；r160 GameEND 慣例延伸）----------
  // r161 盤點：全 src builder 掃描得 18 個「builder 已備零 send 站」op——6901/8306/8309（事件彈窗，
  // 觸發源無 RE）、6350（文件化決策不送）、6013（創角結果，MVP 跳過創角）、8498/8501/8503/8505/
  // 8507/8509（配置/網咖族 §9.8.1）、15016（公告單筆）、9317/9318（對數/階段公告）、8401（階段收尾）、
  // 9111/9132/9132npc（VS 大廳/NPC，r161 NEW builder）。session 直送逐一走 codec/wire（離線演練），
  // 斷言 opcode 序＋payload 尺寸；生產發送時機全部留實機 §15.5（零發明底線不變）。
  {
    const BV = makeClient(router, { name: 'BV' });
    BV.session.send(6901, build6901(1));
    BV.session.send(8306, build8306(1, 2, 3));
    BV.session.send(8309, build8309([1, 2, 3, 4, 5, 6, 7, 8]));
    BV.session.send(6350, build6350('Bob'));
    BV.session.send(6013, build6013(1));
    BV.session.send(8498, build8498(104, [1, 2, 3, 4, 5]));
    BV.session.send(8501, build8501(2, 'Bob'));
    BV.session.send(8503, build8503(1, 2, 3, 50, [9, 8]));
    BV.session.send(8505, build8505());
    BV.session.send(8507, build8507(123));
    BV.session.send(8509, build8509(-1));
    BV.session.send(15016, build15016(9, 5));
    BV.session.send(9317, build9317(3, 2));
    BV.session.send(9318, build9318(1, 2, 3, 4));
    BV.session.send(8401, build8401(1));
    BV.session.send(9111, build9111({
      kind: 1, matchId: 0, userKey: 1, gameId: 'BV', charType: 2,
      appearance: [0, 0, 0, 0], avatarState: 0, teamId: 0, items: [],
      pcbangItemType: 0, pcbangItemID: 0, x: 0, y: 0, z: 0, dir: 0, rotate: 0, emote: 0,
    }));
    BV.session.send(9132, build9132(1, [1, 2, 3, 4, 5, 6, 7], 0, 0, 0));
    BV.session.send(9132, build9132npc(1, 0, 0, 0, 1, 0, 0, 0, 2, 0));
    const ops = BV.got.map((f) => f.opcode);
    assert(ops.join(',') ===
      '6901,8306,8309,6350,6013,8498,8501,8503,8505,8507,8509,15016,9317,9318,8401,9111,9132,9132',
      `r161 builder-only wire traversal=${ops.join(',')}`);
    const sizes = BV.got.map((f) => f.payload.length);
    assert(JSON.stringify(sizes) === JSON.stringify(
      [4, 12, 32, 15, 4, 24, 19, 28, 0, 12, 2, 6, 8, 16, 4, 91, 38, 37]),
      `r161 payload sizes=${JSON.stringify(sizes)}`);
  }

  // ---------- r165 P2-16 slowCheck 單元（index.ts/observer 接線的離線單元）----------
  {
    const out: Uint8Array[] = [];
    let destroyed = 0;
    let writes = 0;
    const s = new TcpSession(
      (d) => { writes++; if (destroyed === 0) out.push(d); },   // 模擬真 sock：destroy 後 write no-op
      () => destroyed++,
      () => {}, () => {}, () => 0x11223344,
      () => writes >= 3,   // r165 slowCheck：3 幀後視為緩衝超限
    );
    for (let i = 0; i < 5; i++) s.send(10, new Uint8Array([i]));
    assert(destroyed === 1, `r165 slow consumer destroyed once (got ${destroyed})`);
    assert(out.length === 3, `r165 writes stop at cap (got ${out.length})`);
    // 無 slowCheck（makeClient 路徑）＝零行為差
    const plain = new TcpSession(() => {}, () => {});
    plain.send(10);
    assert(destroyed === 1, 'r165 no slowCheck -> no extra destroy');
  }

finish('ROOM');
}
await main();
