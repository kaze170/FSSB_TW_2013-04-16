// Event/announcement/dictionary builder tests (§9.14 event popups + §9.8.1/9.15 dicts + 4014/6013).
// Run: node --experimental-strip-types src/test-event.ts
import {
  build4014, build8107, build76, build201, build8497, build8498, build8500,
  build8501, build8503, build8505, build8507, build8509,
} from './handlers/room.ts';
import { build6901, build8306, build8309 } from './handlers/event.ts';
import { build9171, build9177, build9111, build9132, build9132npc } from './handlers/minigame.ts';
import { build6013 } from './handlers/login.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}

function unitTests(): void {
  {
    const f = build4014(4, 0, 'Alice');
    assert(f.length === 23, `4014 23B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint32(0, true) === 4 && dv.getInt32(4, true) === 0
      && f[8] === 65 && f[9] === 108, '4014 kind=4 err=0 name=Alice');
    const e = build4014(0, -1, 'Bob');
    assert(new DataView(e.buffer).getInt32(4, true) === -1, '4014 err=-1');
  }
  {
    const f = build6901(7);
    assert(f.length === 4 && new DataView(f.buffer).getUint32(0, true) === 7, '6901 kind 4B');
    const f2 = build6901(2, [10, 20, 1, 30]);
    assert(f2.length === 20, `6901 kind2 sub==1 = 20B (got ${f2.length})`);
    const dv = new DataView(f2.buffer);
    assert(dv.getUint32(4, true) === 10 && dv.getUint32(8, true) === 20
      && dv.getUint32(12, true) === 1 && dv.getUint32(16, true) === 30, '6901 season/step/sub/d');
    const f3 = build6901(2, [1, 2, 3]);
    assert(f3.length === 16, '6901 kind2 sub!=1 = 16B');
  }
  {
    const f = build8306(130, 5, 32);
    assert(f.length === 12, '8306 12B');
    const dv = new DataView(f.buffer);
    assert(dv.getUint32(0, true) === 130 && dv.getUint32(4, true) === 5
      && dv.getUint32(8, true) === 32, '8306 kind/x/type');
  }
  {
    const f = build8309([1, 2, 3, 4, 5, 6, 7, 8]);
    assert(f.length === 32, '8309 32B');
    assert(new DataView(f.buffer).getUint32(28, true) === 8, '8309 d7');
  }
  {
    const f = build9171([{ msgId: 1001, text: 'Hello' }, { msgId: 1002, text: 'Win!' }]);
    // 4 + (4+4+5) + (4+4+4) = 29
    assert(f.length === 29, `9171 2 entries = 29B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint32(0, true) === 2, '9171 N=2');
    assert(dv.getUint32(4, true) === 1001 && dv.getUint32(8, true) === 5, '9171 rec0 id=1001 len=5');
    assert(new TextDecoder().decode(f.slice(12, 17)) === 'Hello', '9171 rec0 text');
  }
  {
    const f = build9177(
      [{ baseId: 5000, n: 1, text: 'item', sub: [1, 2] }],
      [{ id: 5005, a: 3, b: 4 }],
    );
    // 4 + (4+4+4+4+4+8+4) + 4 + 12 = 52
    assert(f.length === 52, `9177 1+1 entries = 52B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint32(0, true) === 1, '9177 A=1');
    assert(dv.getUint32(4, true) === 5000 && dv.getUint32(8, true) === 1
      && dv.getUint32(12, true) === 4, '9177 rec baseId/n/len');
    assert(new TextDecoder().decode(f.slice(16, 20)) === 'item', '9177 rec text');
    assert(dv.getUint32(20, true) === 2 && dv.getUint32(24, true) === 1
      && dv.getUint32(28, true) === 2 && dv.getUint32(32, true) === 0, '9177 subN/subs/tail');
    assert(dv.getUint32(36, true) === 1, '9177 B=1');
    assert(dv.getUint32(40, true) === 5005 && dv.getUint32(44, true) === 3
      && dv.getUint32(48, true) === 4, '9177 b-rec id/a/b');
  }
  {
    const f = build6013(1);
    assert(f.length === 4 && new DataView(f.buffer).getUint32(0, true) === 1, '6013 kind 4B');
  }
  {
    // §9.4 GameEND variants: 8107/76/201 all empty (GameENDPacket 不解析 payload)
    assert(build8107().length === 0 && build76().length === 0 && build201().length === 0,
      '8107/76/201 empty');
    assert(build8497(1).length === 1 && build8497(1)[0] === 1, '8497 [u8 flag]');
    const f8 = build8498(104, [1, 2, 3, 4, 5]);
    assert(f8.length === 24, `8498 24B (got ${f8.length})`);
    const dv8 = new DataView(f8.buffer);
    assert(dv8.getUint32(0, true) === 104 && dv8.getUint32(4, true) === 1
      && dv8.getUint32(20, true) === 5, '8498 mode+5 cfg');
    assert(build8500(7).length === 4, '8500 [u32 v]');
    const f1 = build8501(2, 'Bob');
    assert(f1.length === 19 && f1[4] === 66, '8501 kind2 [u32][char15]=19B');
    assert(build8501(4).length === 4, '8501 kind4 4B');
    const f3 = build8503(1, 2, 3, 50, [9, 8]);
    assert(f3.length === 28, `8503 2 items = 28B (got ${f3.length})`);
    assert(build8505().length === 0, '8505 empty');
    assert(build8507(123).length === 12, '8507 12B');
    const f9 = build8509(-1);
    assert(f9.length === 2 && f9[0] === 0xff && f9[1] === 0xff, '8509 i16 -1');
  }
  {
    // §9.8 r161 VS 大廳/NPC 族 builders（形狀＝契約；時機留 §15.5）
    const f = build9111({
      kind: 1, matchId: 7, userKey: 42, gameId: 'Alice', charType: 3,
      appearance: [10, 20, 30, 40], avatarState: 2, teamId: -1 >>> 0,
      items: [5001, 5002], pcbangItemType: 0, pcbangItemID: 0,
      x: 1.5, y: 2.5, z: 3.5, dir: 4, rotate: 0.25, emote: 0,
    });
    assert(f.length === 91 + 8, `9111 2 items = 99B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(dv.getUint32(0, true) === 1 && dv.getUint32(4, true) === 7
      && dv.getUint32(8, true) === 42, '9111 kind/matchId/userKey');
    assert(new TextDecoder().decode(f.slice(12, 17)).replace(/\0+$/, '') === 'Alice', '9111 gameId@12');
    assert(dv.getUint32(55, true) === 2, '9111 items=2@55');
    assert(dv.getUint32(59, true) === 5001 && dv.getUint32(63, true) === 5002, '9111 items@59');
    assert(dv.getUint32(87, true) === 4 && dv.getFloat32(91, true) === 0.25, '9111 dir/rotate');
    assert(dv.getUint32(51, true) === -1 >>> 0, '9111 teamId==-1@51');
  }
  {
    const f = build9132(1, [1, 2, 3, 4, 5, 6, 7], 9, 8, 7);
    assert(f.length === 38, `9132 state 38B (got ${f.length})`);
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    assert(f[0] === 1 && dv.getUint32(1, true) === 1 && dv.getUint32(25, true) === 7
      && f[29] === 9 && dv.getUint32(30, true) === 8 && dv.getUint32(34, true) === 7,
      '9132 [u8 kind][u32×7][u8][u32][u32] layout');
    const n = build9132npc(11, 0, 0, 0, 3, 1.5, 0, 1, 2, 0);
    assert(n.length === 37, `9132 NPCMove 37B (got ${n.length})`);
    const dvn = new DataView(n.buffer);
    assert(dvn.getUint32(0, true) === 11 && dvn.getUint32(16, true) === 3
      && dvn.getFloat32(20, true) === 1.5 && dvn.getUint8(28) === 1
      && dvn.getUint32(29, true) === 2, '9132 NPCMove actor/iDir/rotate/flag/mode');
  }
  console.log(failures ? `${failures} FAILURES` : 'ALL EVENT TESTS PASSED');
  if (failures) process.exit(1);
}
unitTests();
