// Misc log-handler tests (r43 coverage audit): named log handlers run clean, send no frames.
// Run: node --experimental-strip-types src/test-misc.ts
import { Router } from './handlers/router.ts';
import { RoomManager } from './state/rooms.ts';
import { roomHandlers } from './handlers/lobby.ts';
import { miscHandlers } from './handlers/misc.ts';
import { makeClient, login, assert, finish, type TestClient } from './test-support.ts';

const allSessions = new Set<any>();
const mgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
const router = new Router().register(roomHandlers(mgr, allSessions)).register(miscHandlers());

const A = makeClient(router);
login(A, 'Alice');
A.sendRaw(3001);
A.got.length = 0;                    // drain entry bundle

// 5001 club slash-command decode: [u32 kind][u32 len][asciiz]
{
  const p = new Uint8Array(16);
  const dv = new DataView(p.buffer);
  dv.setUint32(0, 3, true); dv.setUint32(4, 7, true);
  p.set(new TextEncoder().encode('inviteX'), 8);
  A.sendRaw(5001, p);
}
// named log handlers run clean (no throw, no frames back)
A.sendRaw(6061); A.sendRaw(6101); A.sendRaw(6151); A.sendRaw(6073);
A.sendRaw(6428, Uint8Array.of(1, 2)); A.sendRaw(6445);
A.sendRaw(8043, new Uint8Array(47));
A.sendRaw(6221);
// r73：6335/6347/6349/6385 升級為真 handler（handlers/friend.ts，會回幀）→ 移入 test-friend 涵蓋
A.sendRaw(7103, Uint8Array.of(2, 1));   // r47: mall tab state [u8 tabId][u8 flag]
// r55: GroupBattle family (8014 8B / 8017 empty / 8431 empty / 8432 8B / 8433 4B)
A.sendRaw(8014, new Uint8Array(8));
A.sendRaw(8017);
A.sendRaw(8431);
A.sendRaw(8432, new Uint8Array(8));
A.sendRaw(8433, Uint8Array.of(2, 0, 0, 0));
assert(A.got.length === 0, `misc handlers send no frames (got ${A.got.length})`);

// r148 Task B：lobby.ts log-only ×10（r142 H1 群）offline 層——payload 同 soak-hsweep H1
{
  const b16 = new Uint8Array(16); b16.set(new TextEncoder().encode('Tgt'), 0);
  const p6038 = new Uint8Array(2 + 4 + 15);
  new DataView(p6038.buffer).setUint16(0, 1, true);
  new DataView(p6038.buffer).setUint32(2, 9, true);
  p6038.set(new TextEncoder().encode('Who'), 6);
  const nm = (s: string, n = 15) => { const b = new Uint8Array(n); b.set(new TextEncoder().encode(s)); return b; };
  A.sendRaw(4001, new Uint8Array([7, 0, 0, 0]));
  A.sendRaw(4017, b16);
  A.sendRaw(6038, p6038);
  A.sendRaw(6095); A.sendRaw(6121); A.sendRaw(6411); A.sendRaw(6413);
  A.sendRaw(8502, new Uint8Array([1, 0, 0, 0]));
  A.sendRaw(8504, new Uint8Array([2, 0, 0, 0]));
  A.sendRaw(8506, new Uint8Array([42, 0, 0, 0]));
  A.sendRaw(8508, nm('Winner'));
  A.sendRaw(6133, nm('SelfList'));
  assert(A.got.length === 0, `lobby log-only ×11 (4001/4017/6038/6095/6121/6411/6413/8502/8504/8506/8508/6133) -> no frames (got ${A.got.length})`);
}
// r148：4005（session 邀請變體）offline——目標在線 → 6039 [u32 0]（r142 H2 wire 對照）
{
  const B = makeClient(router, { register: allSessions, name: 'B' });
  login(B, 'Bob');
  B.got.length = 0;
  const nb = new Uint8Array(15); nb.set(new TextEncoder().encode('Bob'));
  A.sendRaw(4005, nb);
  assert(A.got.length === 0 && B.got.length === 1 && B.got[0].opcode === 6039
    && B.got[0].payload.length === 4
    && new DataView(B.got[0].payload.buffer).getUint32(0, true) === 0,
    `4005 -> B 6039 [u32 0]、A 靜默（got B ${JSON.stringify(B.got.map(f => f.opcode))}）`);
}

// r104: router.dispatch 守衛——handler 例外不得殺 process（滿盒 mails UNIQUE 實證路徑）
{
  const r2 = new Router();
  r2.on(999, () => { throw new Error('boom'); });
  const fake = { send: () => {} } as any;
  r2.dispatch(999, new Uint8Array(0), fake);   // must not throw
  r2.dispatch(12345, new Uint8Array(4), fake); // unknown op -> dbg only
  assert(true, 'router: throwing handler contained (no process kill)');
}

finish('MISC');
