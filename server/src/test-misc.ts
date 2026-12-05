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
