// Mailbox-family tests (§13.4 item 11): builder byte-exactness + 6316/6307 flows.
// Run: node --experimental-strip-types server/src/test-mailbox.ts
import { Router } from './handlers/router.ts';
import { RoomManager } from './state/rooms.ts';
import { roomHandlers } from './handlers/lobby.ts';
import {
  build6773, build6306, build6308, build6315, build6317, build5202, mailById,
  build6301Mails, build6302Gifts,
} from './handlers/mailbox.ts';
import { MVP_MAILS, type Mail } from './state/seed.ts';
import { makeClient, login, assert, finish, type TestClient } from './test-support.ts';


// ---------- unit ----------
function unitTests(): void {
  const text = MVP_MAILS[0], gift = MVP_MAILS[2];
  assert(build6773(1, MVP_MAILS.filter((m) => !m.gift && !m.clubId)).length === 8 + 96,
    '6773 type1 2 mails = 104B (12×u32 each)');
  assert(build6773(2, [gift]).length === 8 + 20, '6773 type2 1 mail = 28B (5×u32)');
  {
    // r163: 6301/6302 u8 計數欄上限 255（mails 結構性 ≤255＝u8 id 池；slice 防禦性）
    const many: Mail[] = [];
    for (let i = 0; i < 260; i++) {
      many.push({ id: (i % 255) + 1, from: 'F' + i, title: 'T' + i, text: '' });
    }
    const f1 = build6301Mails(many);
    assert(f1[0] === 255 && f1.length === 1 + 255 * 42,
      `6301 u8 cap 260→255 len=${f1.length} (got ${f1.length})`);
    const f2 = build6302Gifts(many);
    assert(f2[4] === 255 && f2.length === 5 + 255 * 42,
      `6302 u8 cap 260→255 len=${f2.length} (got ${f2.length})`);
  }
  {
    const f = build6773(1, [text]);
    const dv = new DataView(f.buffer);
    assert(dv.getUint32(0, true) === 1 && dv.getUint32(4, true) === 1, '6773 type=1 count=1');
    assert(dv.getUint32(8, true) === 1, '6773 rec0 dword0=id');
  }
  {
    const f = build6306(text);
    assert(f.length === 4 + text.text.length, `6306 = 4+len (got ${f.length})`);
    assert(f[0] === 0 && f[1] === 1, '6306 subkind=0 id=1');
    assert(f[2] === text.text.length && f[3] === 0, '6306 len u16le');
    assert(new TextDecoder().decode(f.slice(4)) === text.text, '6306 text@4');
  }
  {
    const f = build6308(gift);
    // 1(subkind)+1(id)+2(len) + text + 24 + 4 + 2×8
    assert(f.length === 4 + gift.text.length + 24 + 4 + 16, `6308 len (got ${f.length})`);
    assert(f[0] === 1 && f[1] === 3, '6308 subkind=1 id=3');
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    const base = 4 + gift.text.length;
    assert(dv.getUint32(base + 24, true) === 2, '6308 gift n=2');
    assert(dv.getUint32(base + 28, true) === 20 && dv.getUint32(base + 32, true) === 100,
      '6308 gift0 kind=20 val=100');
    assert(dv.getUint32(base + 36, true) === 21 && dv.getUint32(base + 40, true) === 1,
      '6308 gift1 kind=21 val=1');
  }
  assert(build6315(gift).length === 41, '6315 = 41B');
  {
    const f = build6315(gift);
    assert(f[0] === 1, '6315 kind=1');
    assert(new TextDecoder().decode(f.slice(1, 3)).replace(/\0+$/, '') === 'GM', '6315 from@1');
    assert(new TextDecoder().decode(f.slice(16, 21)).replace(/\0+$/, '') === 'Gift', '6315 title@16');
    assert(new DataView(f.buffer).getUint32(37, true) === 3, '6315 id@37');
  }
  {
    const f = build6317(1, [3, 4]);
    assert(f.length === 5, `6317 2 ids = 5B (got ${f.length})`);
    assert(f[0] === 2 && f[1] === 1 && f[2] === 2 && f[3] === 3 && f[4] === 4, '6317 wire');
  }
  {
    const f = build5202(0, 3);
    assert(f.length === 8, `5202 = 8B (got ${f.length})`);
    assert(new DataView(f.buffer).getUint32(0, true) === 0
      && new DataView(f.buffer).getUint32(4, true) === 3, '5202 flag=0 id=3');
  }
  assert(mailById(3)?.gift !== undefined, 'mailById(3) is gift');
  assert(mailById(1)?.gift === undefined, 'mailById(1) is text');
}

// ---------- flow ----------

async function main(): Promise<void> {
  unitTests();

  const mgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
  const allSessions = new Set<any>();
  const router = new Router().register(roomHandlers(mgr, allSessions));

  const A = makeClient(router, { register: allSessions });
  login(A, 'Alice');
  A.sendRaw(3001);
  {
    const ops = A.got.filter((f) => [6301, 6302, 6773, 6315].includes(f.opcode)).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6301, 6302, 6773, 6773, 6315]),
      `A entry mailbox ops=${JSON.stringify(ops)}`);
  }

  // 6307 single open: id 3 → 6308 only（先開信再刪）
  {
    const before = A.got.length;
    A.sendRaw(6307, Uint8Array.of(3));
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6308]), `A 6307 ops=${JSON.stringify(ops)}`);
  }
  // 6307 unknown id → no response
  {
    const before = A.got.length;
    A.sendRaw(6307, Uint8Array.of(99));
    assert(A.got.length === before, '6307 unknown id = no response');
  }

  // 6305 [u32 id] 訊息頁籤開信: id 1 → 6306（r75：與 6307 同語義、u32 欄）
  {
    const before = A.got.length;
    const p = new Uint8Array(4);
    new DataView(p.buffer).setUint32(0, 1, true);
    A.sendRaw(6305, p);
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6306]) && A.got[before].payload[1] === 1,
      `A 6305 ops=${JSON.stringify(ops)} (6306 id=1)`);
  }

  // 6309 領禮: id=3 禮物信 → 5202 [0][3]＋claimed 落庫；重領 → 仍 5202（SQLite changes 冪等）
  {
    const before = A.got.length;
    const p = new Uint8Array(4);
    new DataView(p.buffer).setUint32(0, 3, true);
    A.sendRaw(6309, p);
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([5202]), `A 6309 ops=${JSON.stringify(ops)}`);
    const q = A.got[before].payload;
    assert(q.length === 8 && new DataView(q.buffer, q.byteOffset, q.byteLength).getUint32(0, true) === 0
      && new DataView(q.buffer, q.byteOffset, q.byteLength).getUint32(4, true) === 3, '5202 [0][3]');
    const p2 = new Uint8Array(4);
    new DataView(p2.buffer).setUint32(0, 1, true);
    const before2 = A.got.length;
    A.sendRaw(6309, p2);
    assert(A.got.length === before2, '6309 text mail = no reply');
  }

  // 6316 = button_del_choice 刪除勾選信（r75 翻案）：[1,2] 訊息信 → 6317 flag=0 n=2
  {
    const before = A.got.length;
    A.sendRaw(6316, Uint8Array.of(7, 2, 1, 2));   // [u8 a][u8 b][sel×n]
    const ops = A.got.slice(before).map((f) => f.opcode);
    assert(JSON.stringify(ops) === JSON.stringify([6317]), `A 6316 ops=${JSON.stringify(ops)}`);
    const p = A.got[before].payload;
    assert(p[0] === 2 && p[1] === 0 && p[2] === 2 && p[3] === 1 && p[4] === 2,
      '6316 -> 6317 [2][0][2][1][2]');
    assert(!mailById(1) && !mailById(2), 'mails 1/2 deleted from store');
  }
  // 6316 禮物信 [3] → 6317 flag=1；重刪已刪 id → n=0 不回
  {
    const before = A.got.length;
    A.sendRaw(6316, Uint8Array.of(7, 2, 3));
    const p = A.got[before].payload;
    assert(A.got[before].opcode === 6317 && p[1] === 1 && p[2] === 1 && p[3] === 3,
      '6316 gift delete -> 6317 flag=1 id=3');
    const before2 = A.got.length;
    A.sendRaw(6316, Uint8Array.of(7, 2, 1, 2, 3));
    assert(A.got.length === before2, '6316 re-delete = no reply (n=0 path)');
  }

  // 6310 寫信 → Bob 在線收 6314；Bob 開信 6306；Bob 刪信 6317
  const B = makeClient(router, { register: allSessions });
  login(B, 'Bob');
  {
    const p = new Uint8Array(39 + 12);
    p[0] = 1;                                          // kind
    p.set(new TextEncoder().encode('Bob'), 1);         // char15 to
    p.set(new TextEncoder().encode('Hello'), 16);      // char21 title
    p[37] = 11; p[38] = 0;                             // u16 len
    p.set(new TextEncoder().encode('from Alice!'), 39);
    const bBefore = B.got.length;
    A.sendRaw(6310, p);
    const pushes = B.got.slice(bBefore).filter((f) => f.opcode === 6314);
    assert(pushes.length === 1 && pushes[0].payload.length === 41, 'B got 6314 notify 41B');
    const np = pushes[0].payload;
    const mailId = new DataView(np.buffer, np.byteOffset, np.byteLength).getUint32(37, true);
    assert(new TextDecoder().decode(np.slice(1, 6)).replace(/\0+$/, '') === 'Alice'
      && new TextDecoder().decode(np.slice(16, 21)).replace(/\0+$/, '') === 'Hello' && mailId >= 1,
      '6314 [Alice][Hello][id] (seed deleted earlier -> id 回繞)');
    // Bob 開信（收件人可見）→ 6306
    B.sendRaw(6307, Uint8Array.of(mailId));
    const bops = B.got.slice(bBefore).filter((f) => f.opcode === 6306);
    assert(bops.length === 1, 'B 6307 composed mail -> 6306');
    // A（非收件人）看不到 → 不回
    const aBefore = A.got.length;
    A.sendRaw(6307, Uint8Array.of(mailId));
    assert(A.got.length === aBefore, 'A cannot open B-only mail');
    // Bob 刪除 → 6317；id 釋放（下輪 MAX+1 回繞）
    const bBefore2 = B.got.length;
    B.sendRaw(6316, Uint8Array.of(7, 2, mailId));
    const dp = B.got[bBefore2].payload;
    assert(B.got[bBefore2].opcode === 6317 && dp[1] === 0 && dp[2] === 1 && dp[3] === mailId,
      'B delete composed -> 6317 flag=0');
  }


  // 6065 list ACK / 6729 accept — accepted (no response)
  {
    const before = A.got.length;
    A.sendRaw(6065);
    const nm = new TextEncoder().encode('Alice');
    const nm16 = new Uint8Array(16); nm16.set(nm);          // char16 定寬（真 client 形狀）
    A.sendRaw(6729, nm16);
    A.sendRaw(6729, new Uint8Array(17).fill(0x41));         // malformed >16B → 仍無回
    assert(A.got.length === before, '6065/6729 = no response (char16 + malformed guard)');
  }
  // 6727 公會邀請信開信（r93）: seed id=4（clubId=42）→ 6728 [6][4][42][len][text]；
  //   未知 id → 不回；club mail 不經 6305/6307 誤開
  {
    const before = A.got.length;
    const p = new Uint8Array(4);
    new DataView(p.buffer).setUint32(0, 4, true);
    A.sendRaw(6727, p);
    const f = A.got[before];
    assert(!!f && f.opcode === 6728, `A 6727 id=4 -> 6728 (got ${f?.opcode})`);
    const q = f.payload;
    const tlen = q[6] | (q[7] << 8);
    assert(q[0] === 6 && q[1] === 4 && new DataView(q.buffer, q.byteOffset).getUint32(2, true) === 42
      && tlen === 'Welcome to MyClub!'.length
      && new TextDecoder().decode(q.slice(8)) === 'Welcome to MyClub!',
      `6728 layout [6][4][42][len=${tlen}][text]`);
    const before2 = A.got.length;
    const p2 = new Uint8Array(4);
    new DataView(p2.buffer).setUint32(0, 99, true);
    A.sendRaw(6727, p2);
    assert(A.got.length === before2, '6727 unknown id -> no reply');
    const before3 = A.got.length;
    A.sendRaw(6307, Uint8Array.of(4));                      // 訊息頁籤不可開 club mail
    assert(A.got.length === before3, 'club mail not openable via 6307');
  }

  // ---------- r156 信箱族深挖：compose 邊界＋可見性矩陣 ----------
  // 此時 store 僅剩 seed id=4（club）；1/2/3 已被上方 6316 刪除 → compose id 自 1 起回收。
  function composeBuf(kind: number, to: string, title: string, text: string, lenField?: number): Uint8Array {
    const tb = new TextEncoder().encode(text);
    const p = new Uint8Array(39 + tb.length);
    p[0] = kind;
    p.set(new TextEncoder().encode(to), 1);
    p.set(new TextEncoder().encode(title), 16);
    const l = lenField ?? tb.length;
    p[37] = l & 0xff; p[38] = (l >>> 8) & 0xff;
    p.set(tb, 39);
    return p;
  }

  // 6310 short（<39B）→ ignored（零回幀零落庫）
  {
    const before = A.got.length;
    A.sendRaw(6310, new Uint8Array(20));
    assert(A.got.length === before, '6310 short 20B = ignored');
  }

  // 6310 len 謊報（u16 len=100 > 實際 8B）→ text 截斷至 payload 末端（r143/r152 語義同族）
  {
    const bBefore = B.got.length;
    A.sendRaw(6310, composeBuf(1, 'Bob', 'Liar', 'liar!!!', 100));
    const pushes = B.got.slice(bBefore).filter((f) => f.opcode === 6314);
    assert(pushes.length === 1, 'B got 6314 (len-liar compose still delivers)');
    const mailId = new DataView(pushes[0].payload.buffer, pushes[0].payload.byteOffset, pushes[0].payload.byteLength).getUint32(37, true);
    B.sendRaw(6307, Uint8Array.of(mailId));
    const m = B.got.slice(bBefore).filter((f) => f.opcode === 6306)[0];
    assert(!!m && new TextDecoder().decode(m.payload.slice(4)) === 'liar!!!',
      'len-liar -> 6306 text truncated to actual 8B');
    B.sendRaw(6316, Uint8Array.of(7, 2, mailId));           // cleanup → id 回收
    assert(B.got.slice(bBefore).some((f) => f.opcode === 6317), 'Bob deletes liar mail');
  }

  // 6310 to='' 廣播信：零通知（to 空→無 peer）；寄件者/任何 session 皆可開（mailsFor !m.to）
  const C = makeClient(router, { register: allSessions });   // 先建後登（entry 於 compose 後才取）
  {
    const bBefore = Math.max(A.got.length, B.got.length);
    A.sendRaw(6310, composeBuf(1, '', 'Bcast', 'brd'));
    assert(A.got.slice(bBefore).every((f) => f.opcode !== 6314)
      && B.got.slice(bBefore).every((f) => f.opcode !== 6314),
      'broadcast compose = no 6314 (no recipient)');
    const mailId = 1;
    A.sendRaw(6307, Uint8Array.of(mailId));
    const a6306 = A.got.slice(bBefore).filter((f) => f.opcode === 6306)[0];
    assert(!!a6306 && new TextDecoder().decode(a6306.payload.slice(4)) === 'brd',
      'broadcast openable by sender (Alice)');
    // Carol 事後新進大廳 → entry 6301 含廣播信（N=1＝43B）；無 6315（禮物庫空）
    // rec=[u8 kind@1][u8 unread@2][char15 sender@3..17][char21 title@18..38][u32 id@39]
    login(C, 'Carol');
    C.sendRaw(3001);
    const cEntry = C.got.filter((f) => f.opcode === 6301)[0];
    assert(!!cEntry && cEntry.payload.length === 43
      && new TextDecoder().decode(cEntry.payload.slice(3, 8)).replace(/\0+$/, '') === 'Alice'
      && cEntry.payload[39] === mailId,
      'Carol entry 6301 N=1 contains broadcast (43B)');
    const cBefore = C.got.length;
    C.sendRaw(6307, Uint8Array.of(mailId));
    const c6306 = C.got.slice(cBefore).filter((f) => f.opcode === 6306)[0];
    assert(!!c6306 && c6306.payload.slice(4).every((b, i) => b === a6306.payload.slice(4)[i]),
      'Carol opens broadcast -> same 6306');
    C.sendRaw(6316, Uint8Array.of(7, 2, mailId));           // Carol 刪廣播 → cleanup
    const c6317 = C.got.slice(cBefore).filter((f) => f.opcode === 6317)[0];
    assert(!!c6317 && c6317.payload[1] === 0 && c6317.payload[2] === 1 && c6317.payload[3] === mailId,
      'Carol deletes broadcast -> 6317 flag=0');
  }

  // 6310 addressed（to=Bob 在線）→ 僅收件人 6314＋可開；非收件人（Carol）不可開
  {
    const bBefore = B.got.length;
    const cBefore = C.got.length;
    A.sendRaw(6310, composeBuf(0, 'Bob', 'Priv', 'for Bob'));
    assert(B.got.slice(bBefore).filter((f) => f.opcode === 6314).length === 1
      && C.got.length === cBefore,
      'addressed compose -> only Bob 6314 (Carol silent)');
    const mailId = new DataView(B.got[bBefore].payload.buffer, B.got[bBefore].payload.byteOffset, B.got[bBefore].payload.byteLength).getUint32(37, true);
    C.sendRaw(6307, Uint8Array.of(mailId));
    assert(C.got.length === cBefore, 'Carol cannot open Bob-addressed mail');
    B.sendRaw(6307, Uint8Array.of(mailId));
    const m = B.got.slice(bBefore).filter((f) => f.opcode === 6306)[0];
    assert(!!m && new TextDecoder().decode(m.payload.slice(4)) === 'for Bob', 'Bob opens own mail');
    B.sendRaw(6316, Uint8Array.of(7, 2, mailId));           // cleanup
    assert(B.got.slice(bBefore).some((f) => f.opcode === 6317), 'Bob deletes addressed mail');
  }

  // 6310 offline 收件人 → 零通知；收件人日後進場 entry 6301 補送（持久化鏈）
  {
    const D = makeClient(router, { register: allSessions });
    A.sendRaw(6310, composeBuf(1, 'Dave', 'Persist', 'hi Dave'));
    const mailId = 1;
    // Dave 離線時無任何 session 收 6314（A/B/C 全靜默）
    const aBefore = A.got.length;
    A.sendRaw(6065);
    assert(A.got.length === aBefore && D.got.length === 0, 'offline compose = zero notify');
    login(D, 'Dave');
    D.sendRaw(3001);
    const dEntry = D.got.filter((f) => f.opcode === 6301)[0];
    assert(!!dEntry && dEntry.payload.length === 43 && dEntry.payload[39] === mailId,
      'Dave entry 6301 N=1 contains persisted addressed mail');
    D.sendRaw(6307, Uint8Array.of(mailId));
    const m = D.got.filter((f) => f.opcode === 6306)[0];
    assert(!!m && new TextDecoder().decode(m.payload.slice(4)) === 'hi Dave', 'Dave opens persisted mail');
    D.sendRaw(6316, Uint8Array.of(7, 2, mailId));           // cleanup → id 回收（雙跑冪等）
    assert(D.got.some((f) => f.opcode === 6317), 'Dave deletes persisted mail');
  }

finish('MAILBOX');
}
await main();
