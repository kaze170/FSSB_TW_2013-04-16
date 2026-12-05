// Unit tests for login response builders (spec §9.1 byte-exactness).
// Run: node --experimental-strip-types test-login.ts   (from server/)
import { buildLogin1004, buildLoginError, LOGIN_ERR, buildFriends3408, parseLoginCert, md5hexLower } from './src/handlers/login.ts';

let failures = 0;
function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}

function main(): void {
  // --- parseLoginCert: 1031-style 172B ---
  const cert = new Uint8Array(172);
  cert.set(new TextEncoder().encode('TestUser'), 70);        // [70..84] 15B GameID
  cert.set(Uint8Array.from({ length: 37 }, (_, i) => (i + 1) & 0xff), 118); // [118..154] 37B
  const parsed = parseLoginCert(cert);
  assert(parsed.userName === 'TestUser', `userName="${parsed.userName}"`);
  assert(parsed.cert37.length === 37 && parsed.cert37[0] === 1 && parsed.cert37[36] === 37,
    'cert37 sliced from [118..155)');

  // --- buildLogin1004: length 39 + 8N + 37 + 1, layout §9.1 ---
  const p1004 = buildLogin1004({
    userName: 'TestUser', userGrade: 3, cashPoints: 123456,
    pcBangGrade: 2, ageFlag2: 1,
    servers: [{ serverId: 7, load: 42 }, { serverId: 9, load: 1 }],
    cert37: parsed.cert37, adultFlag: 1,
  });
  assert(p1004.length === 39 + 16 + 37 + 1, `1004 length ${p1004.length}`);
  const dv = new DataView(p1004.buffer);
  assert(dv.getInt32(0, true) === 0, 'resultCode==0');
  const name = new TextDecoder().decode(p1004.subarray(4, 25)).replace(/\0+$/, '');
  assert(name === 'TestUser', `1004 userName="${name}"`);
  assert(dv.getUint32(25, true) === 3, 'userGrade@25');
  assert(dv.getUint32(29, true) === 123456, 'cashPoints@29');
  assert(p1004[33] === 2 && p1004[34] === 1, 'pcBangGrade@33/ageFlag2@34');
  assert(dv.getUint32(35, true) === 2, 'serverCount@35');
  assert(dv.getUint32(39, true) === 7 && dv.getUint32(43, true) === 42, 'server0 {7,42}');
  assert(dv.getUint32(47, true) === 9 && dv.getUint32(51, true) === 1, 'server1 {9,1}');
  for (let i = 0; i < 37; i++) assert(p1004[55 + i] === ((i + 1) & 0xff), `cert37 byte ${i} (r72: 修正運算序——原式恆真)`);
  assert(p1004[92] === 1, 'adultFlag@92 (55+37)');

  // --- buildLoginError paths ---
  assert(buildLoginError(-3).length === 4, 'error payload = i32 only');
  const custom = buildLoginError(LOGIN_ERR.CUSTOM, 'maintenance until 6am');
  assert(custom.length === 4 + 128, 'custom error = i32 + 128B');
  const msg = new TextDecoder().decode(custom.subarray(4, 4 + 22));
  assert(msg.startsWith('maintenance until 6'), `custom msg="${msg}"`);

  // --- 3408: md5hex lowercase + 33B field (32 hex + NUL) ---
  const rec = new Uint8Array(51);
  rec[0] = 1;
  rec.set(new TextEncoder().encode('friend1'), 4);
  const p3408 = buildFriends3408([rec, rec]);
  assert(p3408.length === 4 + 2 * (51 + 33), `3408 length ${p3408.length}`);
  assert(md5hexLower(rec) === md5hexLower(rec) && md5hexLower(rec).length === 32, 'md5 32 hex');
  assert(md5hexLower(rec) === md5hexLower(rec).toLowerCase(), 'md5 lowercase');
  const hexField = new TextDecoder().decode(p3408.subarray(4 + 51, 4 + 51 + 32));
  assert(hexField === md5hexLower(rec), '3408 hex field matches record md5');
  assert(p3408[4 + 51 + 32] === 0, 'hex field NUL-terminated');
  let threw = false;
  try { buildFriends3408([new Uint8Array(50)]); } catch { threw = true; }
  assert(threw, 'non-51B record must throw');

  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log('ALL LOGIN TESTS PASSED');
}
main();
