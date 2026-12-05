// Shared test harness（r74 整理集中）：handshake 客端 + login 流程 + 斷言收尾。
// 此前各 offline suite 各持一份 makeClient/login/assert 副本，現為唯一定義點。
// 僅供 offline suites 使用（真 socket 的 live E2E＝e2e-live.py、test-tournament 自帶 Client）。
import { randomInt } from 'node:crypto';
import { Endpoint, plainWire, keysFromHandshake, SKEY_XOR, CKEY_XOR } from './codec/coder.ts';
import { TcpFramer } from './codec/frame.ts';
import { TcpSession } from './transport/tcpSession.ts';
import type { Router } from './handlers/router.ts';

export interface TestClient {
  name?: string;                        // 標籤（log 前綴；斷言訊息可用）
  cli?: Endpoint;                       // codec endpoint（handshake 後由 setCli 換新 key）
  session: TcpSession;
  got: { opcode: number; payload: Uint8Array }[];
  setCli: (e: Endpoint) => void;
  sendRaw: (opcode: number, payload?: Uint8Array) => void;
}

export interface ClientOpts {
  name?: string;                        // log/destroyed 前綴
  log?: string[];                       // 提供 → session log 與 destroyed 事件收集於此
  register?: Set<unknown>;              // 提供 → session 自動加入（allSessions 慣例）
}

/** in-memory 客端：Endpoint+TcpFramer+TcpSession 全接線；handshake RNG 以佇列餵伺服器端。 */
export function makeClient(router: Router, opts: ClientOpts = {}): TestClient {
  const R1 = randomInt(0, 0x100000000); const R2 = randomInt(0, 0x100000000);
  const skey = (R1 ^ SKEY_XOR) >>> 0; const ckey = (R2 ^ CKEY_XOR) >>> 0;
  let cli = new Endpoint(skey, ckey, false);
  const got: { opcode: number; payload: Uint8Array }[] = [];
  const framer = new TcpFramer(
    (head8) => cli.peekLen(head8),
    (wire) => { const d = cli.decode(wire); if (d.ok) got.push(d); },
  );
  const randQueue = [R1, R2];
  const who = opts.name ?? 'client';
  const session = new TcpSession(
    (data) => framer.feed(data),
    () => opts.log?.push(`${who} destroyed`),
    router.dispatch,
    (m) => opts.log?.push(`${who}: ${m}`),
    () => (randQueue.length ? (randQueue.shift() as number) : 0xdeadbeef),
  );
  opts.register?.add(session);
  return {
    name: opts.name,
    session,
    got,
    get cli() { return cli; },
    setCli: (e: Endpoint) => { cli = e; cli.enabled = true; },
    sendRaw: (opcode, payload = new Uint8Array(0)) => session.onData(cli.encode(opcode, payload)),
  };
}

/** plain 握手 10→1497→12＋1031 cert 登入（userName 寫入 cert@70）；回傳 1031 前的 got 起始 index。 */
export function login(c: TestClient, userName: string): number {
  c.session.onData(plainWire(10));
  const hs = c.got[0];
  if (hs.opcode !== 1497) throw new Error(`no 1497 handshake (got ${hs.opcode})`);
  const [k1, k2] = keysFromHandshake(hs.payload);
  c.setCli(new Endpoint(k1, k2, false));
  c.session.onData(plainWire(12));
  const before = c.got.length;
  const cert = new Uint8Array(172);
  cert.set(new TextEncoder().encode(userName), 70);
  c.session.onData(c.cli!.encode(1031, cert));
  return before;
}

// ---------- 斷言與小工具 ----------

let failures = 0;

/** 共用斷言（失敗計入 suite 計數，finish() 收尾）。 */
export function assert(cond: unknown, msg: string): void {
  if (!cond) { console.error(`FAIL: ${msg}`); failures++; }
}

/** suite 收尾：有失敗 → exit(1)；否則印 ALL X TESTS PASSED。 */
export function finish(suite: string): void {
  if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
  console.log(`ALL ${suite} TESTS PASSED`);
}

/** wire 定寬 char15 → JS 字串（\0 截斷）。 */
export function nameOf(f: Uint8Array, off = 0, n = 15): string {
  return new TextDecoder().decode(f.slice(off, off + n)).replace(/\0+$/, '');
}

/** C→S 定寬 char15 name 欄（\0 補位）。 */
export function name15(s: string): Uint8Array {
  const b = new Uint8Array(15);
  b.set(new TextEncoder().encode(s));
  return b;
}

/** from 起收到的 opcode 序列。 */
export function opsSince(c: TestClient, before: number): number[] {
  return c.got.slice(before).map((f) => f.opcode);
}
