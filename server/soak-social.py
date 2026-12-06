#!/usr/bin/env python3
"""r139 social persistence soak — friend/guild/mail 寫操作的跨重啟持久化＋在線推送。

盤點（r139）：mailbox 滿盒/洞重用已被 soak-memory 釘、friend 寫操作 live 面已被
e2e-live r73 段釘、guild 流 6440/6444/6450/6452/6456 亦然；唯一真缺口＝**social 表
的 restart 面**（soak-restart 只釘 accounts/sessions/mails/match_results——
friend_edges／clubs／club_members 跨重啟零測試）＋寫操作的**在線推送**組合面。

Self-managed server (node: /tmp/r142.db PORT 52730; bun: /tmp/r143.db PORT 52734;
VERBOSE=1). ~23s。

Phases:
  S1  6335 add offline friend2 → 6344(2) 18B＋DB friend_edges kind=1
  S2  6347 block friend2 → 6346(2) 17B＋DB kind=4（upsert 同行）
  S3  再 6335 → kind 4→1（非 dup——status==1 才擋）
  S4  6335 add 在線 Bob → 6344(2)＋**B 推 6340**＋DB edge
  S5  6310 寫信給在線 Bob → mails 落庫＋**B 推 6314**（41B）
  S6  6450 create SoakClub → 6451+6009(clubId)＋DB clubs+club_members
  S7  6349 delete Bob → 6348＋**B 推 6336**＋DB Alice→Bob 邊消失（friend2 留）
  S8  6307 開信 → 6306 content
  S9  SIGTERM exit 0 → 同 DB restart
  S10 fresh login → 6385 → 6300 records 含 friend2（Bob 已刪不在）＋DB 對帳
  S11 6456 → 6446 clubId 持久＋6441＋DB 對帳
  S12 6307 → 6306（mail 持久）＋DB 對帳
  S13 SIGTERM exit 0

Run: python3 soak-social.py        # node 變體
     python3 soak-social.py bun    # bun 變體（缺失自 SKIP rc0）
     (re-runnable: fresh DB each run)
"""
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import time

RUNTIME = sys.argv[1] if len(sys.argv) > 1 else 'node'
if RUNTIME not in ('node', 'bun'):
    print(f'usage: soak-social.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-social bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52730 if RUNTIME == 'node' else 52734   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r142.db' if RUNTIME == 'node' else '/tmp/r143.db'
LOG = '/tmp/r142-social.log' if RUNTIME == 'node' else '/tmp/r143-social-bun.log'
ALIVE = 20000
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def free_wait(port, timeout=30):
    # r114 慣例＋r135 實錄：客端 ephemeral 埠撞本 soak 埠後 60s TIME_WAIT——
    # node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE（retry 無法吸收）。
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(('0.0.0.0', port))
            s.close()
            return True
        except OSError:
            s.close()
            time.sleep(0.3)
    return False


def cert_for(name):
    c = bytearray(172)
    c[70:70 + len(name)] = name.encode()
    return bytes(c)


def mail_payload(to, title, text):
    p = bytearray(39 + len(text))
    p[0] = 1
    p[1:16] = to.encode().ljust(15, b'\x00')
    p[16:37] = title.encode().ljust(21, b'\x00')
    p[37:39] = len(text).to_bytes(2, 'little')
    p[39:] = text.encode()
    return bytes(p)


class Client:
    def __init__(self, port=PORT):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b''
        self.cli = None
        self.eof = False

    def handshake(self):
        self.sock.sendall(plain_wire(10))
        while len(self.buf) < 24:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError('eof during handshake')
            self.buf += chunk
        skey, ckey = keys_from_handshake(self.buf[8:24])
        self.buf = b''
        self.cli = Endpoint(skey, ckey, False)
        self.cli.enabled = True
        self.sock.sendall(plain_wire(12))

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def _pump(self):
        out = []
        while len(self.buf) >= 8:
            head = self.buf[:8]
            w = self.cli.recv.w
            ln = ((head[2] | (head[4] << 8)) ^ w) & 0xFFFF
            if len(self.buf) < 8 + ln:
                break
            frame, self.buf = self.buf[:8 + ln], self.buf[8 + ln:]
            out.append(self.cli.decode(frame))
        return out

    def read_any(self, timeout=1.5):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    self.eof = True
                    break
                self.buf += chunk
            except socket.timeout:
                continue
            for f in self._pump():
                if f[0] != ALIVE:
                    got.append(f)
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def ops(frames):
    return [x[0] for x in frames]


def login(name):
    c = Client()
    c.handshake()
    c.send(1031, cert_for(name))
    deadline = time.time() + 3
    f = []
    while time.time() < deadline:
        f += [x for x in c.read_any(0.1) if x[0] != ALIVE]
        if ops(f)[:2] == [1004, 1497]:
            break
    assert ops(f)[:2] == [1004, 1497] and f[0][1][0] == 0, f'login {name}: {ops(f)}'
    return c


def db_one(sql):
    for _ in range(5):
        try:
            con = sqlite3.connect(f'file:{DB}?mode=ro', uri=True, timeout=3)
            r = con.execute(sql).fetchone()
            con.close()
            return r
        except sqlite3.Error:
            time.sleep(0.3)
    raise RuntimeError('db query failed')


def spawn():
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    return subprocess.Popen(
        [RUNTIME, 'src/index.ts'], cwd=HERE,
        env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB, 'VERBOSE': '1'},
        stdout=log, stderr=subprocess.STDOUT)


def wait_up(proc, timeout=45):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False


def stop(proc):
    proc.terminate()
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = -9
    return rc


def main():
    for p in (DB, LOG):
        if os.path.exists(p):
            os.remove(p)   # LOG 亦清（r137：append 殘留毒化 forensics——本 soak 雖無 log 斷言仍循慣例）
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（file db；VERBOSE）')

        # ── S1. 6335 add offline ─────────────────────────────────────────
        A = login('Alice')
        A.send(6335, b'friend2'.ljust(15, b'\x00'))
        f = [x for x in A.read_any() if x[0] != ALIVE]
        kind1 = db_one("SELECT kind FROM friend_edges WHERE owner='Alice' AND peer='friend2'")
        check(ops(f) == [6344] and len(f[0][1]) == 18 and f[0][1][15] == 2
              and kind1 == (1,),
              f'S1. 6335 friend2 → 6344(2) 18B＋DB kind=1（got {ops(f)}／DB {kind1}）')

        # ── S2. 6347 block ───────────────────────────────────────────────
        A.send(6347, b'friend2'.ljust(15, b'\x00'))
        f = [x for x in A.read_any() if x[0] != ALIVE]
        kind4 = db_one("SELECT kind FROM friend_edges WHERE owner='Alice' AND peer='friend2'")
        check(ops(f) == [6346] and len(f[0][1]) == 17 and f[0][1][15] == 2
              and kind4 == (4,),
              f'S2. 6347 block → 6346(2) 17B＋DB kind=4 upsert 同行（DB {kind4}）')

        # ── S3. 再 add（kind 4→1，status==1 才算 dup）─────────────────────
        A.send(6335, b'friend2'.ljust(15, b'\x00'))
        f = [x for x in A.read_any() if x[0] != ALIVE]
        kind1b = db_one("SELECT kind FROM friend_edges WHERE owner='Alice' AND peer='friend2'")
        check(ops(f) == [6344] and f[0][1][15] == 2 and kind1b == (1,),
              f'S3. 再 6335（黑名單後）→ 6344(2)＋DB kind 回 1（DB {kind1b}）')

        # ── S4. add 在線 Bob → 6340 push ────────────────────────────────
        B = login('Bob')
        B.read_any(0.3)
        A.send(6335, b'Bob'.ljust(15, b'\x00'))
        fa = [x for x in A.read_any() if x[0] != ALIVE]
        fb = [x for x in B.read_any() if x[0] != ALIVE]
        edge = db_one("SELECT kind FROM friend_edges WHERE owner='Alice' AND peer='Bob'")
        check(ops(fa) == [6344] and 6340 in ops(fb)
              and fb[ops(fb).index(6340)][1][0:5] == b'Alice'
              and edge == (1,),
              f'S4. 6335 在線 Bob → 6344＋**B 推 6340**（{ops(fb)}）＋DB kind=1')

        # ── S5. 6310 寫信給在線 Bob → 6314 push ─────────────────────────
        A.send(6310, mail_payload('Bob', 'persist', 'survive-restart'))
        time.sleep(0.5)
        fb = [x for x in B.read_any() if x[0] != ALIVE]
        mrow = db_one("SELECT id FROM mails WHERE recipient='Bob' AND body='survive-restart'")
        check(6314 in ops(fb) and mrow is not None,
              f'S5. 6310 → B 推 6314（{ops(fb)}）＋DB mails id={mrow[0] if mrow else "?"}')

        # ── S6. 6450 create club ────────────────────────────────────────
        p = bytearray(29)
        p[0:8] = b'SoakClub'
        p[17] = 2
        p[18] = 3
        p[19:22] = b'url'
        p[22] = 5
        p[23:28] = b'hello'
        A.send(6450, bytes(p))
        f = [x for x in A.read_any() if x[0] != ALIVE]
        GID = struct.unpack_from('<I', f[1][1], 35)[0] if ops(f) == [6451, 6009] else None
        club = db_one("SELECT id FROM clubs WHERE name='SoakClub'")
        memb = db_one("SELECT club_id FROM club_members WHERE name='Alice' AND club_id > 42")
        check(ops(f) == [6451, 6009] and GID is not None and GID > 42
              and club == (GID,) and memb == (GID,),
              f'S6. 6450 SoakClub → 6451+6009(clubId={GID})＋DB clubs/club_members'
              f'（seed Alice 已在 club 42——新會員制＝雙行並存）')

        # ── S7. 6349 delete Bob → 6336 push（須 B→A 反向邊存在——r73 語義）──
        B.send(6335, b'Alice'.ljust(15, b'\x00'))
        fb0 = [x for x in B.read_any() if x[0] != ALIVE]
        rev = db_one("SELECT kind FROM friend_edges WHERE owner='Bob' AND peer='Alice'")
        A.read_any(0.5)   # 排水：B 加 A 時 A 在線也收 6340 push（勿污染 6348 斷言）
        A.send(6349, b'Bob'.ljust(15, b'\x00'))
        fa = [x for x in A.read_any() if x[0] != ALIVE]
        fb = [x for x in B.read_any() if x[0] != ALIVE]
        gone1 = db_one("SELECT kind FROM friend_edges WHERE owner='Alice' AND peer='Bob'")
        gone2 = db_one("SELECT kind FROM friend_edges WHERE owner='Bob' AND peer='Alice'")
        check(ops(fb0) == [6344] and rev == (1,)
              and ops(fa) == [6348] and 6336 in ops(fb)
              and gone1 is None and gone2 is None,
              f'S7. B 6335 Alice（反向邊）→ A 6349 Bob → 6348＋B 推 6336（{ops(fb)}）'
              f'＋DB 雙向邊全刪（{gone1}/{gone2}）')

        # ── S8. 開信（所有權＝收件者 Bob——Alice 開 Bob 的信會被 mailById 閘拒）──
        mid = mrow[0]
        B.send(6307, bytes([mid]))
        f = [x for x in B.read_any() if x[0] != ALIVE]
        check(ops(f) == [6306] and f[0][1][1] == mid and f[0][1][4:] == b'survive-restart',
              f'S8. B 6307 開信 id={mid} → 6306 content')

        # ── S9. restart ─────────────────────────────────────────────────
        rc = stop(proc)
        check(rc == 0, f'S9. SIGTERM → exit 0（got {rc}）')
        proc = spawn()
        check(wait_up(proc), 'S9. restart（同 DB）up')

        # ── S10. friend_edges 持久 ─────────────────────────────────────
        A2 = login('Alice')
        A2.send(6385)
        f = [x for x in A2.read_any() if x[0] != ALIVE]
        names = set()
        if f and f[0][0] == 6300:
            blob = f[0][1]
            for i in range(len(blob) // 32):
                rec = blob[i * 32:(i + 1) * 32]
                nm = rec[4:19].split(b'\x00')[0]   # 記錄＝[u32?][char15 name][u8 type]（e2e-live r73 佈局）
                if nm:
                    names.add(nm.decode(errors='replace'))
        edges = db_one("SELECT COUNT(*) FROM friend_edges WHERE owner='Alice'")
        f2kind = db_one("SELECT kind FROM friend_edges WHERE owner='Alice' AND peer='friend2'")
        check('friend2' in names and 'Bob' not in names
              and edges == (1,) and f2kind == (1,),
              f'S10. restart 後 6385 → 6300 含 friend2 不含 Bob＋DB 對帳'
              f'（names={sorted(names)}／edges {edges}）')

        # ── S11. clubs/club_members 持久 ────────────────────────────────
        A2.send(6456)
        f = [x for x in A2.read_any() if x[0] != ALIVE]
        club = db_one("SELECT id FROM clubs WHERE name='SoakClub'")
        memb = db_one("SELECT club_id FROM club_members WHERE name='Alice' AND club_id > 42")
        gid_ok = f and f[0][0] == 6446 and GID.to_bytes(4, 'little') in f[0][1]   # clubId@offset1
        check(ops(f)[:2] == [6446, 6441] and gid_ok
              and club == (GID,) and memb == (GID,),
              f'S11. restart 後 6456 → 6446 clubId=={GID}＋6441＋DB 對帳（{ops(f)[:2]}）')

        # ── S12. mails 持久（fresh B login＝收件者）──────────────────────
        B2 = login('Bob')
        B2.send(6307, bytes([mid]))
        f = [x for x in B2.read_any() if x[0] != ALIVE]
        mrow2 = db_one("SELECT id, body FROM mails WHERE recipient='Bob' AND body='survive-restart'")
        check(ops(f) == [6306] and f[0][1][1] == mid
              and mrow2 == (mid, 'survive-restart'),
              f'S12. restart 後 B 6307 id={mid} → 6306 content＋DB 對帳')

        # ── S13. SIGTERM ────────────────────────────────────────────────
        A.close(); B.close(); A2.close(); B2.close()
        rc = stop(proc)
        check(rc == 0, f'S13. SIGTERM → exit 0（got {rc}）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-social {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
