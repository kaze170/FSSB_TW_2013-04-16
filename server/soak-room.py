#!/usr/bin/env python3
"""r131 room-lifecycle soak — 房間 churn／host 交接／kick／滿員邊界（狀態機軸）。

既有房間覆蓋：soak-concurrency（4 房×4 人**靜態**並行）、soak-ghost（比賽中斷線
重連）、e2e-live（單房全流）。**房間生命週期 churn**（create→leave→dissolve 高頻
反覆下 roomKey 單調性／房列表一致性）、**host 交接**（chief leave→4006 移交）、
**5503 kick**、**滿員邊界**（joinRoom 滿員回 null 靜默）從未考驗——RoomManager
狀態累積/殘留（rooms Map 清理）只有此軸能現形。

Self-managed server (node: /tmp/r132.db PORT 52680; bun: /tmp/r133.db PORT 52684).
~150s（12 logins＋churn 窗口）。

Phases:
  A  dissolve churn ×20：create(3005)→3002 取 roomKey→leave(6069)→3003 房列表
     ==0（**解散釘**）×20；roomKey **嚴格遞增**（dissolve 後 key 不重用——
     nextRoomKey 單調 seq 語義釘）
  B  host 交接：A create→B join（B 收 4010 join bundle、A 收 6017 kind1）→
     A leave→**4006 移交**＋房列表 ==1（房存活）→B leave→列表 ==0（解散）
  C  kick flow：A create→B/C join→A(chief) 5503 [name 15B] 踢 B→B 收 6017 kind3
     →房列表 ==1→B 重 join 成功（4010 再到＝踢出實證）→清場解散
  D  room list refresh storm：1 房存活；3 lobby client 各 3003 ×10 突發→
     每人收 ≥10 枚 3002（一致性）→存活
  E  滿員邊界：mode 4 房（cap 8）→7 joiner 全收 4010→第 9 session join→
     **無 4010**（joinRoom 滿員 null 靜默——不炸不廣播）→清場解散→列表 ==0
  F  終態：fresh login＋entry；SIGTERM exit 0

Run: python3 soak-room.py        # node 變體
     python3 soak-room.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-room.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-room bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52680 if RUNTIME == 'node' else 52684   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r132.db' if RUNTIME == 'node' else '/tmp/r133.db'
LOG = '/tmp/r132-room.log' if RUNTIME == 'node' else '/tmp/r133-room-bun.log'
ALIVE = 20000
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def cert_for(name):
    c = bytearray(172)
    c[70:70 + len(name)] = name.encode()
    return bytes(c)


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

    def read_any(self, timeout=1.0):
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
            got.extend(self._pump())
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login(name):
    c = Client(PORT)
    c.handshake()
    c.send(1031, cert_for(name))
    f = [x for x in c.read_any(timeout=3) if x[0] != ALIVE]
    assert [x[0] for x in f][:2] == [1004, 1497] and f[0][1][0] == 0, \
        f'login {name}: {[x[0] for x in f]}'
    c.send(3001)
    entry = [x for x in c.read_any(timeout=1.5) if x[0] != ALIVE]
    c.entry_n = len(entry)   # r130 G 教訓：entry 由 login 排水——重讀必得 0 帧
    return c


def create(c, title):
    pc = bytearray(75)
    pc[8:8 + len(title)] = title.encode()
    pc[58:62] = (4).to_bytes(4, 'little')       # mode 4 → cap 8
    pc[62:66] = b'\xff' * 4                     # levelLimit -1
    pc[66:74] = b'\xff' * 8
    c.send(3005, bytes(pc))


def join(c, key):
    pj = bytearray(20)
    pj[8:12] = key.to_bytes(4, 'little', signed=True)
    pj[12:20] = b'\xff' * 8
    c.send(3007, bytes(pj))


def ops(frames):
    return [x[0] for x in frames]


def list_keys(c, window=1.0):
    """送 3003→回傳房列表**唯一 key 集合**（同事件可觸發多次 list 廣播——
    首跑實錄 kick 觸發 2 次→幀數 2 但房數 1；以 key 集合為準）"""
    c.send(3003)
    f = [x for x in c.read_any(timeout=window) if x[0] != ALIVE]
    return {struct.unpack_from('<I', x[1], 8)[0]
            for x in f if x[0] == 3002 and len(x[1]) >= 12}




def free_wait(port, timeout=30):
    # r114 慣例（soak-config）：等 TCP 埠真正可 bind——前段客端 ephemeral 埠隨機撞上
    # 本 soak 埠且處於 60s TIME_WAIT 時，node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE
    # （r136 verify 實錄：frag:bun 數十連線之一撞 52660）。SO_REUSEADDR 探測。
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


def spawn():
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    return subprocess.Popen([RUNTIME, 'src/index.ts'], cwd=HERE,
                            env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB,
                                 'VERBOSE': '1'},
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


def db_q(sql):
    for _ in range(5):
        try:
            con = sqlite3.connect(DB, timeout=3)
            r = con.execute(sql).fetchall()
            con.close()
            return r
        except sqlite3.Error:
            time.sleep(0.3)
    raise RuntimeError('db query failed')


def rss_kb(pid):
    try:
        for l in open(f'/proc/{pid}/status'):
            if l.startswith('VmRSS'):
                return int(l.split()[1])
    except OSError:
        pass
    return 0


def main():
    if os.path.exists(DB):
        os.remove(DB)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（file db）')
        rss0 = rss_kb(proc.pid)

        # ── A. dissolve churn ×20 ────────────────────────────────────────────
        U = login('roomChurn')
        keys = []
        n_empty = 0
        for i in range(20):
            create(U, 'churn%02d' % i)
            f = [x for x in U.read_any(timeout=0.6) if x[0] not in (ALIVE,)]
            recs = [x for x in f if x[0] == 3002]
            if recs:
                keys.append(struct.unpack_from('<I', recs[-1][1], 8)[0])
            U.send(6069)
            U.read_any(timeout=0.4)
            if list_keys(U, 0.7) == set():
                n_empty += 1
        check(len(keys) == 20 and all(b > a for a, b in zip(keys, keys[1:])),
              f'A1. roomKey 嚴格遞增 x20（{keys[0]}..{keys[-1]}；dissolve 後不重用）')
        check(n_empty == 20,
              f'A2. dissolve 釘：每次 leave→3003 房列表 ==0（{n_empty}/20）')

        # ── B. host 交接＋解散 ────────────────────────────────────────────────
        A = login('roomHA')
        B = login('roomHB')
        create(A, 'hostRoom')
        key = None
        for x in A.read_any(timeout=1.0):
            if x[0] == 3002:
                key = struct.unpack_from('<I', x[1], 8)[0]
        check(key is not None, f'B1. A create → 3002 entry（key={key}）')
        join(B, key)
        fb = [x for x in B.read_any(timeout=1.5) if x[0] != ALIVE]
        fa = A.read_any(timeout=0.5)
        check(4010 in ops(fb) and 6017 in ops(fa),
              f'B2. B join → 4010 bundle；A 收 6017 kind1（B ops={ops(fb)[:6]}）')
        A.send(6069)
        A.read_any(timeout=0.8)          # A 排水（只收 room list——已離房）
        fb = B.read_any(timeout=1.0)     # 4006/kind3 送給**留房成員** B
        ks = list_keys(A, 0.8)
        check(4006 in ops(fb) and ks == {key},
              f'B3. A(chief) leave → 4006 移交給 B（ops={ops(fb)[:6]}）＋房存活'
              f'（keys={ks}）')
        B.send(6069)
        B.read_any(timeout=0.6)
        B.read_any(timeout=0.6)
        n0 = list_keys(A, 0.8)
        check(n0 == set(), f'B4. B(末位) leave → 解散（keys={n0}）')

        # ── C. kick flow ─────────────────────────────────────────────────────
        C3 = login('roomKC')
        create(A, 'kickRoom')
        key = None
        for x in A.read_any(timeout=1.0):
            if x[0] == 3002:
                key = struct.unpack_from('<I', x[1], 8)[0]
        join(B, key)
        B.read_any(timeout=0.8)
        join(C3, key)
        C3.read_any(timeout=0.8)
        A.read_any(timeout=0.5)
        kick = bytearray(15)
        kick[0:len(b'roomHB')] = b'roomHB'
        A.send(5503, bytes(kick))
        fb = [x for x in B.read_any(timeout=1.5) if x[0] != ALIVE]
        ks = list_keys(A, 0.8)
        check(6017 in ops(fb) and ks == {key},
              f'C1. chief 5503 踢 B → B 收 kind3（ops={ops(fb)[:6]}）＋房存活（keys={ks}）')
        join(B, key)
        fb = [x for x in B.read_any(timeout=1.5) if x[0] != ALIVE]
        check(4010 in ops(fb),
              f'C2. B 被踢後重 join 成功（4010 再到＝踢出實證；ops={ops(fb)[:6]}）')
        for c in (A, C3, B):
            c.send(6069)
            c.read_any(timeout=0.4)
        A.read_any(timeout=0.5)
        n0 = list_keys(A, 0.8)
        check(n0 == set(), f'C3. 清場解散（keys={n0}）')

        # ── D. room list refresh storm ───────────────────────────────────────
        D = login('roomSD')
        create(A, 'stormRoom')
        key = None
        for x in A.read_any(timeout=1.0):
            if x[0] == 3002:
                key = struct.unpack_from('<I', x[1], 8)[0]
        join(B, key)
        B.read_any(timeout=0.6)
        A.read_any(timeout=0.4)
        D.read_any(timeout=0.4)
        counts = {}
        for name, c in (('A', A), ('B', B), ('D', D)):
            n = 0
            for _ in range(10):
                c.send(3003)
                f = c.read_any(timeout=0.25)
                n += sum(1 for x in f if x[0] == 3002)
            counts[name] = n
        alive = proc.poll() is None
        check(all(v >= 10 for v in counts.values()) and alive,
              f'D. list refresh storm：3 client x10 3003 → 各收 {counts}'
              f'（≥10 一致）＋存活={alive}')
        for c in (A, B):
            c.send(6069)
            c.read_any(timeout=0.4)
        C3.send(6069)
        C3.read_any(timeout=0.4)
        A.read_any(timeout=0.5)
        n0 = list_keys(A, 0.8)
        check(n0 == set(), f'D2. 清場（keys={n0}）')

        # ── E. 滿員邊界（mode 4 → cap 8）─────────────────────────────────────
        E = login('roomCap')
        create(E, 'capRoom')
        key = None
        for x in E.read_any(timeout=1.0):
            if x[0] == 3002:
                key = struct.unpack_from('<I', x[1], 8)[0]
        joiners = []
        ok4010 = 0
        for i in range(7):
            J = login('capJ%02d' % i)
            join(J, key)
            fj = [x for x in J.read_any(timeout=1.2) if x[0] != ALIVE]
            if 4010 in ops(fj):
                ok4010 += 1
            joiners.append(J)
            E.read_any(timeout=0.2)
        check(ok4010 == 7, f'E1. 7 joiner 全收 4010（{ok4010}/7）')
        J8 = login('capJ08')
        join(J8, key)
        fj = [x for x in J8.read_any(timeout=1.2) if x[0] != ALIVE]
        alive = proc.poll() is None
        check(4010 not in ops(fj) and alive,
              f'E2. 第 9 session join 滿員房 → 無 4010（joinRoom null 靜默）'
              f'＋存活（ops={ops(fj)[:6]}）')
        for c in [E] + joiners:
            c.send(6069)
            c.read_any(timeout=0.25)
        J8.read_any(timeout=0.6)
        n0 = list_keys(J8, 1.0)
        check(n0 == set(), f'E3. 8 人全 leave → 解散（keys={n0}）')
        for c in joiners + [J8, E, D, C3, B, A, U]:
            c.close()
        time.sleep(0.5)

        # ── F. 終態 ──────────────────────────────────────────────────────────
        Z = login('roomZ')
        check(Z.entry_n >= 10, f'F1. fresh login＋entry（{Z.entry_n} 帧）')
        Z.close()
        rows, mx = db_q('SELECT COUNT(*), COALESCE(MAX(id),0) FROM mails')[0]
        check(rows == mx, f'F2. mails 自洽（rows==max=={mx}；seed 永存）')
        print(f'info: RSS {rss0 / 1024:.1f} → {rss_kb(proc.pid) / 1024:.1f} MB'
              f'（12+ logins 房 churn 後）')
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'F3. SIGTERM → exit 0（got {rc}）')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print(f'SOAK ROOM DONE ({RUNTIME})' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
