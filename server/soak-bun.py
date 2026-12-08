#!/usr/bin/env python3
"""r124 bun-runtime soak — load the server under the SECOND runtime.

verify runs smoke/live/replay under bun (light flows), but the whole soak
battery is node-only: load behavior, file-db (node:sqlite) paths, graceful
shutdown and boot sweep were never exercised under bun. This closes it.

Self-skip: `bun` missing -> print SKIP + exit 0 (battery stays green on
node-only environments).

Self-managed server (file DB /tmp/r124.db — exercises DatabaseSync under bun;
PORT 52640). ~25s.

Phases:
  A  login x20 sequential — all 1004 rc=0 (auth under bun)
  B  full match 2P: create/join/ready/6022/9100 x2/8499 -> 8064 x2
  C  mail pair x5: compose -> 6314 -> delete; rows==max 自洽
  D  P2P: 2 peers register (20005 echo), 30x keepalive echo
  E  RSS report (informational; node reference ~64KB/conn)
  F  SIGTERM -> exit 0 (graceful shutdown under bun, r111 path)
  G  restart under bun -> boot sweep online==0 (r118 path under bun,
     node:sqlite UPDATE on file db) + accounts stable + fresh login

Run: python3 soak-bun.py
"""
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52640
P2P_PORT = PORT + 1
DB = '/tmp/r124.db'
LOG = '/tmp/r124-bun.log'
ALIVE = 20000
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def free_wait(port, timeout=30):
    # r114 慣例＋r135 實錄：客端 ephemeral 埠隨機撞本 soak 埠後 60s TIME_WAIT，
    # node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE（retry 無法吸收——窗口遠大於 retry 間隔）。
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




def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def ops(frames):
    return [f[0] for f in frames]


def inner(op, payload):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b''
        self.cli = None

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

    def read_frames(self, want, timeout=2.0):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want <= 0 or len(got) < want):
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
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


def login(name, port=PORT):
    c = Client(port)
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    f = c.read_frames(2, timeout=3)
    assert ops(f) == [1004, 1497] and f[0][1][0] == 0, f'login {name}: {ops(f)}'
    return c


def spawn():
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    return subprocess.Popen(['bun', 'src/index.ts'], cwd=HERE,
                            env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB},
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
    bun = shutil.which('bun')
    if not bun:
        print('SKIP soak-bun（bun 未安裝——node-only 環境保持電池綠）')
        sys.exit(0)
    if os.path.exists(DB):
        os.remove(DB)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. bun server up（file db：node:sqlite DatabaseSync under bun）')

        # ── A. login x20 ─────────────────────────────────────────────────────
        t0 = time.time()
        clients = []
        ok_logins = 0
        for i in range(20):
            try:
                c = login(f'bun{i:03d}')
                clients.append(c)
                ok_logins += 1
            except AssertionError:
                break
        dt = time.time() - t0
        check(ok_logins == 20, f'A. login x20 under bun（{ok_logins}/20，{dt:.1f}s）')
        for c in clients[:10]:
            c.close()
        clients = clients[10:]
        time.sleep(0.5)

        # ── B. full match 2P ─────────────────────────────────────────────────
        A = login('bunA')
        B = login('bunB')
        clients += [A, B]
        for c in (A, B):
            c.send(3001)
            c.read_frames(0, timeout=1.0)
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff\xff\xff\xff'
        A.send(3005, bytes(pc))
        f = A.read_frames(0, timeout=1.0)
        recs = [x for x in f if x[0] == 3002]
        key = struct.unpack_from('<I', recs[-1][1], 8)[0] if recs else 0
        check(key > 0, f'B1. create room（roomKey={key}）')
        pj = bytearray(20)
        pj[8:12] = key.to_bytes(4, 'little')
        pj[12:20] = b'\xff' * 8
        B.send(3007, bytes(pj))
        B.read_frames(0, timeout=0.6)
        A.read_frames(0, timeout=0.4)
        for c in (B, A):
            c.send(15301)
            c.read_frames(0, timeout=0.4)
        A.read_frames(0, timeout=0.3)
        B.read_frames(0, timeout=0.3)
        A.send(6022)
        A.read_frames(0, timeout=1.0)
        B.read_frames(0, timeout=1.0)
        A.send(9100)
        B.send(9100)
        ba = A.read_frames(13, timeout=4)
        bb = B.read_frames(13, timeout=4)
        check(ops(ba) == [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]
              and ops(bb) == ops(ba), 'B2. playing bundle 13 帧 x2（bun runtime）')
        rep = bytearray(43)
        rep[0:4] = (1).to_bytes(4, 'little')
        rep[8:12] = (3).to_bytes(4, 'little')
        rep[12:16] = (2).to_bytes(4, 'little')
        rep[16:21] = b'bunA\0\0\0'
        rep[35:39] = (21).to_bytes(4, 'little')
        rep[39:43] = (14).to_bytes(4, 'little')
        A.send(8499, bytes(rep))
        ea = A.read_frames(1, timeout=3)
        eb = B.read_frames(1, timeout=3)
        check(ops(ea) == [8064] and ops(eb) == [8064], 'B3. 8499 -> 8064 x2')
        pre_accounts = db_q('SELECT COUNT(*) FROM accounts')[0][0]
        matches = db_q('SELECT COUNT(*) FROM match_results')[0][0]
        ids = db_q('SELECT room_id FROM match_results')
        check(matches == 1 and ids and ids[0][0] == key,
              f'B4. match_results 1 row（實值 rows={matches} ids={ids}；room_id={key}）')

        # ── C. mail pair x5 ──────────────────────────────────────────────────
        sent = 0
        for i in range(5):
            pm = bytearray(45)
            pm[0] = 1
            pm[1:8] = b'bunB'
            pm[16:21] = b'bn'
            pm[37:39] = (6).to_bytes(2, 'little')
            pm[39:45] = b'b%02d' % i
            A.send(6310, bytes(pm))
            sent += 1
            time.sleep(0.15)
            fb = B.read_frames(0, timeout=0.8)
            mids = sorted({struct.unpack_from('<I', x[1], 37)[0]
                           for x in fb if x[0] == 6314})
            for mid in mids:
                B.send(6316, bytes([7, 2, mid]))
                B.read_frames(0, timeout=0.4)
        rows, mx = db_q('SELECT COUNT(*), COALESCE(MAX(id),4) FROM mails')[0]
        test_rows = db_q('SELECT COUNT(*) FROM mails WHERE recipient IS NOT NULL')[0][0]
        check(rows == mx and test_rows == 0,
              f'C. mail rows==max=={mx}＋測試信全刪（{sent} 封 pair；seed 4 永存）')

        # ── D. P2P under bun ─────────────────────────────────────────────────
        p = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        p.bind(('127.0.0.1', 0))
        p.settimeout(3)
        echo_ok = 0
        for i in range(31):
            p.sendto(b'\xD1' + inner(20005, struct.pack('<I', i)),
                     ('127.0.0.1', P2P_PORT))
            try:
                d, _ = p.recvfrom(4096)
                if len(d) >= 14 and int.from_bytes(d[2:4], 'little') == 20005:
                    echo_ok += 1
            except socket.timeout:
                break
        check(echo_ok >= 30, f'D. P2P 20005 echo {echo_ok}/31（UDP host under bun）')
        p.close()

        # ── E. RSS（informational） ───────────────────────────────────────────
        print(f'info: bun RSS {rss_kb(proc.pid) / 1024:.1f} MB（node 參考 ~64KB/conn 級）')

        # ── F. graceful shutdown under bun ───────────────────────────────────
        for c in clients:
            c.close()
        time.sleep(0.8)
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'F. SIGTERM -> exit 0（r111 路徑 under bun；got {rc}）')

        # ── G. restart + boot sweep under bun ────────────────────────────────
        proc = spawn()
        try:
            check(wait_up(proc), 'G1. bun 再啟')
            online = db_q("SELECT COUNT(*) FROM sessions WHERE state != 'closed'")[0][0]
            check(online == 0, 'G2. boot sweep under bun（node:sqlite UPDATE 路徑）')
            post_accounts = db_q('SELECT COUNT(*) FROM accounts')[0][0]
            check(post_accounts == pre_accounts,
                  f'G3. accounts 穩定（{post_accounts}=={pre_accounts}；seed 未重灌）')
            c = login('bunFinal')
            c.send(3001)
            f = c.read_frames(14, timeout=2.5)
            check(len(f) >= 10, f'G4. fresh login＋entry（{len(f)} 帧）')
            c.close()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK BUN DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
