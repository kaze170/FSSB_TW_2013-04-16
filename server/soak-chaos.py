#!/usr/bin/env python3
"""r123 chaos soak — crash (SIGKILL) UNDER mixed parallel load, then recover.

soak-restart (r118) crashes with quiet/idle sessions; soak-mixed (r119) loads
five subsystems but never crashes. This combines them: kill -9 mid-load, then
prove recovery integrity across subsystems.

Self-managed server (file DB /tmp/r123.db, PORT 52630). ~40s.

Cycle 1 — crash under load:
  threads (churn login loops / mail compose loops / P2P ALIVE flood) run 3s
  -> SIGKILL -> restart -> assertions:
  a. boot sweep: sessions online == 0
  b. accounts stable (== pre-kill count; no re-seed, no loss)
  c. mail integrity: rows == MAX(id)（無洞無半寫；in-flight compose **可能**
     失落＝crash 語義——落庫面只須自洽，不須追平發送計數）
  d. FSRE blob rows（match_results）無半寫
  e. fresh login + 3001 entry healthy
  f. recovery compose -> id == MAX+1（PK 續接跨 crash）
Cycle 2 — graceful shutdown under load:
  threads 2.5s -> SIGTERM -> exit 0（r111 路徑在負載下）-> restart ->
  online == 0 ＋ mail id 續接。
Run: python3 soak-chaos.py
"""
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52630
P2P_PORT = PORT + 1
DB = '/tmp/r123.db'
LOG = '/tmp/r123-chaos.log'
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
    log = open(LOG, 'wb')
    return subprocess.Popen(
        ['node', '--experimental-strip-types', 'src/index.ts'], cwd=HERE,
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


def start_load(shared, stop, tag):
    """三條輕負載 thread；各自計數進 shared，連線死/stop 即退出。"""

    def churn():
        i = 0
        while not stop.is_set():
            try:
                c = login(f'{tag}c{i}')
                c.send(3001)
                c.read_frames(0, timeout=0.8)
                c.close()
                shared['churn'] += 1
                i += 1
            except Exception:                 # noqa: BLE001 — crash 時連線死＝預期退出
                return

    def mail():
        try:
            A = login(f'{tag}mA')
            B = login(f'{tag}mB')
        except Exception:                     # noqa: BLE001
            return
        i = 0
        while not stop.is_set():
            try:
                pm = bytearray(45)
                pm[0] = 1
                pm[1:8] = f'{tag}mB'.encode()
                pm[16:21] = b'cx'
                pm[37:39] = (6).to_bytes(2, 'little')
                pm[39:45] = b'c%04d' % i
                A.send(6310, bytes(pm))
                shared['mail_sent'] += 1
                B.read_frames(0, timeout=0.25)
                i += 1
            except Exception:                 # noqa: BLE001
                return

    def p2pflood():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('127.0.0.1', 0))
        try:
            s.sendto(b'\xD1' + inner(20005, struct.pack('<I', 1)),
                     ('127.0.0.1', P2P_PORT))
        except Exception:                     # noqa: BLE001
            return
        while not stop.is_set():
            try:
                s.sendto(b'\xD1' + inner(20005, struct.pack('<I', 9)),
                         ('127.0.0.1', P2P_PORT))
                shared['p2p'] += 1
                time.sleep(0.02)
            except Exception:                 # noqa: BLE001
                return

    ts = [threading.Thread(target=f, daemon=True) for f in (churn, mail, p2pflood)]
    for t in ts:
        t.start()
    return ts


def stop_load(ts, stop):
    stop.set()
    for t in ts:
        t.join(timeout=5)


def main():
    if os.path.exists(DB):
        os.remove(DB)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up')

        # ── cycle 1: crash under load ────────────────────────────────────────
        stop1 = threading.Event()
        shared = {'churn': 0, 'mail_sent': 0, 'p2p': 0}
        ts = start_load(shared, stop1, 'k1')
        time.sleep(3.0)
        pre_accounts = db_q('SELECT COUNT(*) FROM accounts')[0][0]
        pre_matches = db_q('SELECT COUNT(*) FROM match_results')[0][0]
        proc.kill()                             # SIGKILL mid-load
        proc.wait(timeout=5)
        stop_load(ts, stop1)
        check(shared['churn'] >= 3 and shared['mail_sent'] >= 3 and shared['p2p'] >= 20,
              f'1a. 負載實跑（churn {shared["churn"]}／mail_sent {shared["mail_sent"]}／'
              f'p2p {shared["p2p"]}——非空轉才叫 chaos）')
        check(proc.returncode == -9, f'1b. SIGKILL 終止（rc={proc.returncode}）')

        proc = spawn()
        try:
            check(wait_up(proc), '1c. 重啟成功')
            online = db_q("SELECT COUNT(*) FROM sessions WHERE state != 'closed'")[0][0]
            check(online == 0, f'1d. boot sweep 清殘留（online==0）')
            post_accounts = db_q('SELECT COUNT(*) FROM accounts')[0][0]
            check(post_accounts == pre_accounts,
                  f'1e. accounts 穩定（{post_accounts}=={pre_accounts}；crash 無損無重灌）')
            rows, mx = db_q('SELECT COUNT(*), COALESCE(MAX(id),4) FROM mails')[0]
            check(rows == mx,
                  f'1f. mail 落庫面自洽（rows==max=={mx}；in-flight 可能失落＝crash 語義，'
                  '但無半寫無洞）')
            check(db_q('SELECT COUNT(*) FROM match_results')[0][0] == pre_matches,
                  '1g. match_results 無半寫')
            c = login('k1recover')
            c.send(3001)
            f = c.read_frames(14, timeout=2.5)
            check(len(f) >= 10, f'1h. recovery fresh login＋entry（{len(f)} 帧）')
            pm = bytearray(45)
            pm[0] = 1
            pm[1:8] = b'k1mA'
            pm[16:21] = b'rc'
            pm[37:39] = (6).to_bytes(2, 'little')
            pm[39:45] = b'recov1'
            c.send(6310, bytes(pm))
            time.sleep(0.5)
            rows2, mx2 = db_q('SELECT COUNT(*), COALESCE(MAX(id),4) FROM mails')[0]
            check(mx2 == mx + 1 and rows2 == mx2,
                  f'1i. recovery compose id 續接（max {mx2}=={mx}+1；rows==max 無 PK 碰撞）')
            c.close()
        finally:
            stop_load([], threading.Event())     # noop guard
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()

        # ── cycle 2: graceful shutdown UNDER load ────────────────────────────
        proc = spawn()
        try:
            check(wait_up(proc), '2a. server up')
            stop2 = threading.Event()
            shared2 = {'churn': 0, 'mail_sent': 0, 'p2p': 0}
            ts2 = start_load(shared2, stop2, 'k2')
            time.sleep(2.5)
            proc.terminate()
            try:
                proc.wait(timeout=10)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.returncode
            stop_load(ts2, stop2)
            check(rc == 0, f'2b. 負載下 SIGTERM -> exit 0（r111 路徑；got {rc}）')
            proc = spawn()
            check(wait_up(proc), '2c. 再重啟')
            online = db_q("SELECT COUNT(*) FROM sessions WHERE state != 'closed'")[0][0]
            check(online == 0, '2d. 負載下優雅關機零 stale online')
            _, mx3 = db_q('SELECT COUNT(*), COALESCE(MAX(id),4) FROM mails')[0]
            c = login('k2recover')
            pm = bytearray(45)
            pm[0] = 1
            pm[1:8] = b'k2mA'
            pm[16:21] = b'rc2'
            pm[37:39] = (6).to_bytes(2, 'little')
            pm[39:45] = b'recov2'
            c.send(6310, bytes(pm))
            time.sleep(0.5)
            _, mx4 = db_q('SELECT COUNT(*), COALESCE(MAX(id),4) FROM mails')[0]
            check(mx4 == mx3 + 1, f'2e. 第二輪 mail id 續接（{mx4}=={mx3}+1）')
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

    print('SOAK CHAOS DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
