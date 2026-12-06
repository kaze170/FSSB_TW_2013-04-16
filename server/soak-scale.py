#!/usr/bin/env python3
"""r109 capacity-edge soak — 500 concurrent held connections (scale dimension).

Self-managed server (PORT 52475, file DB /tmp/r109.db, log /tmp/r109.log), ~60s.

Existing soaks cover throughput (r97), correctness cross-talk (r98, 16 clients),
churn (r99, sequential), fuzz (r106) — none holds hundreds of connections OPEN
at the same time. This soak probes the scale dimension:

  S. 500 concurrent login+entry (25 worker threads) -> >=99% success; RSS
     snapshot; per-connection RSS cost (info); fd headroom (info).
  A. ALIVE echo round over ALL held connections -> >=99% echo.
  T. teardown all -> settle -> sessions rows == 500 all state='closed'; RSS
     after teardown reported (bounded by abs cap); server alive; fresh login
     healthy.

Run: python3 soak-scale.py   (re-runnable: fresh DB each run)
"""
import os
import resource
import socket
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52475
DB = '/tmp/r109.db'
LOG = '/tmp/r109.log'
TARGET = 500
WORKERS = 25
RSS_ABS_CAP_MB = 300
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



ALIVE = 20000


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1
    return bool(cond)


def note(msg):
    print(f'info: {msg}', flush=True)


class Client:
    """bench.py r97 shape (read_frames want<=0 = drain; ALIVE filtered)."""

    def __init__(self):
        self.sock = socket.create_connection(('127.0.0.1', PORT), timeout=10)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b''
        self.cli = None

    def handshake(self):
        self.sock.sendall(plain_wire(10))
        while len(self.buf) < 24:
            self.buf += self.sock.recv(4096)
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

    def read_frames(self, want, timeout=3.0):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want <= 0 or len(got) < want):
            try:
                self.buf += self.sock.recv(65536)
            except socket.timeout:
                continue
            got.extend(self._pump())
        return got

    def echo_rtt(self):
        """send ALIVE, block for the echo, return ms or None."""
        t0 = time.time()
        self.send(ALIVE)
        self.sock.settimeout(2.0)
        try:
            while True:
                self.buf += self.sock.recv(65536)
                for f in self._pump():
                    if f[0] == ALIVE:
                        return (time.time() - t0) * 1000
        except OSError:
            return None

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def rss_kb(pid):
    try:
        with open(f'/proc/{pid}/status') as fh:
            for line in fh:
                if line.startswith('VmRSS'):
                    return int(line.split()[1])
    except OSError:
        pass
    return -1


def connect_one(i):
    try:
        c = Client()
        c.handshake()
        cert = bytearray(172)
        cert[70:70 + 9] = f'scale{i:04d}'.encode()
        c.send(1031, bytes(cert))
        f = c.read_frames(2, timeout=5)
        if [x[0] for x in f] != [1004, 1497]:
            return None
        c.send(3001)
        c.read_frames(14, timeout=5)               # roomless entry bundle
        return c
    except OSError:
        return None


def main():
    if os.path.exists(DB):
        os.remove(DB)
    env = {**os.environ, 'PORT': str(PORT), 'DB_PATH': DB}
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'wb')
    proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.time() + 15
        while time.time() < end:
            try:
                socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.3)
        else:
            check(False, 'server up')
            return
        time.sleep(1.0)
        base = rss_kb(proc.pid)
        soft_fd = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        note(f'baseline RSS {base / 1024:.1f} MB; client RLIMIT_NOFILE soft={soft_fd}')

        # ── S. 500 concurrent held connections ───────────────────────────────
        t0 = time.time()
        conns = [None] * TARGET
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            futures = {pool.submit(connect_one, i): i for i in range(TARGET)}
            for fut, i in futures.items():
                conns[i] = fut.result()
        dt = time.time() - t0
        n_ok = sum(1 for c in conns if c is not None)
        if not check(n_ok >= TARGET * 0.99,
                     f'S. {n_ok}/{TARGET} 並發持連 login+entry 成功（{dt:.1f}s，{WORKERS} workers；'
                     f'{TARGET / dt:.0f} conn/s）'):
            for c in conns:
                if c:
                    c.close()
            return
        rss2 = rss_kb(proc.pid)
        per_conn = (rss2 - base) / max(n_ok, 1)
        note(f'RSS after {n_ok} conns: {rss2 / 1024:.1f} MB '
             f'(per-conn ~{per_conn:.0f} KB incl. entry-bundle garbage)')
        check(rss2 / 1024 <= RSS_ABS_CAP_MB,
              f'S. RSS 絕對上限 {rss2 / 1024:.1f} MB <= {RSS_ABS_CAP_MB}')

        # ── A. ALIVE echo round over all held connections ────────────────────
        rtts = []
        for c in conns:
            if c is None:
                continue
            r = c.echo_rtt()
            if r is not None:
                rtts.append(r)
        rtts.sort()
        if check(len(rtts) >= n_ok * 0.99,
                 f'A. ALIVE echo {len(rtts)}/{n_ok}（>=99%）'):
            note(f'echo RTT under 500 held conns: p50={rtts[len(rtts) // 2]:.2f}ms '
                 f'p95={rtts[int(len(rtts) * 0.95)]:.2f}ms max={rtts[-1]:.2f}ms')

        # ── T. teardown + recovery ───────────────────────────────────────────
        for c in conns:
            if c:
                c.close()
        time.sleep(3.0)
        rss3 = rss_kb(proc.pid)
        note(f'RSS after teardown+settle: {rss3 / 1024:.1f} MB '
             f'(回落 {(rss2 - rss3) / 1024:.1f} MB from peak)')
        check(rss3 / 1024 <= RSS_ABS_CAP_MB, 'T. teardown 後 RSS 仍在絕對上限內')
        con = sqlite3.connect(DB)
        rows = con.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
        closed = con.execute("SELECT COUNT(*) FROM sessions WHERE state = 'closed'").fetchone()[0]
        con.close()
        check(rows == n_ok and closed == rows,
              f'T. sessions {rows}/{closed} 全數 state=closed（close hook ×500）')
        check(proc.poll() is None, 'T. server 全程存活（no crash）')
        hc = Client()
        hc.handshake()
        cert = bytearray(172)
        cert[70:70 + 7] = b'zzScale'
        hc.send(1031, bytes(cert))
        f = hc.read_frames(2, timeout=3)
        check([x[0] for x in f] == [1004, 1497] and f[0][1][0] == 0,
              'T. 500 連線進出後 fresh login 健康（resultCode=0）')
        hc.send(3001)
        hc.read_frames(14, timeout=2)
        hc.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK SCALE DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
