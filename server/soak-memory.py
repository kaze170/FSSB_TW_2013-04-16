#!/usr/bin/env python3
"""r99 resource churn soak — login/mail/room churn -> RSS & DB trend assertions.

Self-managed server (PORT 52472, file DB /tmp/r99.db, log /tmp/r99.log), ~40s.

Server hygiene already proven by code walk (r99): close hook runs
sessions.delete + dropAuthSession(onlineByName) + store.closeSession +
handleDisconnect; dropMember deletes empty rooms; ghost timers self-delete.
This soak verifies the NET EFFECT under churn: memory must not run away.

Phases:
  W. warmup 60 unique login+entry+close cycles, settle 2s -> baseline RSS.
  B. churn 300 unique login+entry+close cycles, RSS checkpoint each 100.
  M. mail churn: persistent sender composes 200 mails to offline recipients
     (INSERT only, no push) -> mails rows == seed 4 + 60(warmup none) + 200.
  R. room churn: 50x create(3005)->leave(6069) on one client -> roomKeys keep
     increasing monotonically (counter persists across dissolve); no crash.
  E. final settle 3s -> final RSS; assert net growth bounded + absolute cap;
     DB sizes reported; fresh post-churn login healthy; server alive.

Run: python3 soak-memory.py   (re-runnable: fresh DB each run)
"""
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52472
DB = '/tmp/r99.db'
LOG = '/tmp/r99.log'
N_WARM = 60
N_CHURN = 300
N_MAIL = 200
N_ROOM = 50
RSS_BUDGET_MB = 40        # max net growth baseline -> final (GC settle included)
RSS_ABS_CAP_MB = 220      # absolute ceiling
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


def ops(frames):
    return [f[0] for f in frames]


class Client:
    """bench.py r97 shape (read_frames want<=0 = drain; ALIVE filtered)."""

    def __init__(self):
        self.sock = socket.create_connection(('127.0.0.1', PORT), timeout=5)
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

    def read_frames(self, want, timeout=2.0):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want <= 0 or len(got) < want):
            try:
                self.buf += self.sock.recv(65536)
            except socket.timeout:
                continue
            for f in self._pump():
                if f[0] == ALIVE:
                    continue
                got.append(f)
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login_entry_close(name):
    c = Client()
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    f = c.read_frames(2, timeout=2)
    ok = ops(f) == [1004, 1497]
    if ok:
        c.send(3001)
        # 14-frame entry bundle on a roomless server; want-based read returns
        # immediately (a fixed 0.6s drain would dominate the cycle: ~700ms -> ~70ms)
        c.read_frames(14, timeout=0.8)
    c.close()
    return ok


def rss_kb(pid):
    try:
        with open(f'/proc/{pid}/status') as fh:
            for line in fh:
                if line.startswith('VmRSS'):
                    return int(line.split()[1])
    except OSError:
        pass
    return -1


def compose_payload(to, title, text):
    p = bytearray(39 + len(text))
    p[0] = 1
    # equal-width slices (r97/r98 lesson: short bytes into a wide slice shrinks)
    p[1:16] = to.encode().ljust(15, b'\x00')
    p[16:37] = title.encode().ljust(21, b'\x00')
    p[37:39] = len(text).to_bytes(2, 'little')
    p[39:] = text.encode()
    return bytes(p)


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

        # ── W. warmup + baseline ─────────────────────────────────────────────
        t0 = time.time()
        okw = sum(login_entry_close(f'w{i:03d}') for i in range(N_WARM))
        check(okw == N_WARM, f'W. warmup {N_WARM} login+entry+close（{okw}/{N_WARM}）')
        time.sleep(2.0)
        base = rss_kb(proc.pid)
        check(base > 0, f'W. baseline RSS {base / 1024:.1f} MB')

        # ── B. churn 300 ─────────────────────────────────────────────────────
        cps = []
        for i in range(N_CHURN):
            if not login_entry_close(f'c{i:03d}'):
                check(False, f'B. churn cycle {i} failed')
                return
            if (i + 1) % 100 == 0:
                cps.append(rss_kb(proc.pid))
        tchurn = time.time() - t0
        note(f'churn {N_CHURN + N_WARM} cycles in {tchurn:.1f}s '
             f'({(N_CHURN + N_WARM) / tchurn:.1f}/s incl. warmup); '
             f'RSS@100/200/300 = {", ".join(f"{v / 1024:.1f}" for v in cps)} MB')

        # ── M. mail churn (offline recipients: INSERT only) ─────────────────
        ms = Client()
        ms.handshake()
        cert = bytearray(172)
        cert[70:70 + 5] = b'mSend'
        ms.send(1031, bytes(cert))
        check(ops(ms.read_frames(2, timeout=2)) == [1004, 1497], 'M. mSend login')
        ms.send(3001)
        ms.read_frames(0, timeout=0.6)
        for i in range(N_MAIL):
            ms.send(6310, compose_payload(f'off{i:03d}', 'churn', f'mail-body-{i}'))
        time.sleep(0.8)

        # ── M2. full-box P0 regression (r104 fix): seed 4 + 200 + 51 = 255 ──
        # 舊 insertMail MAX+1 回繞 1 撞 PK -> UNIQUE 例外沿無守衛 router 直上
        # uncaughtException = server 崩潰（r104 端到端實證）；新語義：1..255 最小
        # 空位、滿盒 -> -1 拒收。此段把該路徑釘進 soak 永久回歸。
        for i in range(N_MAIL, N_MAIL + 51):
            ms.send(6310, compose_payload(f'off{i:03d}', 'churn', f'mail-body-{i}'))
        time.sleep(0.8)
        con = sqlite3.connect(DB)
        rows_now = con.execute('SELECT COUNT(*) FROM mails').fetchone()[0]
        con.close()
        check(rows_now == 255, f'M2. mails rows {rows_now} == 255（滿盒）')
        for i in range(N_MAIL + 51, N_MAIL + 54):          # 溢位嘗試 ×3
            ms.send(6310, compose_payload(f'off{i:03d}', 'churn', 'overflow'))
        time.sleep(0.8)
        check(proc.poll() is None,
              'M2. server 溢位 x3 compose 後存活（r104 P0 回歸——舊碼在此即崩）')
        con = sqlite3.connect(DB)
        rows_now = con.execute('SELECT COUNT(*) FROM mails').fetchone()[0]
        con.close()
        check(rows_now == 255, f'M2. rows 持平 {rows_now} == 255（滿盒拒收）')
        rcpt = Client()
        rcpt.handshake()
        cert = bytearray(172)
        cert[70:70 + 6] = b'off001'
        rcpt.send(1031, bytes(cert))
        check(ops(rcpt.read_frames(2, timeout=2)) == [1004, 1497], 'M2. off001 login')
        rcpt.send(3001)
        rcpt.read_frames(0, timeout=0.8)
        rcpt.send(6316, bytes([7, 2, 6]))                  # off001 的信＝id 6（off000->5）
        f = rcpt.read_frames(1, timeout=2)
        check(ops(f) == [6317] and f[0][1][:4] == bytes([2, 0, 1, 6]),
              f'M2. off001 6316 delete id=6 -> 6317 [2][0][1][6]')
        rcpt.close()
        ms.send(6310, compose_payload('off001', 'churn', 'reused-hole'))
        time.sleep(0.8)
        con = sqlite3.connect(DB)
        rows_now = con.execute('SELECT COUNT(*) FROM mails').fetchone()[0]
        rid = con.execute("SELECT id FROM mails WHERE recipient = 'off001'").fetchone()
        con.close()
        check(rows_now == 255 and rid and rid[0] == 6,
              f'M2. hole reuse：rows 255、off001 新信 id={rid[0] if rid else None} == 6')
        ms.close()

        # ── R. room churn: create -> leave x50, roomKey monotonic ───────────
        rc = Client()
        rc.handshake()
        cert = bytearray(172)
        cert[70:70 + 5] = b'rHost'
        rc.send(1031, bytes(cert))
        rc.read_frames(2, timeout=2)
        rc.send(3001)
        rc.read_frames(0, timeout=0.8)
        keys = []
        for i in range(N_ROOM):
            p = bytearray(75)
            p[58:62] = (4).to_bytes(4, 'little')
            p[62:66] = b'\xff\xff\xff\xff'
            rc.send(3005, bytes(p))
            f = rc.read_frames(6, timeout=0.5)          # 5-frame bundle + own-room 3002
            recs = [x for x in f if x[0] == 3002]
            if not recs:
                check(False, f'R. cycle {i}: create got no 3002')
                return
            keys.append(struct.unpack_from('<I', recs[-1][1], 8)[0])
            rc.send(6069)
            rc.read_frames(0, timeout=0.1)              # lobby-empty refresh (no rooms left)
        mono = all(b > a for a, b in zip(keys, keys[1:]))
        check(mono, f'R. {N_ROOM}x create->leave：roomKey 單調遞增 {keys[0]}..{keys[-1]}'
                    '（dissolve 後計數器持存）')
        rc.close()

        # ── E. settle + bounds + db + health ────────────────────────────────
        time.sleep(3.0)
        final = rss_kb(proc.pid)
        growth = (final - base) / 1024
        check(growth <= RSS_BUDGET_MB,
              f'E. RSS net growth {growth:.1f} MB <= {RSS_BUDGET_MB} '
              f'(base {base / 1024:.1f} -> final {final / 1024:.1f} MB)')
        check(final / 1024 <= RSS_ABS_CAP_MB,
              f'E. RSS absolute {final / 1024:.1f} MB <= {RSS_ABS_CAP_MB}')
        con = sqlite3.connect(DB)
        mails = con.execute('SELECT COUNT(*) FROM mails').fetchone()[0]
        sessions = con.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
        closed = con.execute("SELECT COUNT(*) FROM sessions WHERE state = 'closed'").fetchone()[0]
        con.close()
        check(mails == 255, f'E. mails rows {mails} == 255（M2 滿盒後持平）')
        check(sessions == N_WARM + N_CHURN + 3, f'E. sessions rows {sessions} == {N_WARM + N_CHURN}+3 (mSend/rHost/off001)')
        check(closed == sessions, f'E. sessions state=closed {closed}/{sessions}'
              '（close hook 全數收尾——無殘留 online）')
        note(f'db size {os.path.getsize(DB) / 1024:.0f} KB')
        check(proc.poll() is None, 'E. server 全程存活（no crash）')
        check(login_entry_close('zzFinal'), 'E. 賽後 fresh login 健康')
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK MEMORY DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
