#!/usr/bin/env python3
"""r106 fuzz-lite soak — every registered C→S handler fed malformed payloads.

Self-managed server (PORT 52474, file DB /tmp/r106.db, log /tmp/r106.log), ~30s.

The handler opcode list (97) is imported from opnames/generate_appendix_c.py —
the same programmatic source the docs audit uses, so the fuzz list can never
drift from the router. Exclusions (would self-destruct the fuzz session, and
are covered by dedicated suites):
  12   handshake ack (plain state only)
  1003/1023/1031  auth cert family (duplicate login kick of self)
  7072 anticheat reply (UNSOLICITED -> 7043 kick + destroy)

Shapes per op: empty / 1B 0x00 / 8B 0xFF / 40B ramp — router guard (r104) must
contain any handler throw; nothing may kill the process.

Phases:
  F. fuzz 93 ops x 4 shapes -> server alive; fuzz session still answers ALIVE.
  G. garbage encrypted frames on a fresh session -> server alive; new login ok.
  H. post-fuzz health: 2 fresh clients full match flow (create/join/ready/
     6022/9100x2/19-frame bundle/8499/8064x2) -> no persistent state corruption.
  E. DB queryable; server alive; fresh login healthy.

Run: python3 soak-fuzz.py   (re-runnable: fresh DB each run)
"""
import importlib.util
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52474
DB = '/tmp/r106.db'
LOG = '/tmp/r106.log'
ALIVE = 20000
EXCLUDE = {12, 1003, 1023, 1031, 7072}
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
    return bool(cond)


def ops(frames):
    return [f[0] for f in frames]


class Client:
    def __init__(self, port=None):
        self.sock = socket.create_connection(('127.0.0.1', port or PORT), timeout=5)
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

    def send_raw(self, blob):
        self.sock.sendall(blob)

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

    def read_any(self, timeout=0.8):
        """drain WITHOUT the ALIVE filter (echo assertions need it)"""
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline:
            try:
                self.buf += self.sock.recv(65536)
            except socket.timeout:
                continue
            got.extend(self._pump())
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login(name, port=None):
    c = Client(port)
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    f = c.read_frames(2, timeout=2)
    assert ops(f) == [1004, 1497], f'login {name}: {ops(f)}'
    return c


def handler_ops():
    spec = importlib.util.spec_from_file_location(
        'gen', os.path.join(HERE, 'opnames', 'generate_appendix_c.py'))
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return sorted(op for op in g.handlers if op not in EXCLUDE and op != ALIVE)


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
        end = time.time() + 45   # r121: 15s 在負載尖峰不足（雙重暫態實錄；對齊 soak-restart 45s）
        while time.time() < end:
            try:
                socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.3)
        else:
            check(False, 'server up')
            return

        # ── F. fuzz every handler x 4 shapes ─────────────────────────────────
        oplist = handler_ops()
        if not check(len(oplist) == 92, f'F. fuzz op list {len(oplist)} == 92 (97 − 5 excluded)'):
            return
        fuz = login('fuzzHost')
        shapes = [b'', b'\x00', b'\xff' * 8, bytes(range(40))]
        sent = 0
        for op in oplist:
            for sh in shapes:
                fuz.send(op, sh)
                sent += 1
            if sent % 80 < 4:
                fuz.read_frames(0, timeout=0.12)   # drain periodically
        fuz.send(ALIVE)                             # session must still be alive
        time.sleep(0.8)
        back = fuz.read_any(0.8)                    # keeps ALIVE (echo assertion)
        check(proc.poll() is None,
              f'F. {sent} 個畸形 payload（{len(oplist)} op × 4 形狀）後 server 存活'
              '（r104 router 守衛總驗證）')
        alive_back = [f for f in back if f[0] == ALIVE]
        check(len(alive_back) >= 1, f'F. fuzz session ALIVE echo 回應（{len(alive_back)}）——session 未被拆')
        fuz.send(6069)                              # leave any fuzz-created room
        fuz.read_frames(0, timeout=0.2)
        fuz.close()

        # ── G. garbage encrypted frames ──────────────────────────────────────
        g = login('gHost')                          # fresh handshake
        blob = bytes((i * 37 + 11) & 0xFF for i in range(300))
        for n in (8, 12, 20, 64, 128, 68):          # frame-ish sizes
            g.send_raw(blob[:n])
        g.send_raw(blob)                            # one big burst
        time.sleep(0.6)
        g.close()
        check(proc.poll() is None, 'G. 垃圾加密幀（frame-ish sizes＋300B burst）後 server 存活')
        h = login('postG')
        check(True, 'G. 垃圾幀後 fresh login 正常（1004/1497）')
        h.send(3001)
        h.read_frames(0, timeout=0.6)
        h.close()

        # ── H. post-fuzz health: full match on fresh clients ─────────────────
        A = login('hA')
        A.send(3001)
        A.read_frames(0, timeout=0.8)
        p = bytearray(75)
        p[58:62] = (4).to_bytes(4, 'little')
        p[62:66] = b'\xff\xff\xff\xff'
        A.send(3005, bytes(p))
        f = A.read_frames(0, timeout=0.5)
        recs = [x for x in f if x[0] == 3002]
        key = struct.unpack_from('<I', recs[-1][1], 8)[0]
        check(4010 in ops(f) and recs, f'H. fuzz 後 3005 create 正常（roomKey={key}）')
        B = login('hB')
        B.send(3001)
        B.read_frames(0, timeout=0.8)
        pj = bytearray(20)
        pj[8:12] = key.to_bytes(4, 'little')
        pj[12:20] = b'\xff' * 8
        B.send(3007, bytes(pj))
        B.read_frames(0, timeout=0.5)
        A.read_frames(0, timeout=0.3)               # A sees join refresh — flush it
        A.send(15301)
        A.read_frames(0, timeout=0.3)
        B.send(15301)
        B.read_frames(0, timeout=0.3)
        A.read_frames(0, timeout=0.3)               # flush ready kind2 refresh
        B.read_frames(0, timeout=0.3)
        A.send(6022)
        ra = A.read_frames(0, timeout=1.5)
        rb = B.read_frames(0, timeout=1.5)
        r6301a = [x for x in ra if x[0] == 6301]
        r6301b = [x for x in rb if x[0] == 6301]
        check(len(r6301a) == 1 and len(r6301b) == 1
              and len(r6301a[0][1]) == 1 + 42 * 2 and r6301a[0][1][0] == 2,
              f'H. 6022 -> 6301 roster N=2（狀態無損；got A={ops(ra)} B={ops(rb)}）')
        A.send(9100)
        B.send(9100)
        ba = A.read_frames(13, timeout=4)
        bb = B.read_frames(13, timeout=4)
        exp = [8304, 7071, 9171, 9177] + [6140, 9135, 9141, 9142] * 2 + [8072]
        check(ops(ba) == exp and ops(bb) == exp,
              f'H. playing bundle 13 帧 ×2（got A={ops(ba)[:6]}…）')
        rep = bytearray(43)
        rep[0:4] = (1).to_bytes(4, 'little')
        rep[8:12] = (3).to_bytes(4, 'little')
        rep[12:16] = (2).to_bytes(4, 'little')
        rep[16:21] = b'hA\x00\x00\x00'
        rep[35:39] = (21).to_bytes(4, 'little')
        rep[39:43] = (14).to_bytes(4, 'little')
        A.send(8499, bytes(rep))
        ea = A.read_frames(1, timeout=3)
        eb = B.read_frames(1, timeout=3)
        check(ops(ea) == [8064] and ops(eb) == [8064], 'H. 8499 -> 8064 ×2（比賽完走）')
        A.close()
        B.close()

        # ── R. TCP per-conn rate gate (r117；UDP p2p 240/s 對稱語義) ─────────
        # 自管第二台 :memory: server（ALIVE echo 可數＋touch 無 fsync——file db 會被
        # 6000 次同步 UPDATE 拖死事件迴圈，r117 教訓）
        PORT_R = 52600   # 全表外（52476 = 本腳本主 server observer 52474+2！r117 教訓：自管第二台須連 +1/+2 位移一起避）
        env_r = {**os.environ, 'PORT': str(PORT_R), 'DB_PATH': ':memory:'}
        free_wait(PORT_R)
        free_wait(PORT_R + 2)
        log_r = open('/tmp/r117-ratel.log', 'wb')
        proc_r = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                                  cwd=HERE, env=env_r, stdout=log_r, stderr=subprocess.STDOUT)
        try:
            end_r = time.time() + 30
            while time.time() < end_r:
                try:
                    socket.create_connection(('127.0.0.1', PORT_R), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.3)
            else:
                check(False, 'R. rate server up')
                raise RuntimeError('rate server did not come up')
            R = login('rFlood', port=PORT_R)
            N = 6000
            t0 = time.time()
            for _ in range(N):
                R.send(ALIVE)
            served = 0
            last = time.time()
            R.sock.settimeout(0.1)
            while time.time() - last < 1.0:
                try:
                    chunk = R.sock.recv(65536)
                    if not chunk:
                        break
                    R.buf += chunk
                    last = time.time()
                except socket.timeout:
                    pass
                served += sum(1 for x in R._pump() if x[0] == ALIVE)
            elapsed = last - t0
            bound = 2000 * max(1.0, elapsed + 0.4) + 400   # 次秒 drain＝單窗上限 2000（r117 實測 1999）
            check(served < N and served <= bound,
                  f'R. 灌入 {N} ALIVE/{elapsed:.2f}s -> echo {served}（< {N} 且 <= 閘上界 {bound:.0f}'
                  '——per-conn 速率閘生效）')
            check(served >= 1500, f'R. bulk 仍被服務（{served} >= 1500——閘非全面封鎖）')
            check(proc_r.poll() is None, 'R. 灌入後 server 存活（丟溢不除名不踢）')
            time.sleep(1.1)                        # 窗滾動
            # r131 續: 恢復探針 x3——電池負載下 echo 恢復可 >2s（r131 verify 實錄
            # 雙 FAIL、單跑 rc0＝r121 重載暫態模式）；語義不變（單發 ALIVE << 閘）
            ok = False
            for _ in range(3):
                R.send(ALIVE)
                rr = R.read_any(2.0)  # read_frames 會濾 ALIVE——echo 斷言須 read_any
                if any(x[0] == ALIVE for x in rr):
                    ok = True
                    break
            check(ok, 'R. 窗後 ALIVE echo 恢復（探針 x3 容忍負載）')
            R.close()
        finally:
            if proc_r.poll() is None:
                proc_r.terminate()
                try:
                    proc_r.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc_r.kill()

        # ── E. wrap-up ───────────────────────────────────────────────────────
        con = sqlite3.connect(DB)
        n = con.execute('SELECT COUNT(*) FROM mails').fetchone()[0]
        con.close()
        check(1 <= n <= 255, f'E. DB 可查詢、mails rows={n}（fuzz 6310 副產物，範圍內）')
        check(proc.poll() is None, 'E. server 全程存活（no crash）')
        check(login('zzEnd'), 'E. 賽後 fresh login 健康')
        try:
            rss = int([l for l in open(f'/proc/{proc.pid}/status')
                       if l.startswith('VmRSS')][0].split()[1])
            print(f'info: server RSS {rss / 1024:.1f} MB', flush=True)
        except OSError:
            pass
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK FUZZ DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
