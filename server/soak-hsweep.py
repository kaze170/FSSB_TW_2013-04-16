#!/usr/bin/env python3
"""r141 handler sweep soak — 三層（soak/live/offline）全零覆蓋的 16 個 handler 首測。

覆蓋矩陣掃描（r141）發現 16 個 handler op 從未被任何測試層觸及：13 個 dbg log-only
（4001/4017/6038/6095/6121/6411/6413/6133/8502/8504/8506/8508/8409——靜默無回應）、
4005（target 收 6039 [u32 0]——session 內邀請變體）、8371（8370+8367——錦標賽大廳
進入變體）、9102（playing 中 8304+7071+gamesync 重播——memberLoaded 閘）。本 soak
逐 op 釘 wire 行為（回應／靜默）＋VERBOSE dbg log forensics。

Self-managed server (node: /tmp/r146.db PORT 52750; bun: /tmp/r147.db PORT 52754;
VERBOSE=1). ~23s。

Phases:
  H1  log-only ×13：逐 op 送最小合法 payload → wire 靜默＋dbg log 逐字 forensics
  H2  4005 → B 收 6039 [u32 0]（4B）
  H3  8371 → [8370, 8367]（錦標賽大廳）
  H4  9102 playing 重播：H/B 各收 == PLAYING_BUNDLE（8304+7071+gamesync）
  H5  靜默群送畢後 3407 探針（server 健康）
  T   SIGTERM exit 0

Run: python3 soak-hsweep.py        # node 變體
     python3 soak-hsweep.py bun    # bun 變體（缺失自 SKIP rc0）
     (re-runnable: fresh DB each run)
"""
import os
import shutil
import socket
import struct
import subprocess
import sys
import time

RUNTIME = sys.argv[1] if len(sys.argv) > 1 else 'node'
if RUNTIME not in ('node', 'bun'):
    print(f'usage: soak-hsweep.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-hsweep bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52750 if RUNTIME == 'node' else 52754   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r146.db' if RUNTIME == 'node' else '/tmp/r147.db'
LOG = '/tmp/r146-hsweep.log' if RUNTIME == 'node' else '/tmp/r147-hsweep-bun.log'
ALIVE = 20000
PLAYING_BUNDLE = [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def free_wait(port, timeout=30):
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


def name15(n):
    return n.encode().ljust(15, b'\x00')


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


def log_text():
    with open(LOG, errors='replace') as fh:
        return fh.read()


def wait_log(pattern, timeout=6):
    end = time.time() + timeout
    while time.time() < end:
        if pattern in log_text():
            return True
        time.sleep(0.15)
    return False


def start_match(host, member):
    member.send(15301)
    host.read_any(1.0)
    member.read_any(1.0)
    host.send(6022)
    fa = [x for x in host.read_any(1.5) if x[0] != ALIVE]
    if ops(fa) == [6047]:
        member.send(15301)
        host.read_any(1.0)
        member.read_any(1.0)
        host.send(6022)
        fa = [x for x in host.read_any(1.5) if x[0] != ALIVE]
    assert ops(fa) == [6301], f'6022 -> {ops(fa)}'
    member.read_any(1.0)
    host.send(9100)
    host.read_any(0.4)
    member.send(9100)
    host.read_any(2)
    member.read_any(2)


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


def main():
    for p in (DB, LOG):
        if os.path.exists(p):
            os.remove(p)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（VERBOSE＝dbg 可 forensics）')

        A = login('Alice')

        # ── H1. log-only ×13：wire 靜默＋dbg log forensics ────────────────
        A.send(4001, (7).to_bytes(4, 'little'))
        A.send(4017, b'Tgt'.ljust(16, b'\x00'))
        A.send(6038, (1).to_bytes(2, 'little') + (9).to_bytes(4, 'little') + name15('Who'))
        A.send(6095)
        A.send(6411)
        A.send(6413)
        A.send(6121)
        A.send(6133, name15('SelfList'))
        A.send(8502, (1).to_bytes(4, 'little'))
        A.send(8504, (2).to_bytes(4, 'little'))
        A.send(8506, (42).to_bytes(4, 'little'))
        A.send(8508, name15('Winner'))
        A.send(8409, (3).to_bytes(4, 'little'))
        silence = [x for x in A.read_any(1.2) if x[0] != ALIVE]
        lg = log_text()
        expected_logs = [
            ('[invite] 4001 idx=7', '4001'),
            ('[invite] 4017 name="Tgt"', '4017'),
            ('[info] 6038 kind=1 d=9', '6038'),
            ('[lobby] 6095 ready', '6095'),
            ('[guild] 6411 open window', '6411'),
            ('[guild] 6413 close window', '6413'),
            ('[guild] 6121 info request', '6121'),
            ('[room] 6133 self-list "SelfList"', '6133'),
            ('[match] 8502 pcbang-bonus ack', '8502'),
            ('[match] 8504 settlement ack', '8504'),
            ('[match] 8506 value=42', '8506'),
            ('[match] 8508 settlement info name="Winner"', '8508'),
            ('[tournament] 8409 refresh', '8409'),
        ]
        missing = [tag for pat, tag in expected_logs if pat not in lg]
        check(silence == [] and not missing,
              f'H1. log-only ×13：wire 靜默（{len(silence)} 幀）＋dbg log 13/13'
              f'（缺 {missing or "∅"}）')

        # ── H2. 4005 session 內邀請變體 ──────────────────────────────────
        B = login('Bob')
        B.read_any(0.3)
        A.send(4005, name15('Bob'))
        fa = [x for x in A.read_any(0.8) if x[0] != ALIVE]
        fb = [x for x in B.read_any(1.0) if x[0] != ALIVE]
        check(fa == [] and ops(fb) == [6039] and len(fb[0][1]) == 4
              and fb[0][1] == (0).to_bytes(4, 'little'),
              f'H2. 4005 Bob → A 靜默＋B 收 6039 [u32 0] 4B（{ops(fb)}）')

        # ── H3. 8371 錦標賽大廳進入變體 ─────────────────────────────────
        A.send(8371, (1).to_bytes(4, 'little'))
        f = [x for x in A.read_any(1.5) if x[0] != ALIVE]
        check(ops(f) == [8370, 8367],
              f'H3. 8371 → [8370, 8367]（got {ops(f)}）')

        # ── H4. 9102 playing 重播（memberLoaded 閘）──────────────────────
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff' * 4
        pc[66:74] = b'\xff' * 8
        A.send(3005, bytes(pc))
        room_key = None
        for x in [x for x in A.read_any(1.5) if x[0] != ALIVE]:
            if x[0] == 3002:
                room_key = int.from_bytes(x[1][8:12], 'little')
        B.send(3001)
        B.read_any(1.0)
        pj = bytearray(20)
        pj[8:12] = room_key.to_bytes(4, 'little', signed=True)
        pj[12:20] = b'\xff' * 8
        B.send(3007, bytes(pj))
        B.read_any(1.5)
        A.read_any(0.8)
        # start_match 前半：6022 → loading 態（memberLoaded 閘＝matchState==='loading'）
        B.send(15301)
        A.read_any(1.0)
        B.read_any(1.0)
        A.send(6022)
        fa = [x for x in A.read_any(1.5) if x[0] != ALIVE]
        if ops(fa) == [6047]:
            B.send(15301)
            A.read_any(1.0)
            B.read_any(1.0)
            A.send(6022)
            fa = [x for x in A.read_any(1.5) if x[0] != ALIVE]
        assert ops(fa) == [6301], f'6022 -> {ops(fa)}'
        B.read_any(1.0)
        # loading 窗內：A 9100（先載）→ 無廣播（B 未載）；**B 9102（末位載入者）→
        # memberLoaded 全滿＝loading→playing 轉移＋廣播**（9102≡9100 的末位變體）
        A.send(9100)
        pre = [x for x in A.read_any(0.5) if x[0] != ALIVE]
        B.send(9102)
        fa = [x for x in A.read_any(2) if x[0] != ALIVE]
        fb = [x for x in B.read_any(2) if x[0] != ALIVE]
        check(pre == [] and ops(fa) == PLAYING_BUNDLE and ops(fb) == PLAYING_BUNDLE,
              f'H4a. loading 窗末位 9102 → H/B 各收 == PLAYING_BUNDLE'
              f'（前哨 {len(pre)} 幀／H {ops(fa)[:5]}.../B {ops(fb)[:5]}...）')
        # 此後（playing 態）9102＝loading 閘外 → 靜默
        A.send(9102)
        fa2 = [x for x in A.read_any(1.0) if x[0] != ALIVE]
        fb2 = [x for x in B.read_any(1.0) if x[0] != ALIVE]
        check(fa2 == [] and fb2 == [],
              f'H4b. playing 後 9102 → 靜默（memberLoaded 閘＝loading 態限定；'
              f'H {len(fa2)}/B {len(fb2)} 幀）')

        # ── H5. 探針 ────────────────────────────────────────────────────
        A.send(3407)
        f = [x for x in A.read_any(1.5) if x[0] != ALIVE]
        check(ops(f) == [3408], f'H5. 全掃後 3407 健康（{ops(f)}）')

        # ── T. SIGTERM ──────────────────────────────────────────────────
        A.close(); B.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'T. SIGTERM → exit 0（got {rc}）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-hsweep {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
