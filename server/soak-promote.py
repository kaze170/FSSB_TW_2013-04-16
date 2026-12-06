#!/usr/bin/env python3
"""r146 offline-only op live wire 升級 soak — 14 個 log-only handler 補上 wire 實測。

盤點（r146，承 r145 盤點 IV 覆蓋矩陣）：91 handler 中仍有 **14 op 僅離線覆蓋**
（test-misc.ts sendRaw 直測·從未過真 TCP wire）：6061/6101/6151（ui 開窗三兄弟）/
6073（房內小操作）/6428/6445（club 翻頁對）/8043（創角 47B）/6221（probe fire-and-
forget）/7103（商城分頁 [u8 tab][u8 flag]）/8014/8017/8431/8432/8433（GroupBattle
五兄弟）。全為 misc.ts **log-only**（`log(s, tag, msg)`→dbg·void s 無狀態）——
wire 預期＝**靜默**（r142 同法）。本輪收案後 **91 op 全數 wire 實測**（三層覆蓋
全 ≥2）：r142 補 13＋本輪補 14＝log-only 全數釘死。

Self-managed server (node: /tmp/r152.db PORT 52780; bun: /tmp/r153.db PORT 52784;
VERBOSE=1). ~15s。

Phases:
  K1  14 op 逐 op 送 test-misc 同款 payload → wire 靜默（0 幀）
  K2  VERBOSE dbg log forensics 14/14（7 標籤族：ui/room/club/probe/mall/
      create-char/groupbattle）
  K3  3407 探針＋SIGTERM exit 0

Run: python3 soak-promote.py        # node 變體
     python3 soak-promote.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-promote.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-promote bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52780 if RUNTIME == 'node' else 52784   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r152.db' if RUNTIME == 'node' else '/tmp/r153.db'
LOG = '/tmp/r152-promote.log' if RUNTIME == 'node' else '/tmp/r153-promote-bun.log'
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


def log_text():
    with open(LOG, errors='replace') as fh:
        return fh.read()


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
    # r133 教訓第五度：login ≠ lobby 進場——3001 觸發 _lobbyEntered（自管 soak 標配）
    c.send(3001)
    c.read_any(1.2)
    return c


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
        A.read_any(0.5)

        # ── K1. 14 op 逐 op 送 test-misc 同款 payload → wire 靜默 ──────
        # （payload 與 src/test-misc.ts L27-L38 完全同款＝離線斷言的 wire 對照）
        A.send(6061)                                   # ui：開背包
        A.send(6101)                                   # ui：技能商店
        A.send(6151)                                   # ui：排行
        A.send(6073)                                   # room：小操作
        A.send(6428, bytes([1, 2]))                    # club 翻頁（test-misc 同款 2B）
        A.send(6445)                                   # club 翻頁-2
        A.send(8043, b'\x00' * 47)                     # 創角 47B（16B0+23B blob+u32+u32）
        A.send(6221)                                   # probe fire-and-forget
        A.send(7103, bytes([2, 1]))                    # 商城 [u8 tab=2][u8 flag=1]
        A.send(8014, b'\x00' * 8)                      # GroupBattle [u32 a][u32 b]
        A.send(8017)                                   # GroupBattle 開介面
        A.send(8431)                                   # GroupBattle 賽程重算
        A.send(8432, b'\x00' * 8)                      # GroupBattle [u32][u32] 查表
        A.send(8433, struct.pack('<I', 2))             # GroupBattle kind=2 → table+120=1
        time.sleep(0.5)
        silence = [x for x in A.read_any(1.5) if x[0] != ALIVE]
        check(silence == [],
              f'K1. 14 op（6061/6101/6151/6073/6428/6445/8043/6221/7103/'
              f'8014/8017/8431/8432/8433）wire 靜默（{len(silence)} 幀）')

        # ── K2. dbg log forensics 14/14（7 標籤族）─────────────────────
        lg = log_text()
        expected_logs = [
            ('[ui] 6061 open backpack (0B)', '6061'),
            ('[ui] 6101 open skill shop (0B)', '6101'),
            ('[ui] 6151 open ranking (0B)', '6151'),
            ('[room] 6073 minor room op (0B)', '6073'),
            ('[club] 6428 club list page (2B)', '6428'),
            ('[club] 6445 club list page-2 (0B)', '6445'),
            ('[create-char] 8043 47B (expect 47)', '8043'),
            ('[probe] 6221 ping (0B)', '6221'),
            ('[mall] 7103 tab=2 flag=1 (2B)', '7103'),
            ('[groupbattle] 8014 enter-params a=0 b=0 (8B)', '8014'),
            ('[groupbattle] 8017 open-ui trigger (0B)', '8017'),
            ('[groupbattle] 8431 bracket rebuild (0B)', '8431'),
            ('[groupbattle] 8432 lookup a=0 b=0 (8B)', '8432'),
            ('[groupbattle] 8433 kind=2 (table+120 = 1) (4B)', '8433'),
        ]
        missing = [tag for pat, tag in expected_logs if pat not in lg]
        tags = {pat.split(']')[0][1:] for pat, _ in expected_logs}
        check(not missing,
              f'K2. dbg log forensics 14/14（{len(tags)} 標籤族 {sorted(tags)}）'
              f'（缺 {missing or "∅"}）')

        # ── K3. 探針＋SIGTERM ──────────────────────────────────────────
        A.send(3407)
        f = [x for x in A.read_any(1.5) if x[0] != ALIVE]
        check(ops(f) == [3408], f'K3a. 全掃後 3407 健康（{ops(f)}）')
        A.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'K3b. SIGTERM → exit 0（got {rc}）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-promote {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
