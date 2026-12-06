#!/usr/bin/env python3
"""r143 chat 5001/5002 邊界＋負載 soak — 聊天主通道的邊界行為與廣播正確性。

盤點（r143）：e2e-live 釘 5001 kind0 廣播／kind3 精準投遞（B 收/A 無回/第三者無）／
offline 靜默／6330/6343/6345 副訊號；soak-longlife 用 6330 做健康探針。真缺口＝
**邊界行為**（<8B／textLen 謊報［payload-bound 安全語義］／未知 kind fallback／
kind3 短載）＋**負載互播正確性**（5 人 × 10 輪 = 50 組 (sender,text) 全數正確——
r130 教訓：5002 廣播互播、tag 斷言須掃全部勿取首枚）＋whisper 連發無失落。

Self-managed server (node: /tmp/r148.db PORT 52760; bun: /tmp/r149.db PORT 52764;
VERBOSE=1). ~20s。

Phases:
  K1  邊界組：<8B 靜默／kind0 textLen 謊報→空 text 廣播（25B）／kind3 謊報→
      B 收空 whisper／kind3 短載（<19B）→靜默
  K2  未知 kind=99 → fallback kind1 大廳廣播
  K3  負載互播：5 人 × 10 輪 kind0 → 每人恰 50 枚、(sender,text) 50 組全數出現
  K4  whisper 負載：A→B ×50 連發 → B 恰 50 枚順序正確、A/C 零回音
  K5  房內 kind12 → 5002 kind4（隊伍廣播）both
  K6  3407 探針＋SIGTERM exit 0

Run: python3 soak-chat.py        # node 變體
     python3 soak-chat.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-chat.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-chat bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52760 if RUNTIME == 'node' else 52764   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r148.db' if RUNTIME == 'node' else '/tmp/r149.db'
LOG = '/tmp/r148-chat.log' if RUNTIME == 'node' else '/tmp/r149-chat-bun.log'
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


def chat_pkt(kind, text, target=None):
    if kind == 3:
        return (struct.pack('<I', 3) + (target or '').encode().ljust(15, b'\x00')
                + struct.pack('<I', len(text)) + text.encode() + b'\x00')
    return struct.pack('<II', kind, len(text)) + text.encode() + b'\x00'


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
    # r133 教訓第五度：login ≠ lobby 進場——5001 大廳廣播閘在 _lobbyEntered（3001 觸發）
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
        check(wait_up(proc), 'P0. server up（VERBOSE）')

        A = login('Alice')
        B = login('Bob')
        for c in (A, B):
            c.read_any(0.3)

        # ── K1. 邊界組 ──────────────────────────────────────────────────
        A.send(5001, struct.pack('<I', 0))   # 4B < 8
        f = [x for x in A.read_any(0.5) if x[0] != ALIVE]
        check(f == [], f'K1a. 5001 4B 短載 → 靜默（{len(f)} 幀）')

        A.send(5001, struct.pack('<II', 0, 100) + b'hi' + b'\x00')   # textLen 謊報 100
        fa = [x for x in A.read_any(1.0) if x[0] != ALIVE]
        fb = [x for x in B.read_any(1.0) if x[0] != ALIVE]
        pkt_ok = (ops(fa) == [5002] and len(fa[0][1]) == 25 and fa[0][1][24:25] == b'\x00'
                  and ops(fb) == [5002] and fb[0][1][24:25] == b'\x00')
        check(pkt_ok,
              f'K1b. kind0 textLen 謊報（100>payload）→ text=""（payload-bound）空廣播 25B'
              f'（A {len(fa[0][1]) if fa else "?"}B／B {len(fb[0][1]) if fb else "?"}B）')

        A.send(5001, struct.pack('<I', 3) + name15('Bob') + struct.pack('<I', 50) + b'xy' + b'\x00')
        fb = [x for x in B.read_any(1.0) if x[0] != ALIVE]
        check(ops(fb) == [5002] and fb[0][1][0] == 3 and len(fb[0][1]) == 25
              and fb[0][1][5:9] == b'Alic',
              f'K1c. kind3 textLen 謊報 → B 收空 whisper（kind=3 sender=Alice 25B）')

        A.send(5001, struct.pack('<I', 3) + b'\x00' * 10)   # kind3 但 <19B
        f = [x for x in A.read_any(0.5) if x[0] != ALIVE]
        fb = [x for x in B.read_any(0.5) if x[0] != ALIVE]
        check(f == [] and fb == [],
              f'K1d. kind3 短載（10B<19）→ target="" drop 靜默（A {len(f)}/B {len(fb)} 幀）')

        # ── K2. 未知 kind fallback ─────────────────────────────────────
        A.send(5001, chat_pkt(99, 'fallback'))
        fa = [x for x in A.read_any(1.0) if x[0] != ALIVE]
        fb = [x for x in B.read_any(1.0) if x[0] != ALIVE]
        check(all(ops(x) == [5002] and x[0][1][0] == 1 and x[0][1][24:32] == b'fallback'
                  for x in (fa, fb)),
              f'K2. 未知 kind=99 → fallback kind1 大廳廣播（A/B 各收 text@24）')

        # ── K3. 負載互播：5 人 × 10 輪 ─────────────────────────────────
        others = [login(f'Ch{i}') for i in range(3)]
        for c in others:
            c.read_any(0.3)
        A.read_any(0.5)
        B.read_any(0.5)   # 排水：Ch 進場 3001 觸發 broadcastRoomList 3002（r134 廣播語義）
        everyone = [A, B] + others   # 5 人
        names = ['Alice', 'Bob'] + [f'Ch{i}' for i in range(3)]
        for r in range(10):
            for i, c in enumerate(everyone):
                c.send(5001, chat_pkt(0, f'm{r}u{i}'))
        time.sleep(1.0)
        all_ok = True
        detail = []
        for tag, c in zip('ABCDE', everyone):
            got = [x for x in c.read_any(1.5) if x[0] in (ALIVE, 5002)]
            pairs = {(x[1][5:20].split(b'\x00')[0].decode(errors='replace'),
                      x[1][24:-1].decode(errors='replace')) for x in got}
            want = {(names[i], f'm{r}u{i}') for r in range(10) for i in range(5)}
            ok = (len(got) == 50 and pairs == want)
            all_ok = all_ok and ok
            if not ok:
                detail.append(f'{tag} 收 {len(got)} 枚/{len(pairs)} 組')
        check(all_ok, f'K3. 5 人×10 輪互播：每人恰 50 枚、(sender,text) 50 組全數正確'
                      f'（r130 掃全部語義；異常 {detail or "∅"}）')

        # ── K4. whisper 負載 ───────────────────────────────────────────
        for c in everyone:
            c.read_any(0.4)
        for i in range(50):
            A.send(5001, chat_pkt(3, f'w{i:02d}', target='Bob'))
        time.sleep(1.0)
        fb = [x for x in B.read_any(2.5) if x[0] != ALIVE]
        seq = [x[1][24:-1].decode(errors='replace') for x in fb if x[0] == 5002]
        want = [f'w{i:02d}' for i in range(50)]
        fa = [x for x in A.read_any(0.5) if x[0] != ALIVE]
        fo = [x for x in others[0].read_any(0.5) if x[0] != ALIVE]
        check(ops(fb) == [5002] * 50 and seq == want and fa == [] and fo == [],
              f'K4. whisper ×50：B 恰 50 枚順序正確（w00..w49）、A/C 零回音'
              f'（B {len(fb)}／順序斷 {"✓" if seq == want else "×"}）')

        # ── K5. 房內 kind12 → kind4 ────────────────────────────────────
        for c in everyone:
            c.read_any(0.3)
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff' * 4
        pc[66:74] = b'\xff' * 8
        A.send(3005, bytes(pc))
        room_key = None
        for x in [x for x in A.read_any(1.5) if x[0] != ALIVE]:
            if x[0] == 3002:
                room_key = int.from_bytes(x[1][8:12], 'little')
        pj = bytearray(20)
        pj[8:12] = room_key.to_bytes(4, 'little', signed=True)
        pj[12:20] = b'\xff' * 8
        B.send(3007, bytes(pj))
        B.read_any(1.5)
        A.read_any(0.8)
        A.send(5001, chat_pkt(12, 'teamchat'))
        fa = [x for x in A.read_any(1.0) if x[0] != ALIVE]
        fb = [x for x in B.read_any(1.0) if x[0] != ALIVE]
        check(all(ops(x) == [5002] and x[0][1][0] == 4 and x[0][1][24:32] == b'teamchat'
                  for x in (fa, fb)),
              f'K5. 房內 kind12 → 5002 kind4 隊伍廣播 both（A {ops(fa)}/B {ops(fb)}）')

        # ── K6. 探針＋SIGTERM ──────────────────────────────────────────
        A.send(3407)
        f = [x for x in A.read_any(1.5) if x[0] != ALIVE]
        check(ops(f) == [3408], f'K6a. 全掃後 3407 健康（{ops(f)}）')
        for c in [A, B] + others:
            c.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'K6b. SIGTERM → exit 0（got {rc}）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-chat {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
