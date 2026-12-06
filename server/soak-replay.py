#!/usr/bin/env python3
"""r140 replay replayer e2e soak — REPLAY_ROW 真實檔庫路徑（9004→FSRE v2→restart→9005 序）。

盤點（r140）：soak-config C9 只釘空庫 no-op；test-replay.ts 釘 offline 合成列的
順序/停止/loop——真缺口＝**真實持久化 blob 的 server 級 e2e**：observer 9004 上傳
→store FSRE v2 落庫→SIGTERM→REPLAY_ROW=<id> 重啟→ReplayPlayer→新 observer 收
9005 序（timed 原時間差 clamp／loop 回繞／done 停止／missing skip）。

Self-managed server (node: /tmp/r144.db PORT 52740; bun: /tmp/r145.db PORT 52744;
VERBOSE=1). ~30s（node 實測 28s）。

Phases:
  R1  server#1：O 上傳 20 枚 9004（8-op 週期、Δt=80ms、payload 帶幀號）→close→
      flush 20 chunks（roomKey=555）→row id 由 DB 取；O2 註冊 0.5s 靜默（無 replay）
  R2  REPLAY_ROW=<id> + REPLAY_LOOP=1 重啟：O3 隨時連入→5s 收 ≥2 完整週期
      （1.6s/週期）——幀序/ payload 逐枚對照 crafted；log 'timed'+'(loop)'
  R3  REPLAY_ROW=<id>（非 loop）重啟：O4 即連→收 suffix（j 對齊後逐枚對照）→
      log 'done (20 frames)'＋靜默
  R4  REPLAY_ROW=999（非空庫）重啟：log skip＋login 健康（C9 空庫版的真庫變體）
  T   SIGTERM exit 0

Run: python3 soak-replay.py        # node 變體
     python3 soak-replay.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-replay.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-replay bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52740 if RUNTIME == 'node' else 52744   # server 另自綁 P2P +1／observer +2
OBS_PORT = PORT + 2
DB = '/tmp/r144.db' if RUNTIME == 'node' else '/tmp/r145.db'
LOG = '/tmp/r144-replay.log' if RUNTIME == 'node' else '/tmp/r145-replay-bun.log'
ALIVE = 20000
NFRAMES = 20
DELTA_MS = 80                                   # 20×80ms＝1.6s/週期
OPS = [8304, 6140, 9135, 9141, 9142, 8072, 8064, 7019]
# payload 前 4B＝roomKey 555（8304 首幀抽取閘 payload≥4B）＋幀號 tag
CRAFTED = [(OPS[i % len(OPS)], (555).to_bytes(4, 'little') + bytes([i]), 1000 + DELTA_MS * i)
           for i in range(NFRAMES)]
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


def inner(op, payload=b''):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body


def upload_pkt(op, payload, t):
    return bytes([0]) + t.to_bytes(4, 'little') + inner(op, payload)


def parse9005(payload):
    """[u8 type][u32 time][inner] → (type, time, op, pl)／畸形回 None。"""
    if len(payload) < 10:
        return None
    inn = payload[5:]
    body = inn[1:]
    if (sum(body) & 0xFF) != inn[0]:
        return None
    op = int.from_bytes(body[0:2], 'little')
    ln = int.from_bytes(body[2:4], 'little')
    pl = body[4:4 + ln]
    return (payload[0], int.from_bytes(payload[1:5], 'little'), op, pl)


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


def cert_for(name):
    c = bytearray(172)
    c[70:70 + len(name)] = name.encode()
    return bytes(c)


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


def wait_log(pattern, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if pattern in log_text():
            return True
        time.sleep(0.2)
    return False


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


def spawn(replay_row=None, loop=False):
    free_wait(PORT)
    free_wait(OBS_PORT)
    log = open(LOG, 'ab')
    env = {**os.environ, 'PORT': str(PORT), 'DB_PATH': DB, 'VERBOSE': '1'}
    if replay_row is not None:
        env['REPLAY_ROW'] = str(replay_row)
        if loop:
            env['REPLAY_LOOP'] = '1'
    return subprocess.Popen([RUNTIME, 'src/index.ts'], cwd=HERE,
                            env=env, stdout=log, stderr=subprocess.STDOUT)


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


def clear_log():
    if os.path.exists(LOG):
        os.remove(LOG)   # 停機後清——spawn 'ab' 殘留毒化 forensics（r137 慣例）


def main():
    clear_log()
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server#1 up（無 replay env）')

        # ── R1. 真實路徑造列：9004 上傳 20 枚 → flush → row id ─────────────
        O = Client(OBS_PORT)
        O.handshake()
        O.send(9000)
        f = [x for x in O.read_any() if x[0] != ALIVE]
        check(ops(f) == [9008], f'R1a. observer 9000 → 9008（{ops(f)}）')
        for op, pl, t in CRAFTED:
            O.send(9004, upload_pkt(op, pl, t))
        time.sleep(0.5)
        O.close()
        check(wait_log(f'replay flushed: {NFRAMES} chunks (roomKey=555)'),
              f'R1b. close → flush {NFRAMES} chunks（roomKey=555）')
        rowid = db_one('SELECT MAX(id) FROM match_results')[0]
        bloblen = db_one(f'SELECT LENGTH(replay_blob) FROM match_results WHERE id={rowid}')[0]
        check(rowid is not None and bloblen and bloblen > 12 + NFRAMES * 12,
              f'R1c. DB row id={rowid} blob {bloblen}B（FSRE v2：12+20×(12+len)）')

        # ── R1d. 無 replay env：O2 註冊後靜默 ────────────────────────────
        O2 = Client(OBS_PORT)
        O2.handshake()
        O2.send(9000)
        O2.read_any(0.5)
        silence = [x for x in O2.read_any(0.8) if x[0] != ALIVE]
        check(silence == [] and 'playing' not in log_text(),
              f'R1d. 無 REPLAY_ROW：O2 零 9005（{ops(silence)}）')
        O2.close()

        # ── R2. loop e2e ────────────────────────────────────────────────
        rc = stop(proc)
        clear_log()
        check(rc == 0, f'R2a. SIGTERM → exit 0（got {rc}）')
        proc = spawn(replay_row=rowid, loop=True)
        check(wait_up(proc) and wait_log('playing 20 frames timed') and '(loop)' in log_text(),
              'R2b. REPLAY_ROW+LOOP 重啟：log playing 20 frames timed (loop)')
        O3 = Client(OBS_PORT)
        O3.handshake()
        O3.send(9000)
        O3.read_any(0.5)
        got = []
        end = time.time() + 5.0
        while time.time() < end:
            for x in O3.read_any(0.1):
                if x[0] == 9005:
                    p = parse9005(x[1])
                    if p:
                        got.append(p)
        align = next((i for i, p in enumerate(got)
                      if p[2] == CRAFTED[0][0] and p[3] == CRAFTED[0][1]), None)
        cycles = sum(1 for p in got[align:] if p[2] == CRAFTED[0][0] and p[3] == CRAFTED[0][1]) if align is not None else 0
        seq_ok = align is not None and all(
            got[align + k][2] == CRAFTED[k % NFRAMES][0]
            and got[align + k][3] == CRAFTED[k % NFRAMES][1]
            for k in range(min(len(got) - align, 2 * NFRAMES)))
        check(align is not None and cycles >= 2 and seq_ok,
              f'R2c. loop：收 {len(got)} 枚、對齊@{align}、完整週期 ≥2（{cycles}）＋'
              f'幀序/payload 逐枚對照（2 週期樣驗）')
        O3.close()
        rc = stop(proc)
        check(rc == 0, f'R2d. loop 進程 SIGTERM → exit 0（got {rc}）')

        # ── R3. timed 非 loop：suffix 捕捉＋done ─────────────────────────
        clear_log()
        proc = spawn(replay_row=rowid)
        check(wait_up(proc) and wait_log('playing 20 frames timed'), 'R3a. 重啟（非 loop）：log playing timed')
        O4 = Client(OBS_PORT)
        O4.handshake()
        O4.send(9000)
        O4.read_any(0.2)
        got = []
        end = time.time() + 4.0
        while time.time() < end:
            for x in O4.read_any(0.1):
                if x[0] == 9005:
                    p = parse9005(x[1])
                    if p:
                        got.append(p)
        j = next((k for k in range(NFRAMES)
                  if got and got[0][2] == CRAFTED[k][0] and got[0][3] == CRAFTED[k][1]
                  and all(got[m][2] == CRAFTED[k + m][0] and got[m][3] == CRAFTED[k + m][1]
                          for m in range(len(got)) if k + m < NFRAMES)), None)
        done_ok = wait_log('done (20 frames)')
        time.sleep(0.8)
        tail = [x for x in O4.read_any(0.5) if x[0] == 9005]
        check(5 <= len(got) <= NFRAMES and j is not None and done_ok and tail == [],
              f'R3b. 非 loop：suffix 捕捉 {len(got)}/{NFRAMES}（j={j}）＋log done＋尾端靜默'
              f'（{len(tail)} 枚）')
        O4.close()
        rc = stop(proc)
        check(rc == 0, f'R3c. SIGTERM → exit 0（got {rc}）')

        # ── R4. missing row（真庫變體；C9 為空庫版）───────────────────────
        clear_log()
        proc = spawn(replay_row=999)
        check(wait_up(proc) and wait_log('REPLAY_ROW=999 not found in match_results — skip'),
              'R4a. REPLAY_ROW=999 真庫：log skip')
        e = login('PostReplay')
        e.send(3407)
        f = [x for x in e.read_any() if x[0] != ALIVE]
        check(ops(f) == [3408], f'R4b. skip 後 login＋3407 健康（{ops(f)}）')

        # ── T. 終停 ─────────────────────────────────────────────────────
        e.close()
        rc = stop(proc)
        check(rc == 0, f'T. SIGTERM → exit 0（got {rc}）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-replay {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
