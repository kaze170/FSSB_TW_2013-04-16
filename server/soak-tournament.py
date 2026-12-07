#!/usr/bin/env python3
"""r148 tournament 錦標賽族 live wire soak — 25-op 狀態機（teams/selectedKey）全釘＋teams 落 db 持久化。

盤點（r144）：r142 hsweep 僅首測 8371（→[8370,8367]）＋13 個 log-only 靜默；
test-tournament.ts 離線只釘 builder 長度（8370=78B／8390=33B／8394=19B／8398=41B…）。
真缺口＝**狀態機 live wire**：teams/selectedKey 為 tournament.ts 模組級共享狀態—
8366/8423 選隊、8374/8369 加入（dedup 語義）、8368 建隊（同名不重建·pwd 僅 log
**不儲存**——註解「更新密碼」與程式碼不符，行為釘死）、8389/8391 echo、8411 退出、
8406 開賽、8423 全列表重發；跨 session 共享可見性（B 的 8423 讀到 A 的加入/退出）。

Self-managed server (node: /tmp/r150.db PORT 52770; bun: /tmp/r151.db PORT 52774;
VERBOSE=1). ~25s。

Phases:
  K1  8371 進場 → [8370(78B result=0 roomID=1 "Tournament Lobby")＋8367(218B N=2)]
      8367 全欄位解析（key7 TeamAlpha M2 [Alice,Bob]／key8 TeamBravo M2 [Carol,Dave]）
  K2  8412 平行進場路徑（B session）→ 同對
  K3  8366 選隊 sel=1 → [8390 "TeamBravo"＋8392 ""]（selectedKey=8）
  K4  8374 加入當前選取隊 → 8394 flag=1 "Alice"（TB members +Alice）
  K5  8369 帶密碼加入 key=7 → dedup（demo 名單已含 Alice）→ 8394、M 不變
  K6  8368 建隊 "TeamSoak" → [8388 空＋8398 41B]（key=max+1=9）
  K7  8368 同名再建 → 不重建（K8 的 N=3 證明）
  K8  8423 team-detail key=7 → 8367 重發 N=3（M=2/3/0·TB 末位=Alice·298B）
  K9  8389 改名 echo ×2（改回 restores 狀態）
  K10 8391 改密 → 8392 echo
  K11 8411 退隊 → 8399 "TeamAlpha"（TA −Alice → M=1）
  K12 8406 開賽 → [8400 phase=1 sub=0＋8407 result=0]
  K13 跨 session 共享：B 8423 key=8 → 8367 N=3 M=1/3/0（TA 恰 ["Bob"]·279B）
  K14 邊界組：8366 4B（sel 預設 0→TeamAlpha）／8369 12B 無密碼（dedup）／
      8389 20B 短載（name=""→不改名仍 echo 現名）／8391 8B 短載→echo ""／
      13 log-only 靜默（8360/8361/8376/8379/8380/8384/8386/8393/8396/8402/8409/
      8415/8425）／8368 41B 短載建隊（pwd=""→key=10）／8369 未知 key=999 →
      fallback teams[0]（TA +Alice）
  K15 3407 探針＋SIGTERM exit 0（第一運行）
  K16 r148 重啟持久化：同 DB restart → 8423 → 8367 N=4 全狀態倖存
      （tournament_teams schema v6——r147 疑慮軸「模組級狀態非持久」解）
  K17 第二運行 SIGTERM exit 0
  K18 r149 舊庫自癒 wire e2e：team 列刪空 → boot 不炸 → 8423 → 8367 N=2 補種

Run: python3 soak-tournament.py        # node 變體
     python3 soak-tournament.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-tournament.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-tournament bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52770 if RUNTIME == 'node' else 52774   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r150.db' if RUNTIME == 'node' else '/tmp/r151.db'
LOG = '/tmp/r150-tour.log' if RUNTIME == 'node' else '/tmp/r151-tour-bun.log'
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


def sfield(v, n):
    return v.encode().ljust(n, b'\x00')


def u32(b, o):
    return int.from_bytes(b[o:o + 4], 'little')


def cstr(b, o, n):
    return b[o:o + n].split(b'\x00')[0].decode(errors='replace')


def parse8367(b):
    """8367 → (a, b, c, N, e, [ {idx,key,name,M,members} ])"""
    a, bb, c, N, e = (u32(b, i) for i in (0, 4, 8, 12, 16))
    teams, o = [], 20
    for _ in range(N):
        idx, key = u32(b, o), u32(b, o + 4)
        name = cstr(b, o + 12, 33)
        M = u32(b, o + 53)
        o += 57
        members = []
        for _ in range(M):
            members.append(cstr(b, o + 4, 15))
            o += 19
        o += 4   # f56
        teams.append(dict(idx=idx, key=key, name=name, M=M, members=members))
    return a, bb, c, N, e, teams


def p8366(sel):
    return struct.pack('<II', 0, sel)


def p8368(name, pwd=None):   # 58B 全載／pwd=None → 41B 短載
    b = struct.pack('<II', 0, 0) + sfield(name, 33)
    return b if pwd is None else b + sfield(pwd, 17)


def p8369(key, pwd=None):    # 29B 全載／pwd=None → 12B 短載
    b = struct.pack('<III', 0, 0, key)
    return b if pwd is None else b + sfield(pwd, 17)


def p8423(key):
    return struct.pack('<III', key, 0, 0)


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


def collect(c, n, timeout=2.0):
    """輪詢收集 n 枚非 ALIVE 幀（r136 教訓：單發短等待＝假陰溫床）。"""
    deadline = time.time() + timeout
    got = []
    while time.time() < deadline and len(got) < n:
        got += [x for x in c.read_any(0.15) if x[0] != ALIVE]
    return got


def silent(c, timeout=0.8):
    return [x for x in c.read_any(timeout) if x[0] != ALIVE]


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


def spawn_legacy(db_path):
    """r149 K18：以指定 DB_PATH spawn（模擬 r148 前舊庫 boot）。"""
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    return subprocess.Popen(
        [RUNTIME, 'src/index.ts'], cwd=HERE,
        env={**os.environ, 'PORT': str(PORT), 'DB_PATH': db_path, 'VERBOSE': '1'},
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
        A.read_any(0.5)
        B.read_any(0.5)   # 排水：B 進場 3001 觸發 broadcastRoomList 3002（r134）

        # ── K1. 8371 進場 → [8370＋8367] 全欄位 ────────────────────────
        A.send(8371)
        f = collect(A, 2, 2.0)
        ok = ops(f) == [8370, 8367]
        detail = ops(f)
        if ok:
            r, L = f[0][1], f[1][1]
            a, bb, cc, N, e, teams = parse8367(L)
            ok = (len(r) == 78 and u32(r, 0) == 0 and u32(r, 4) == 1
                  and cstr(r, 28, 33) == 'Tournament Lobby' and cstr(r, 61, 17) == 'lobby'
                  and len(L) == 218 and (a, N) == (2, 2)
                  and [(t['key'], t['name'], t['M'], t['members']) for t in teams]
                  == [(7, 'TeamAlpha', 2, ['Alice', 'Bob']),
                      (8, 'TeamBravo', 2, ['Carol', 'Dave'])])
            detail = f'8370 {len(r)}B／8367 {len(L)}B N={N} a={a}'
        check(ok, f'K1. 8371 進場 → 8370(78B result=0 roomID=1 Tournament Lobby)'
                  f'＋8367(218B N=2 全欄位)（{detail}）')

        # ── K2. 8412 平行進場路徑 ──────────────────────────────────────
        B.send(8412)
        f = collect(B, 2, 2.0)
        ok = ops(f) == [8370, 8367]
        if ok:
            _, L = f[0][1], f[1][1]
            _, _, _, N, _, teams = parse8367(L)
            ok = len(L) == 218 and N == 2
        check(ok, f'K2. 8412 進場（B）→ 同對 8370＋8367 N=2（{ops(f)}）')

        # ── K3. 8366 選隊 ─────────────────────────────────────────────
        A.send(8366, p8366(1))
        f = collect(A, 2, 2.0)
        ok = (ops(f) == [8390, 8392] and cstr(f[0][1], 0, 33) == 'TeamBravo'
              and len(f[0][1]) == 33 and len(f[1][1]) == 17 and cstr(f[1][1], 0, 17) == '')
        check(ok, f'K3. 8366 sel=1 → 8390 "TeamBravo"(33B)＋8392 ""(17B)；'
                  f'selectedKey=8（{ops(f)}）')

        # ── K4. 8374 加入當前選取隊（selectedKey=8 TeamBravo）─────────
        A.send(8374)
        f = collect(A, 1, 2.0)
        ok = (ops(f) == [8394] and len(f[0][1]) == 19
              and u32(f[0][1], 0) == 1 and cstr(f[0][1], 4, 15) == 'Alice')
        check(ok, f'K4. 8374 加入選取隊 → 8394 flag=1 "Alice"（TB +Alice→M3）（{ops(f)}）')

        # ── K5. 8369 帶密碼加入 key=7 → dedup（demo 名單已含 Alice）───
        A.send(8369, p8369(7, 'anypwd'))
        f = collect(A, 1, 2.0)
        ok = (ops(f) == [8394] and u32(f[0][1], 0) == 1
              and cstr(f[0][1], 4, 15) == 'Alice')
        check(ok, f'K5. 8369 key=7 帶密碼 → dedup（名單已含 Alice）8394、M 不變'
                  f'（pwd 不驗證——程式碼僅 log）（{ops(f)}）')

        # ── K6. 8368 建隊 ─────────────────────────────────────────────
        A.send(8368, p8368('TeamSoak', 'pw1'))
        f = collect(A, 2, 2.0)
        ok = (ops(f) == [8388, 8398] and f[0][1] == b''
              and len(f[1][1]) == 41 and u32(f[1][1], 0) == 0 and u32(f[1][1], 4) == 0
              and cstr(f[1][1], 8, 33) == 'TeamSoak')
        check(ok, f'K6. 8368 建隊 "TeamSoak" → [8388 空＋8398 41B name@8]'
                  f'（key=max+1=9）（{ops(f)}）')

        # ── K7. 8368 同名再建 → 不重建 ────────────────────────────────
        A.send(8368, p8368('TeamSoak', 'pw2'))
        f = collect(A, 2, 2.0)
        ok = (ops(f) == [8388, 8398] and cstr(f[1][1], 8, 33) == 'TeamSoak')
        check(ok, f'K7. 8368 同名 "TeamSoak" 再建 → 8388＋8398 同名'
                  f'（不重建——pwd 僅 log 不儲存；N 不變由 K8 證明）（{ops(f)}）')

        # ── K8. 8423 team-detail → 8367 重發（N=3）────────────────────
        A.send(8423, p8423(7))
        f = collect(A, 1, 2.0)
        ok = ops(f) == [8367]
        detail = ''
        if ok:
            L = f[0][1]
            a, _, _, N, _, teams = parse8367(L)
            ok = (len(L) == 298 and (a, N) == (3, 3)
                  and [(t['key'], t['name'], t['M']) for t in teams]
                  == [(7, 'TeamAlpha', 2), (8, 'TeamBravo', 3), (9, 'TeamSoak', 0)]
                  and teams[1]['members'] == ['Carol', 'Dave', 'Alice'])
            detail = f'{len(L)}B N={N} M={[t["M"] for t in teams]}'
        check(ok, f'K8. 8423 key=7 → 8367 重發 N=3（M=2/3/0·TB 末位=Alice·298B）'
                  f'（{detail or ops(f)}）')

        # ── K9. 8389 改名 echo（改回 restore）─────────────────────────
        A.send(8389, sfield('TeamAlphaX', 33))
        f1 = collect(A, 1, 1.5)
        A.send(8389, sfield('TeamAlpha', 33))
        f2 = collect(A, 1, 1.5)
        ok = (ops(f1) == [8390] and cstr(f1[0][1], 0, 33) == 'TeamAlphaX'
              and ops(f2) == [8390] and cstr(f2[0][1], 0, 33) == 'TeamAlpha')
        check(ok, f'K9. 8389 改名 → 8390 echo "TeamAlphaX"→改回 "TeamAlpha"'
                  f'（{ops(f1)}/{ops(f2)}）')

        # ── K10. 8391 改密 echo ───────────────────────────────────────
        A.send(8391, sfield('secret12', 17))
        f = collect(A, 1, 1.5)
        ok = ops(f) == [8392] and len(f[0][1]) == 17 and cstr(f[0][1], 0, 17) == 'secret12'
        check(ok, f'K10. 8391 改密 → 8392 echo "secret12"(17B)（{ops(f)}）')

        # ── K11. 8411 退隊（selectedKey=7 TeamAlpha）──────────────────
        A.send(8411)
        f = collect(A, 1, 2.0)
        ok = ops(f) == [8399] and len(f[0][1]) == 15 and cstr(f[0][1], 0, 15) == 'TeamAlpha'
        check(ok, f'K11. 8411 退隊 → 8399 "TeamAlpha"(15B)（TA −Alice→M1）（{ops(f)}）')

        # ── K12. 8406 開賽 ────────────────────────────────────────────
        A.send(8406)
        f = collect(A, 2, 2.0)
        ok = (ops(f) == [8400, 8407] and len(f[0][1]) == 8
              and u32(f[0][1], 0) == 1 and u32(f[0][1], 4) == 0
              and len(f[1][1]) == 4 and u32(f[1][1], 0) == 0)
        check(ok, f'K12. 8406 開賽 → 8400 phase=1 sub=0＋8407 result=0（{ops(f)}）')

        # ── K13. 跨 session 共享狀態：B 的 8423 讀到 A 的加入/退出 ────
        B.send(8423, p8423(8))
        f = collect(B, 1, 2.0)
        ok = ops(f) == [8367]
        detail = ''
        if ok:
            L = f[0][1]
            _, _, _, N, _, teams = parse8367(L)
            ok = (len(L) == 279 and N == 3
                  and [(t['key'], t['M'], t['members']) for t in teams]
                  == [(7, 1, ['Bob']), (8, 3, ['Carol', 'Dave', 'Alice']), (9, 0, [])])
            detail = f'{len(L)}B M={[t["M"] for t in teams]}'
        check(ok, f'K13. B 8423 key=8 → 8367 N=3 M=1/3/0（TA 恰 ["Bob"]—'
                  f'模組級共享可見）（{detail or ops(f)}）')

        # ── K14. 邊界組 ───────────────────────────────────────────────
        A.send(8366, struct.pack('<I', 0))   # 4B：sel 預設 0
        f = collect(A, 2, 1.5)
        ok = (ops(f) == [8390, 8392] and cstr(f[0][1], 0, 33) == 'TeamAlpha')
        check(ok, f'K14a. 8366 4B 短載 → sel 預設 0 → 8390 "TeamAlpha"（{ops(f)}）')

        A.send(8369, p8369(8))   # 12B：無密碼欄
        f = collect(A, 1, 1.5)
        ok = ops(f) == [8394] and cstr(f[0][1], 4, 15) == 'Alice'
        check(ok, f'K14b. 8369 12B 短載（無 pwd）→ 加入 key=8 dedup → 8394（{ops(f)}）')

        A.send(8389, sfield('x', 20))   # 20B < 33：name=""
        f = collect(A, 1, 1.5)
        ok = ops(f) == [8390] and cstr(f[0][1], 0, 33) == 'TeamAlpha'
        check(ok, f'K14c. 8389 20B 短載 → name="" 不改名、仍 echo 現名'
                  f'（{ops(f)} name={cstr(f[0][1], 0, 33) if f else "?"}）')

        A.send(8391, sfield('x', 8))   # 8B < 17：pwd=""
        f = collect(A, 1, 1.5)
        ok = ops(f) == [8392] and f[0][1] == b'\x00' * 17
        check(ok, f'K14d. 8391 8B 短載 → pwd="" echo 17B 全零（{ops(f)}）')

        logonly = [
            (8360, struct.pack('<III', 0, 0, 0)),
            (8361, struct.pack('<IIII', 0, 0, 0, 1)),
            (8376, struct.pack('<I', 7) + sfield('Alice', 15)),
            (8379, struct.pack('<iI', -1, 1) + sfield('Alice', 15)),
            (8380, b''),
            (8384, struct.pack('<I', 1)),
            (8386, sfield('Alice', 33) + struct.pack('<II', 0, 0)),
            (8393, b''),
            (8396, struct.pack('<II', 0, 0)),
            (8402, sfield('', 15)),
            (8409, b''),
            (8415, b''),
            (8425, b''),
        ]
        for op, payload in logonly:
            A.send(op, payload)
        fa = silent(A, 1.5)
        fb = silent(B, 0.8)
        check(fa == [] and fb == [],
              f'K14e. 13 log-only（8360..8425 全名單）→ A/B 雙靜默'
              f'（A {len(fa)}/B {len(fb)} 幀）')

        A.send(8368, p8368('TeamX2'))   # 41B：pwd 欄缺
        f = collect(A, 2, 1.5)
        ok = (ops(f) == [8388, 8398] and cstr(f[1][1], 8, 33) == 'TeamX2')
        check(ok, f'K14f. 8368 41B 短載（pwd 缺）→ 建隊 key=10 → 8398 "TeamX2"'
                  f'（{ops(f)}）')

        A.send(8369, p8369(999))   # 未知 key
        f = collect(A, 1, 1.5)
        ok = ops(f) == [8394] and cstr(f[0][1], 4, 15) == 'Alice'
        check(ok, f'K14g. 8369 未知 key=999 → fallback teams[0] TeamAlpha'
                  f'（+Alice）→ 8394（{ops(f)}）')

        # ── K15. 探針＋SIGTERM（第一運行收尾）─────────────────────────
        A.send(3407)
        f = collect(A, 1, 1.5)
        check(ops(f) == [3408], f'K15a. 全掃後 3407 健康（{ops(f)}）')
        for c in (A, B):
            c.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'K15b. SIGTERM → exit 0（got {rc}）')

        # ── K16. r148 teams 落 db 持久化：重啟（同 DB）→ 8423 全狀態倖存 ─
        # 第一運行末狀態：TA[key7 M2 Bob,Alice]／TB[key8 M3]／TeamSoak[key9]／TeamX2[key10]
        proc = spawn()
        check(wait_up(proc), 'K16a. restart server up（同 DB——seedAll 不覆蓋既有資料）')
        C = login('Charlie')
        C.send(8423, p8423(7))
        f = collect(C, 1, 2.0)
        ok = ops(f) == [8367]
        detail = ''
        if ok:
            L = f[0][1]
            _, _, _, N, _, ts = parse8367(L)
            ok = (N == 4
                  and [t['name'] for t in ts]
                  == ['TeamAlpha', 'TeamBravo', 'TeamSoak', 'TeamX2']
                  and [t['M'] for t in ts] == [2, 3, 0, 0]
                  and ts[0]['members'] == ['Bob', 'Alice']
                  and ts[1]['members'] == ['Carol', 'Dave', 'Alice'])
            detail = f'N={N} names={[t["name"] for t in ts]} M={[t["M"] for t in ts]}'
        check(ok, f'K16b. 重啟後 8423 → 8367 N=4 全狀態倖存'
                  f'（TA M2 [Bob,Alice]／TB M3／TeamSoak／TeamX2——tournament_teams 落 db）'
                  f'（{detail or ops(f)}）')
        C.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'K17. 第二運行 SIGTERM → exit 0（got {rc}）')

        # ── K18. r149 舊庫自癒 wire 端到端：team 列刪空（模擬 r148 前舊庫）→
        #         boot 不炸（store 自癒閘補種）→ 8367 N=2 ─────────────────
        import sqlite3
        legacy = DB + '.legacy'
        shutil.copyfile(DB, legacy)
        con = sqlite3.connect(legacy)
        con.execute('DELETE FROM tournament_teams')
        con.commit()
        con.close()
        proc = spawn_legacy(legacy)
        check(wait_up(proc), 'K18a. legacy db boot 不炸'
              '（無 r149 閘＝tournament.ts teams[0].key module-load TypeError）')
        L = login('Dave')
        L.send(8423, p8423(7))
        f = collect(L, 1, 2.0)
        n = parse8367(f[0][1])[3] if ops(f) == [8367] else -1
        check(ops(f) == [8367] and n == 2,
              f'K18b. legacy db 8423 → 8367 自癒 N=2（TeamAlpha/TeamBravo 補種；got {ops(f)} N={n}）')
        L.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'K18c. legacy 運行 SIGTERM → exit 0（got {rc}）')
        os.remove(legacy)
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-tournament {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
