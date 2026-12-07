#!/usr/bin/env python3
"""r152 lobby 3002 廣播風暴 soak — 事件驅動 room-list 廣播的 per-member 完整性對帳。

盤點（r152）：soak-room D 覆蓋 3003 請求型突發（3 client 各 3003×10）；**事件驅動**
廣播（create/join/leave/dissolve 每事件 broadcastRoomList → 每 lobby 成員每房一幀
3002）的**計數完整性与 playerCount 時序**未釘——風暴下丟幀/多幀即真 client 房列表
漂移。語義：broadcastRoomList 對每個 _lobbyEntered session 逐房 sendRoomListEntry
（lobby.ts 3005/3007/leave ×2 路徑＋roomView leaveBroadcasts）；3002 entry =
8+91+10P（P=playerCount·1 人 109B／2 人 119B）·roomKey@8:12。

Self-managed server (node: /tmp/r154.db PORT 52790; bun: /tmp/r155.db PORT 52794;
VERBOSE=1). ~30s。

Phases:
  L1  建房風暴 ×10（每房專任房主 C01-C10——3005 一用戶一房·首跑一修）：
      每事件 i 房 → i 幀 → 每觀察者累計 **55 幀**·全 109B·roomKey 10 房唯一
  L2  join/leave churn ×15＋final join（**每事件＝每房一幀**·10 房存活→10 幀/事件
      ·首跑二修算術）：每觀察者恰 **310 幀**
  L3  chat 交錯（A 房內）：W1/A 各 5001 ×10（**textLen 必精確**——謊報→text=""＝
      r143 K1b 已釘語義·首跑三修）→ 觀察者恰 10× 5002（lobby text c0-9）；
      A 恰 20×＝room r0-9＋lobby c0-9 疊加（_lobbyEntered 永不清→兩通道疊加）；
      **真分離＝room 廣播不漏 lobby-only 觀察者**（10 非 20·text 集合強斷言）
  L2b 房內對帳（r155）：**15301 ready 風暴**——反轉發現非靜默（lobby.ts:130 廣播
      6017 kind2 房內全員·test-room 從未斷言）→ A/C01 各恰 20× kind2、obs 零 6017
      （房內廣播不漏大廳）；join/leave ×3 in-room 幀——C01 恰 6× 6017（3 kind3＋
      3 kind1）＋**60× 3002（每事件 10 房×1 幀）**；A bundle＝6 core＋10× 3002
  L4  解散風暴：A 離 r1（10 幀）＋C10..C01 逐一解散（9+8+…+0）→ 每觀察者恰 **55 幀**
  L5  3407 探針＋RSS 印行＋SIGTERM exit 0

Run: python3 soak-lobbycast.py        # node 變體
     python3 soak-lobbycast.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-lobbycast.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-lobbycast bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52790 if RUNTIME == 'node' else 52794   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r154.db' if RUNTIME == 'node' else '/tmp/r155.db'
LOG = '/tmp/r154-cast.log' if RUNTIME == 'node' else '/tmp/r155-cast-bun.log'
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


def pc_create75():
    """3005 建房 75B（soak-chat K5 同款：kind@58:62=4）。"""
    pc = bytearray(75)
    pc[58:62] = (4).to_bytes(4, 'little')
    pc[62:66] = b'\xff' * 4
    pc[66:74] = b'\xff' * 8
    return bytes(pc)


def pj_join20(room_key):
    """3007 加入 20B（roomKey@8:12 signed LE——soak-chat K5 同款）。"""
    pj = bytearray(20)
    pj[8:12] = room_key.to_bytes(4, 'little', signed=True)
    pj[12:20] = b'\xff' * 8
    return bytes(pj)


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


def collect_op(c, op, n, timeout=5.0):
    """輪詢收集恰好 n 枚 op 幀（r136 教訓：輪詢非單發等待）。"""
    deadline = time.time() + timeout
    got = []
    while time.time() < deadline and len(got) < n:
        got += [x for x in c.read_any(0.15) if x[0] == op]
    return got


def drain(c, timeout=0.4):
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

        # ── L0. 場景：5 觀察者（純大廳）＋10 專任房主＋漫遊者 A ─────────
        # r152 首跑教訓：3005 一用戶一房（A 連建被拒）→ 每房專任房主 C_i 常駐房內
        obs = [login(f'W{i}') for i in range(5)]
        creators = [login(f'C{i:02d}') for i in range(1, 11)]
        A = login('Alice')
        for c in obs + creators + [A]:
            c.read_any(0.4)   # 排水：進場 bundle

        # ── L1. 建房風暴 ×10：每事件 i 房 → i 幀 → 累計 55 ───────────────
        acc = []   # obs[0] 為節拍收集器——逐事件恰 i 幀累加（二次 collect 會吃光）
        for i, C in enumerate(creators, start=1):
            C.send(3005, pc_create75())
            frames = collect_op(obs[0], 3002, i, timeout=4.0)
            acc.extend(frames)
            if len(frames) != i:
                break
            drain(C, 0.3)   # C_i 排水自己 join bundle
        allf = acc
        keys = sorted({int.from_bytes(f[1][8:12], 'little') for f in allf})
        sizes = {len(f[1]) for f in allf}
        ok = len(allf) == 55 and len(keys) == 10 and sizes == {109}
        check(ok, f'L1. 建房風暴 ×10（每房專任房主）→ 每觀察者累計 55 幀（1+…+10）·'
                  f'全 109B·roomKey 10 房唯一（got {len(allf)}/{len(keys)}/'
                  f'{sorted(sizes) or "∅"}）')
        o_counts = [len(collect_op(o, 3002, 55, timeout=6.0)) for o in obs[1:]]
        check(all(n == 55 for n in o_counts),
              f'L1b. W2-W5 各 55 幀對帳（{o_counts}）')
        for o in obs:
            drain(o, 0.2)
        r1 = keys[0]

        # ── L2. join/leave churn ×15＋終局 join：+40 幀 ──────────────────
        for _ in range(15):
            A.send(3007, pj_join20(r1))
            drain(A, 0.35)            # A 排水 join bundle
            A.send(6069)
            drain(A, 0.35)            # A 回大廳
        A.send(3007, pj_join20(r1))   # 第 16 次只 join——A 留房內供 L3
        drain(A, 0.4)
        # 每事件廣播＝每房一幀（10 房存活 → 10 幀/事件）：15×(10+10)＋10＝310
        per = [len(collect_op(o, 3002, 310, timeout=12.0)) for o in obs]
        check(all(n == 310 for n in per),
              f'L2. join/leave ×15＋final join（每事件 10 房×1 幀）→ 每觀察者恰 310 幀（{per}）')
        for o in obs:
            drain(o, 0.2)

        # ── L2b. 房內對帳（r155）：15301 ready 風暴＋join/leave in-room 幀 ──
        # 反轉發現：15301 非靜默——lobby.ts:130 廣播 6017 kind2（ready 狀態）房內
        # 全員（test-room 從未斷言此面）。6017 kind=u32@0:4。
        C01 = creators[0]
        drain(C01, 0.3)   # C01 緩衝清底（L2 期間未計數）
        for _ in range(20):
            A.send(15301)
            time.sleep(0.02)
        time.sleep(0.5)
        a_f = [x for x in A.read_any(1.5) if x[0] == 6017]
        c_f = [x for x in C01.read_any(1.5) if x[0] == 6017]
        o_f = [x for x in obs[0].read_any(0.8) if x[0] == 6017]
        a_k2 = sum(1 for x in a_f if int.from_bytes(x[1][0:4], 'little') == 2)
        c_k2 = sum(1 for x in c_f if int.from_bytes(x[1][0:4], 'little') == 2)
        check(len(a_f) == 20 and a_k2 == 20 and len(c_f) == 20 and c_k2 == 20
              and len(o_f) == 0,
              f'L2b-1. 15301 ×20 → A/C01 各恰 20× 6017 kind2（{len(a_f)}/{a_k2}·'
              f'{len(c_f)}/{c_k2}）·obs 零 6017（{len(o_f)}）——ready 風暴 per-member')
        # ② join/leave ×3：kind1/kind3＋離開者房列表條目數（實證面）
        c_acc = {6017: 0, 3002: 0}
        a_join_ops = []
        for cyc in range(3):
            A.send(6069)
            drain(A, 0.4)   # 排水自身（leave 條目另行精確計數於 cyc0）
            got = drain(C01, 0.8)
            for x in got:
                if x[0] in c_acc:
                    c_acc[x[0]] += 1
            A.send(3007, pj_join20(r1))
            bundle = []
            deadline = time.time() + 2.0
            while time.time() < deadline:
                new = [x for x in A.read_any(0.12) if x[0] != ALIVE]
                if new:
                    bundle += new
                if any(x[0] == 6110 for x in bundle):
                    break
            if cyc == 0:
                a_join_ops = [x[0] for x in bundle]
            drain(A, 0.3)   # bundle 後可能尾隨的 3002 條目——排水（計數於下方彙總）
            got = drain(C01, 0.8)
            for x in got:
                if x[0] in c_acc:
                    c_acc[x[0]] += 1
        # r155 首跑實證：每事件對每 lobby-entangled session 廣播**每房一幀**
        # （10 房→10× 3002/事件）——C01 6 事件＝60× 3002；A bundle＝6 core＋10× 3002
        check(c_acc == {6017: 6, 3002: 60},
              f'L2b-2. join/leave ×3 → C01 恰 6× 6017（3× kind3＋3× kind1）＋'
              f'60× 3002（每事件 10 房×1 幀·got {c_acc}）')
        check(a_join_ops[:6] == [4010, 6017, 6017, 6030, 6199, 6110]
              and a_join_ops[6:] == [3002] * 10,
              f'L2b-3. A join bundle＝[4010,6017×2,6030,6199,6110]＋10× 3002'
              f'（{len(a_join_ops)} ops·尾 {a_join_ops[6:8]}…）')
        A.send(3007, pj_join20(r1))   # 回房供 L3
        drain(A, 0.4)
        drain(C01, 0.3)

        # ── L3. chat 交錯（A 房內）：雙通道計數＋text 集合強斷言 ─────────
        # W1 5001 → lobby 廣播（_lobbyEntered 全員）；A 5001 → room 廣播（r1 成員）。
        # r152 二修語義翻案：_lobbyEntered 永不清 → A/C01 兩通道疊加（room 10＋lobby
        # 10＝20）；真分離＝**room 廣播不漏進 lobby-only 觀察者**（恰 10 非 20）
        for i in range(10):
            # r152 三修：textLen 必精確（謊報→text="" 空廣播＝r143 K1b 已釘語義——VERBOSE 實錄）
            t1, t2 = f'c{i}'.encode(), f'r{i}'.encode()
            obs[0].send(5001, struct.pack('<II', 0, len(t1)) + t1 + b'\x00')
            A.send(5001, struct.pack('<II', 0, len(t2)) + t2 + b'\x00')
        frames_by = {}
        for idx, o in enumerate(obs):
            frames_by[idx] = [x for x in o.read_any(3.0) if x[0] == 5002]
        o_chat = [len(frames_by[i]) for i in range(5)]
        cset = {f'c{i}' for i in range(10)}
        rset = {f'r{i}' for i in range(10)}
        o_texts = {x[1][24:].rstrip(b'\x00').decode(errors='replace')
                   for x in frames_by[1]}   # 取樣於同一計數 pass（二次讀取=空）
        a_chat = [x for x in A.read_any(2.0) if x[0] == 5002]
        a_texts = {x[1][24:].rstrip(b'\x00').decode(errors='replace') for x in a_chat}
        check(all(n == 10 for n in o_chat)
              and o_texts == {f'c{i}' for i in range(10)}
              and a_texts == {f'c{i}' for i in range(10)} | {f'r{i}' for i in range(10)},
              f'L3. 觀察者恰 10× 5002 全 lobby text（{o_chat}·{sorted(o_texts)[:3]}…）·'
              f'A 恰 20×＝room r0-9＋lobby c0-9 疊加（{len(a_chat)}·集合斷'
              f'{"✓" if a_texts == {f"c{i}" for i in range(10)} | {f"r{i}" for i in range(10)} else "×"}）'
              f'——room 廣播不漏 lobby-only（真分離語義）')

        # ── L4. 解散風暴：A 離 r1（10 幀）＋C10..C1 逐一解散（9+…+0）─────
        for o in obs:
            drain(o, 0.2)
        A.send(6069)
        drain(A, 0.4)                 # A 離 r1 → r1 倖存（C01 在）→ 10 幀
        for C in reversed(creators):
            C.send(6069)
            drain(C, 0.3)             # C_i 離開 → 獨房解散 → 廣播剩餘房
        per = [len(collect_op(o, 3002, 55, timeout=9.0)) for o in obs]
        check(all(n == 55 for n in per),
              f'L4. 解散風暴（A 離場 10＋C10..C01 9+…+0）→ 每觀察者恰 55 幀（{per}）')

        # ── L5. 探針＋SIGTERM ──────────────────────────────────────────
        obs[0].send(3407)
        f = [x for x in obs[0].read_any(1.5) if x[0] != ALIVE]
        check(ops(f) == [3408], f'L5a. 全風暴後 3407 健康（{ops(f)}）')
        rss = ''
        try:
            with open(f'/proc/{proc.pid}/status', errors='replace') as fh:
                for ln in fh:
                    if ln.startswith('VmRSS'):
                        rss = ln.split()[1] + ' kB'
                        break
        except OSError:
            pass
        for c in obs + creators + [A]:
            c.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'L5b. SIGTERM → exit 0（got {rc}·RSS {rss or "?"}）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-lobbycast {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
