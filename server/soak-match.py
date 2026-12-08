#!/usr/bin/env python3
"""r134 match-scale soak — 50 場比賽同時進行（比賽併發容量軸）。

soak-scale（500 login）是 lobby-only；soak-concurrency（4 房×4 人）是 idle 房。
**比賽併發**從未測過：50 房 × 2P 全流（6022→9100×2→playing→8499）同時推進——
①recordMatchResult **真實並發** INSERT（r124 busy_timeout 修復的實戰考題——SQLITE_BUSY
正是並發寫入撞鎖；歷史 bug 只在單場＋外部 reader 競爭下現形）②match_results
**cap 50 邊界**（保留最新 50——50 場恰滿）③跨房無滲漏（每 client 恰一枚 6301）④
matchState 機 50 份並行。寫前語義推演：6022 須 member ready（15301→否則 6047）。

Self-managed server (node: /tmp/r136.db PORT 52700; bun: /tmp/r137.db PORT 52704).
~120s（100 login＋廣播排空＋並發比賽）。

Phases:
  S1  100 login（50 host＋50 joiner）＋ lobby entry
  S2  50 create → roomKeys 1..50 嚴格遞增唯一
  S3  50 join（各自 key；收 4010 bundle）
  S4  50 × (member 15301 → host 6022) → 各收恰一枚 6301（跨房無滲漏）
  S5  100 × 9100 → 各收 PLAYING_BUNDLE 13 帧（50 份 matchState=playing 並行；r160 +9171/9177）
  S6  50 host 連續 8499（**無讀間隔＝並發 INSERT**）→ 100 client 各收 [8064]
  S7  DB：match_results rows==50（cap 恰滿）、room_ids==set(keys)、無半寫
  S8  fresh lobby 3003 → 50 房可見（比賽後房存活）
  S9  RSS info；SIGTERM exit 0

Run: python3 soak-match.py        # node 變體
     python3 soak-match.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-match.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-match bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52700 if RUNTIME == 'node' else 52704   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r136.db' if RUNTIME == 'node' else '/tmp/r137.db'
LOG = '/tmp/r136-match.log' if RUNTIME == 'node' else '/tmp/r137-match-bun.log'
ALIVE = 20000
PLAYING_BUNDLE = [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]
NROOM = 50
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def cert_for(name):
    c = bytearray(172)
    c[70:70 + len(name)] = name.encode()
    return bytes(c)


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

    def read_any(self, timeout=1.0, want=0):
        """want>0 → 收滿即早退（r133 教訓：滿窗不早退會吃掉後續時序）"""
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want <= 0 or len(got) < want):
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    self.eof = True
                    break
                self.buf += chunk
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


def ops(frames):
    return [x[0] for x in frames]


def read_until(c, pred, timeout=2.5, slice_t=0.3):
    """切片讀取至 pred(got) 或 deadline（noise-tolerant；r134 首跑教訓：
    broadcastRoomList 對全部 lobby client 廣播**全房列表**——k 房時每次
    create/join 是 k 枚 3002，want=1 早退會抓到舊房）"""
    deadline = time.time() + timeout
    got = []
    while time.time() < deadline:
        got += c.read_any(timeout=slice_t)
        if pred(got):
            break
    return got


def read_empty(c, slice_t=0.15):
    """讀到排空（r134 二跑教訓：host buffer 累積 Σj 舊廣播幀——want 上限截斷使
    recs[-1] 落在舊幀；讀到排空後 recs[-1]＝最新廣播末枚＝自己的新房）"""
    got = []
    while True:
        f = c.read_any(timeout=slice_t)
        if not f:
            break
        got += f
    return got


def login(name, enter_lobby=True):
    # r133 教訓（第三度）：entry 排水須 want-早退——滿窗 1s × 100 login = 100s
    c = Client(PORT)
    c.handshake()
    c.send(1031, cert_for(name))
    f = c.read_any(timeout=3, want=2)
    assert ops(f)[:2] == [1004, 1497] and f[0][1][0] == 0, \
        f'login {name}: {ops(f)}'
    if enter_lobby:
        c.send(3001)
        c.read_any(timeout=2.0, want=14)
    return c


def create(host, title):
    pc = bytearray(75)
    pc[8:8 + len(title)] = title.encode()
    pc[58:62] = (4).to_bytes(4, 'little')
    pc[62:66] = b'\xff' * 4
    pc[66:74] = b'\xff' * 8
    host.send(3005, bytes(pc))


def join(member, key):
    pj = bytearray(20)
    pj[8:12] = key.to_bytes(4, 'little', signed=True)
    pj[12:20] = b'\xff' * 8
    member.send(3007, bytes(pj))


def send_8499(c, name):
    rep = bytearray(43)
    rep[0:4] = (1).to_bytes(4, 'little')
    rep[8:12] = (3).to_bytes(4, 'little')
    rep[12:16] = (2).to_bytes(4, 'little')
    rep[16:16 + len(name)] = name.encode()
    rep[35:39] = (21).to_bytes(4, 'little')
    rep[39:43] = (14).to_bytes(4, 'little')
    c.send(8499, bytes(rep))




def free_wait(port, timeout=30):
    # r114 慣例（soak-config）：等 TCP 埠真正可 bind——前段客端 ephemeral 埠隨機撞上
    # 本 soak 埠且處於 60s TIME_WAIT 時，node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE
    # （r136 verify 實錄：frag:bun 數十連線之一撞 52660）。SO_REUSEADDR 探測。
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


def rss_kb(pid):
    try:
        for l in open(f'/proc/{pid}/status'):
            if l.startswith('VmRSS'):
                return int(l.split()[1])
    except OSError:
        pass
    return 0


def main():
    if os.path.exists(DB):
        os.remove(DB)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（file db）')
        rss0 = rss_kb(proc.pid)

        # ── S1: 100 logins ───────────────────────────────────────────────────
        t0 = time.time()
        hosts = []
        members = []
        for i in range(NROOM):
            hosts.append(login('mH%02d' % i))
            members.append(login('mJ%02d' % i, enter_lobby=False))
        # members 不進 lobby：廣播洪泛控制——broadcastRoomList 對每個 lobbyEntered
        # client 送「全房列表」（k 房＝k 枚 3002）；100 客端 × 50 異動 = 洪泛。
        # member 在自身 join 時才 ensureLobbyEntry。
        dt = time.time() - t0
        check(len(hosts) == NROOM and len(members) == NROOM,
              f'S1. login x100（{dt:.1f}s）')

        # ── S2: 50 creates ───────────────────────────────────────────────────
        keys = []
        for i, h in enumerate(hosts):
            create(h, 'm%02d' % i)
            # create #i → buffer＝Σ_{j<i} j 舊幀＋i+1 新幀 → 讀到排空 →
            # recs[-1]＝最新廣播末枚＝新房（want 截斷會落舊幀——二跑實錄）
            f = read_empty(h)
            recs = [x for x in f if x[0] == 3002]
            keys.append(struct.unpack_from('<I', recs[-1][1], 8)[0] if recs else 0)
        check(all(k > 0 for k in keys)
              and all(b > a for a, b in zip(keys, keys[1:])),
              f'S2. roomKeys 嚴格遞增唯一（{keys[0]}..{keys[-1]}）')

        # ── S3: 50 joins ─────────────────────────────────────────────────────
        n4010 = 0
        for h, m, k in zip(hosts, members, keys):
            join(m, k)
            f = read_empty(m)   # join bundle（4010 首幀）＋自身 join 的列表廣播
            if any(x[0] == 4010 for x in f):
                n4010 += 1
        check(n4010 == NROOM, f'S3. join x50 全收 4010（{n4010}/{NROOM}）')

        # ── S4: 50 × (ready → 6022) → 各恰一枚 6301 ───────────────────────────
        n6301 = 0
        for h, m in zip(hosts, members):
            m.send(15301)
            h.send(6022)
            f = read_until(h, lambda g: any(x[0] in (6301, 6047) for x in g),
                           timeout=2.0, slice_t=0.2)
            if any(x[0] == 6047 for x in f):   # ready 競爭 → 重 toggle（r96 慣例）
                m.send(15301)
                h.send(6022)
                f = read_until(h, lambda g: any(x[0] == 6301 for x in g),
                               timeout=2.0, slice_t=0.2)
            if not any(x[0] == 6301 for x in f):
                continue
            extra = read_until(h, lambda g: False, timeout=0.3, slice_t=0.3)
            n6301 += 1
            if sum(1 for x in f + extra if x[0] == 6301) > 1:
                check(False, f'S4. host 6301 滲漏（{sum(1 for x in f + extra if x[0] == 6301)} 枚）')
                break
        check(n6301 == NROOM,
              f'S4. 6022 x50 → 各 host 恰一枚 6301（{n6301}/{NROOM}；跨房無滲漏）')

        # ── S5: 100 × 9100 → playing ×50 ────────────────────────────────────
        def has_playing(fr):
            o = ops(fr)
            L = len(PLAYING_BUNDLE)
            return any(o[i:i + L] == PLAYING_BUNDLE for i in range(len(o) - L + 1))
        t1 = time.time()
        for h in hosts:
            h.send(9100)
        for m in members:
            m.send(9100)
        ok_play = 0
        for h, m in zip(hosts, members):
            fh = read_until(h, has_playing, timeout=3.0, slice_t=0.25)
            fm = read_until(m, has_playing, timeout=3.0, slice_t=0.25)
            if has_playing(fh) and has_playing(fm):
                ok_play += 1
        dt = time.time() - t1
        check(ok_play == NROOM,
              f'S5. playing bundle x50（noise 容忍子序列比對；{ok_play}/{NROOM}；{dt:.1f}s）')

        # ── S6: 50 host 連續 8499（並發 INSERT）→ 8064 ×100 ────────────────────
        t2 = time.time()
        for h in hosts:
            send_8499(h, 'mH')
        n8064 = 0
        for h, m in zip(hosts, members):
            fh = read_until(h, lambda g: any(x[0] == 8064 for x in g),
                            timeout=3.0, slice_t=0.25)
            fm = read_until(m, lambda g: any(x[0] == 8064 for x in g),
                            timeout=3.0, slice_t=0.25)
            if any(x[0] == 8064 for x in fh) and any(x[0] == 8064 for x in fm):
                n8064 += 1
        dt = time.time() - t2
        check(n8064 == NROOM,
              f'S6. 8499 x50 並發 → 8064 x{2 * NROOM} 全達（{n8064}/{NROOM} 對；'
              f'{dt:.1f}s——recordMatchResult 並發無失落）')

        # ── S7: DB 檢證 ──────────────────────────────────────────────────────
        rows, mx = db_q('SELECT COUNT(*), COALESCE(MAX(room_id),0) '
                        'FROM match_results')[0]
        ids = db_q('SELECT room_id FROM match_results')
        idset = {r[0] for r in ids}
        check(rows == NROOM and idset == set(keys),
              f'S7. match_results rows=={rows}（cap 50 恰滿）、room_ids 全唯一'
              f'==keys（{len(idset)} 枚；max={mx}）')

        # ── S8: fresh lobby 房列表 ───────────────────────────────────────────
        Z = login('mFinal')
        Z.send(3003)
        f = [x for x in Z.read_any(timeout=3.0, want=NROOM) if x[0] == 3002]
        kset = {struct.unpack_from('<I', x[1], 8)[0] for x in f if len(x[1]) >= 12}
        check(kset == set(keys),
              f'S8. 3003 房列表 ==50 房全可見（{len(kset)}；比賽後房存活）')
        Z.close()
        for c in hosts + members:
            c.close()
        time.sleep(0.5)
        print(f'info: RSS {rss0 / 1024:.1f} → {rss_kb(proc.pid) / 1024:.1f} MB'
              f'（100 conn＋50 並發比賽）')

        # ── S9: SIGTERM ──────────────────────────────────────────────────────
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'S9. SIGTERM → exit 0（got {rc}）')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print(f'SOAK MATCH DONE ({RUNTIME})' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
