#!/usr/bin/env python3
"""r137 P2P/observer 邊界 soak — UDP datagram 閘/註冊語義＋observer 9004 buffer 軸。

soak-p2p-deep 釘 ALIVE/relay/rate/football/peer 逾時；e2e-live 釘 9004 上傳→落庫
happy-path。本 soak 考驗**邊界面**（auth 邊界模式姐妹篇）：
  P2P——malformed datagram 家族（0B/短載/0xD2 保留變體/garbage/壞 checksum）全忽略
  且**peer 不註冊**（innerDecompose 閘在 peers 註冊之前——壞 checksum 發送端永不入
  relay 名單）；r105 生存性（100 枚確定性壞 checksum 洪後 valid ALIVE 仍通）；6704
  **同席雙票不去重**（單 peer 兩票即達門檻 2 確認）。
  observer——9004 malformed 家族（<9B/壞 checksum）不落 buffer；**recordCap=1000
  shift 邊界**（1005 枚→buf 恆 1000、flush 1000 chunks）；雙 9000 幂等（9008 ×2、
  session 恆 1）；9002/9009/未知 op 無回應；**flush→DB 實路**（8304 roomKey=777 →
  match_results.room_id==777）。

Self-managed server (node: /tmp/r140.db PORT 52720; bun: /tmp/r141.db PORT 52724;
VERBOSE=1——多數斷言走 log forensics). ~17s。

Run: python3 soak-p2pobs.py        # node 變體
     python3 soak-p2pobs.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-p2pobs.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-p2pobs bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52720 if RUNTIME == 'node' else 52724   # server 另自綁 P2P +1／observer +2
P2P_PORT = PORT + 1
OBS_PORT = PORT + 2
DB = '/tmp/r140.db' if RUNTIME == 'node' else '/tmp/r141.db'
LOG = '/tmp/r140-p2pobs.log' if RUNTIME == 'node' else '/tmp/r141-p2pobs-bun.log'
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
    # r114 慣例＋r135 實錄：客端 ephemeral 埠隨機撞本 soak 埠後 60s TIME_WAIT，
    # node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE（retry 無法吸收）。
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


def dgram(op, payload=b''):
    return b'\xD1' + inner(op, payload)


def corrupt(dat):
    """翻轉 checksum 位元組（body 前的 u8）→ 確定性壞 checksum。"""
    return dat[:1] + bytes([dat[1] ^ 0xFF]) + dat[2:]


def udpsock():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    return s


def recv_all(sock, timeout):
    sock.settimeout(0.05)
    end = time.time() + timeout
    out = []
    while time.time() < end:
        try:
            data, _ = sock.recvfrom(65536)
        except socket.timeout:
            continue
        if len(data) >= 6 and data[0] == 0xD1:
            b = data[1:]
            op = int.from_bytes(b[1:3], 'little')
            ln = int.from_bytes(b[3:5], 'little')
            out.append((op, b[5:5 + ln]))
    return out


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


class Client:
    def __init__(self, port):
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

    def read_any(self, timeout=1.0):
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


def spawn():
    free_wait(PORT)
    free_wait(OBS_PORT)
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


def db_rows(sql):
    for _ in range(5):
        try:
            con = sqlite3.connect(f'file:{DB}?mode=ro', uri=True, timeout=3)
            r = con.execute(sql).fetchall()
            con.close()
            return r
        except sqlite3.Error:
            time.sleep(0.3)
    raise RuntimeError('db query failed')


def main():
    for p in (DB, LOG):
        if os.path.exists(p):
            os.remove(p)   # log 亦清——spawn 'ab' append，殘留會毒化 log forensics 斷言
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（P2P +1／observer +2；VERBOSE）')

        # ── P1. malformed datagram 家族（M 尚未註冊）────────────────────────
        M = udpsock()
        base = log_text()
        n_join0 = base.count('peer join')
        M.sendto(b'', ('127.0.0.1', P2P_PORT))                                  # 0B
        M.sendto(b'\xD1\x01\x02\x03\x04', ('127.0.0.1', P2P_PORT))             # 5B 短載
        M.sendto(b'\xD2' + inner(20005, b'\x07\x00\x00\x00'), ('127.0.0.1', P2P_PORT))  # 0xD2 保留變體
        M.sendto(bytes(range(64)), ('127.0.0.1', P2P_PORT))                     # garbage（首byte≠0xD1）
        M.sendto(corrupt(dgram(20005, b'\x07\x00\x00\x00')), ('127.0.0.1', P2P_PORT))   # 壞 checksum
        M.sendto(b'\xD1', ('127.0.0.1', P2P_PORT))                              # 僅 tag
        time.sleep(0.8)
        lg = log_text()
        check(lg.count('peer join') == n_join0 and lg.count('bad checksum') == 1
              and lg.count('datagram handler error') == 0,
              f'P1. malformed ×6 全忽略：peer join 不增（註冊閘在 checksum 後）＋bad checksum ×1'
              f'（join {lg.count("peer join") - n_join0}／badcs {lg.count("bad checksum")}）')

        # ── P2. 註冊閘：壞 checksum 發送端永不入 relay 名單 ─────────────────
        A = udpsock()
        B = udpsock()
        A.sendto(dgram(20005, b'\x01\x00\x00\x00'), ('127.0.0.1', P2P_PORT))
        r = recv_all(A, 1.5)
        check(len(r) == 1 and r[0][0] == 20005, f'P2a. A ALIVE → 20005 reply（{[x[0] for x in r]}）')
        check(wait_log('(total 1)'), 'P2a. log：peer join（total 1）')
        A.sendto(dgram(1242, b'\xaa\xbb\xcc\xdd'), ('127.0.0.1', P2P_PORT))
        B.sendto(dgram(20005, b'\x02\x00\x00\x00'), ('127.0.0.1', P2P_PORT))
        rb = recv_all(B, 1.5)
        check(len(rb) == 1 and rb[0][0] == 20005, 'P2b. B ALIVE → reply＋join（total 2）')
        A.sendto(dgram(1242, b'\xaa\xbb\xcc\xdd'), ('127.0.0.1', P2P_PORT))
        time.sleep(0.5)
        rb2 = recv_all(B, 0.8)
        rm = recv_all(M, 0.5)
        check([x[0] for x in rb2] == [1242] and rb2[0][1] == b'\xaa\xbb\xcc\xdd'
              and rm == [],
              f'P2c. relay 1242 → B 收（原樣）；M（壞 checksum 端）永不入名單（收 {len(rm)} 枚）')

        # ── P3. r105 生存性：100 枚確定性壞 checksum 洪 → server 健 ─────────
        for i in range(100):
            M.sendto(corrupt(dgram(20005, bytes([i % 256]) + b'\x00\x00\x00')),
                     ('127.0.0.1', P2P_PORT))
            if i % 25 == 0:
                time.sleep(0.02)
        time.sleep(0.6)
        M.sendto(dgram(20005, b'\x63\x00\x00\x00'), ('127.0.0.1', P2P_PORT))
        rm3 = recv_all(M, 1.5)
        lg3 = log_text()
        check(len(rm3) == 1 and rm3[0][0] == 20005
              and lg3.count('bad checksum') >= 101
              and lg3.count('datagram handler error') == 0
              and lg3.count('peer join') == n_join0 + 3,
              f'P3. 100 壞 checksum 洪 → process 存活、M ALIVE 重通'
              f'（reply {[x[0] for x in rm3]}；badcs {lg3.count("bad checksum")}）')

        # ── P4. 6704 同席雙票不去重 → 門檻 2 單席確認 ──────────────────────
        A.sendto(dgram(6704, b'\x01'), ('127.0.0.1', P2P_PORT))
        A.sendto(dgram(6704, b'\x01'), ('127.0.0.1', P2P_PORT))
        time.sleep(0.4)
        rb4 = recv_all(B, 0.8)
        lg4 = log_text()
        check([x[0] for x in rb4] == [6704, 6704]
              and 'goal confirmed (votes=2 >= 2)' in lg4,
              f'P4. 同席雙票：B 收 6704 ×2＋log 單席確認'
              f'（got {[x[0] for x in rb4]}）')

        # ── O1. observer 雙 9000 幂等 ─────────────────────────────────────
        O = Client(OBS_PORT)
        O.handshake()
        O.send(9000)
        f = [x for x in O.read_any(1.5) if x[0] != ALIVE]
        check([x[0] for x in f] == [9008], f'O1a. observer 9000 → 9008（{[x[0] for x in f]}）')
        O.send(9000)
        f2 = [x for x in O.read_any(1.5) if x[0] != ALIVE]
        lgo = log_text()
        check([x[0] for x in f2] == [9008]
              and lgo.count('9000 greeting — observer registered') == 2
              and lgo.count('(1 total)') == 2,
              f'O1b. 雙 9000：9008 重發、session 恆 1（registered ×{lgo.count("9000 greeting")}）')

        # ── O2. 9004 malformed 家族（不落 buffer）─────────────────────────
        base_mal = lgo.count('9004 malformed')
        O.send(9004, b'\x00\x00\x00\x00')                                        # 4B < 9
        O.send(9004, b'\x00' * 8)                                                # 8B < 9
        O.send(9004, bytes([0]) + (1000).to_bytes(4, 'little') + corrupt(inner(6140, b'\x00' * 8)))  # 壞 checksum
        O.send(9004, bytes([0]) + (1000).to_bytes(4, 'little') + b'\xff' * 14)   # garbage inner
        time.sleep(0.6)
        lg2 = log_text()
        check(lg2.count('9004 malformed') == base_mal + 4,
              f'O2. 9004 malformed ×4（短載/短載/壞 checksum/garbage）——'
              f'{lg2.count("9004 malformed")}（基線 {base_mal}）')

        # ── O3. 9002/9009/未知 op：log-only 無回應 ────────────────────────
        O.send(9002, b'\xde\xad\xbe\xef')
        O.send(9009)
        O.send(9010)
        f3 = [x for x in O.read_any(0.8) if x[0] != ALIVE]
        lg3o = log_text()
        check(f3 == [] and '9002 data block (4B)' in lg3o
              and '9009 keepalive/empty' in lg3o and 'opcode 9010 (0B) — no handler' in lg3o,
              f'O3. 9002/9009/9010 log-only、零回應幀（{[x[0] for x in f3]}）')

        # ── O4. recordCap=1000 shift 邊界 ─────────────────────────────────
        up0 = bytes([7]) + (900).to_bytes(4, 'little') + inner(8304, (777).to_bytes(4, 'little') + (7).to_bytes(4, 'little') + (2).to_bytes(4, 'little'))
        O.send(9004, up0)   # type=7、8304 內層 roomKey=777
        upfill = bytes([0]) + (1000).to_bytes(4, 'little') + inner(6140, bytes(20))
        for i in range(1004):
            O.send(9004, upfill)
        ok1000 = wait_log('[buf=1000]')
        lgo4 = log_text()
        check(ok1000 and lgo4.count('9004 upload') >= 1005
              and '9004 upload type=7' in lgo4,
              f'O4. 1005 枚上傳 → buf 恆 1000（cap shift）＋type=7 記錄'
              f'（upload log {lgo4.count("9004 upload")}）')
        # 洗掉 debug 冗詞：末枚 upload log 逐字驗 buf 上限
        tail = lgo4[lgo4.rfind('9004 upload'):]
        check('[buf=1000]' in tail and '[buf=1001]' not in tail and '[buf=1005]' not in tail,
              'O4b. 末枚 upload log ＝[buf=1000]（cap shift 後不再增）')

        # ── O5. close → flush → DB 實路（>cap：8304 被 shift 驅逐→room_id NULL）─
        rows0 = db_rows('SELECT COUNT(*) FROM match_results')[0][0]
        O.close()
        ok_flush = wait_log('replay flushed: 1000 chunks (roomKey=?)')
        time.sleep(0.5)
        rows1 = db_rows('SELECT COUNT(*) FROM match_results')[0][0]
        last1 = db_rows('SELECT room_id FROM match_results ORDER BY id DESC LIMIT 1')[0][0]
        check(ok_flush and rows1 == rows0 + 1 and last1 == 0,
              f'O5a. >cap 上傳：8304 首幀被 shift 驅逐→flush roomKey=? → DB room_id==0'
              f'（roomKey ?? 0 慣例；rows {rows0}→{rows1}）')

        # ── O5b. 對照組：≤cap 上傳（8304 存活）→ room_id==888 ──────────────
        O2c = Client(OBS_PORT)
        O2c.handshake()
        O2c.send(9000)
        [x for x in O2c.read_any(1.5) if x[0] != ALIVE]
        up888 = bytes([0]) + (500).to_bytes(4, 'little') + inner(8304, (888).to_bytes(4, 'little') + (3).to_bytes(4, 'little') + (2).to_bytes(4, 'little'))
        O2c.send(9004, up888)
        for i in range(4):
            O2c.send(9004, bytes([0]) + (600 + i).to_bytes(4, 'little') + inner(6140, bytes(12)))
        ok5 = wait_log('9004 upload type=0 time=603')
        rows2 = db_rows('SELECT COUNT(*) FROM match_results')[0][0]
        O2c.close()
        ok_flush2 = wait_log('replay flushed: 5 chunks (roomKey=888)')
        time.sleep(0.5)
        rows3 = db_rows('SELECT COUNT(*) FROM match_results')[0][0]
        last3 = db_rows('SELECT room_id FROM match_results ORDER BY id DESC LIMIT 1')[0][0]
        check(ok5 and ok_flush2 and rows3 == rows2 + 1 and last3 == 888,
              f'O5b. ≤cap 對照：8304 存活→flush roomKey=888 → DB room_id==888'
              f'（rows {rows2}→{rows3}）')

        # ── T. SIGTERM ───────────────────────────────────────────────────
        A.close(); B.close(); M.close()
        rss = -1.0
        try:
            with open(f'/proc/{proc.pid}/status') as fh:
                for line in fh:
                    if line.startswith('VmRSS:'):
                        rss = int(line.split()[1]) / 1024
        except OSError:
            pass
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'T. SIGTERM → exit 0（got {rc}；RSS {rss:.1f} MB）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-p2pobs {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
