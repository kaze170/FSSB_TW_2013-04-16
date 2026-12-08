#!/usr/bin/env python3
"""r133 ghost-churn soak — grace 窗內多次斷線重連交錯（ghost 狀態機軸）。

r96 soak-ghost 覆蓋單次斷線→rejoin（restore→完賽）與單次逾時→sweep 清場；本 soak
考驗**反覆交錯**：grace 窗內 churn ×3、雙 ghost 同窗交錯重連、playing 中第三人 join
被拒、逾時 sweep 後同名 fresh login＝正常入場（非 restore）。ghostTimers/ghosts Map
的計時器清理（rejoin clearTimeout vs sweep 逾時競爭）只有 churn 才能現形。

Self-managed server (node: /tmp/r134.db PORT 52690; bun: /tmp/r135.db PORT 52694;
RECONNECT_GRACE_MS=3000). ~40s。

Phases:
  Setup  H create + B join + start_match → playing（bundle ×2；6047 重試慣例）
  A  churn ×3 within grace：B.close()→0.5s→同名 relogin→3001 → RESTORE_BUNDLE ×3；
     每次斷線後 H 靜默（無 76＝比賽繼續）；第 3 次後 8499 → 8064 ×2（完賽＝狀態無損）
  B  雙 ghost 交錯：新比賽 → H、B 同時 close（雙 ghost）→ B 先 rejoin（restore）→
     H 再 rejoin（restore）→ H 8499 → 8064 ×2（雙席位全恢復、比賽可完）
  C  playing 中第三人 join 被拒：C 3007 → 無 4010（matchState playing → joinRoom
     null 靜默——soak-room E2 只釘了 idle 滿員面）；C 6330 chat 5002 回聲（健康）
  D  grace 逾時 sweep：新比賽 → B.close() → wait grace+0.6 → H 收 [76, 6017, ...]
     （強制結束＋離場廣播）→ B 同名 fresh login + 3001 → **正常 entry（無 4010）＝
     ghost 已清、非 restore**；房存活（3003 keys=={ROOM_KEY}）
  E  fresh login＋SIGTERM exit 0

Run: python3 soak-ghostchurn.py        # node 變體
     python3 soak-ghostchurn.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-ghostchurn.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-ghostchurn bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52690 if RUNTIME == 'node' else 52694   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r134.db' if RUNTIME == 'node' else '/tmp/r135.db'
LOG = '/tmp/r134-ghostchurn.log' if RUNTIME == 'node' else '/tmp/r135-ghostchurn-bun.log'
GRACE_MS = 3000
ALIVE = 20000
PLAYING_BUNDLE = [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]
RESTORE_BUNDLE = [4010, 6017, 6017, 6030, 6199, 6110] + PLAYING_BUNDLE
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

    def read_any(self, timeout=1.0, drop_alive=True):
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
                if drop_alive and f[0] == ALIVE:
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


def login(name):
    # r133 修：須 want-早退——滿窗 read_any(3s) 會吃掉整個 grace 窗
    # （首跑實錄：relogin 3.6s > grace 3s → sweep 先跑 → restore 撲空）
    c = Client(PORT)
    c.handshake()
    c.send(1031, cert_for(name))
    deadline = time.time() + 3
    f = []
    while time.time() < deadline:
        f += [x for x in c.read_any(timeout=0.1) if x[0] != ALIVE]
        if ops(f)[:2] == [1004, 1497]:
            break
    assert ops(f)[:2] == [1004, 1497] and f[0][1][0] == 0, \
        f'login {name}: {ops(f)}'
    return c


def start_match(host, member):
    """15301 ready → 6022 → 6301 → 9100 ×2 → playing（6047 重試慣例 r96）"""
    member.send(15301)
    host.read_any(timeout=1.0)
    member.read_any(timeout=1.0)
    host.send(6022)
    fa = [x for x in host.read_any(timeout=1.5) if x[0] != ALIVE]
    if ops(fa) == [6047]:   # restore 後 ready 歸零 → 再 toggle
        member.send(15301)
        host.read_any(timeout=1.0)
        member.read_any(timeout=1.0)
        host.send(6022)
        fa = [x for x in host.read_any(timeout=1.5) if x[0] != ALIVE]
    assert ops(fa) == [6301], f'6022 -> {ops(fa)}'
    member.read_any(timeout=1.0)
    host.send(9100)
    host.read_any(timeout=0.4)
    member.send(9100)
    fh = [x for x in host.read_any(timeout=2) if x[0] != ALIVE]
    fm = [x for x in member.read_any(timeout=2) if x[0] != ALIVE]
    assert ops(fh) == PLAYING_BUNDLE and ops(fm) == PLAYING_BUNDLE, \
        f'playing: {ops(fh)[:6]}.../{ops(fm)[:6]}...'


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
        env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB,
             'RECONNECT_GRACE_MS': str(GRACE_MS), 'VERBOSE': '1'},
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
    if os.path.exists(DB):
        os.remove(DB)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（file db；grace 3000ms）')

        # ── Setup ────────────────────────────────────────────────────────────
        H = login('Alice')
        H.send(3001)
        H.read_any(timeout=1.5)
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff' * 4
        pc[66:74] = b'\xff' * 8
        H.send(3005, bytes(pc))
        f = [x for x in H.read_any(timeout=1.5) if x[0] != ALIVE]
        ROOM_KEY = None
        for x in f:
            if x[0] == 3002:
                ROOM_KEY = struct.unpack_from('<I', x[1], 8)[0]
        check(ROOM_KEY is not None, f'S1. H create（key={ROOM_KEY}）')
        B = login('Bob')
        B.send(3001)
        B.read_any(timeout=1.5)
        pj = bytearray(20)
        pj[8:12] = ROOM_KEY.to_bytes(4, 'little', signed=True)
        pj[12:20] = b'\xff' * 8
        B.send(3007, bytes(pj))
        B.read_any(timeout=1.5)
        H.read_any(timeout=0.8)
        start_match(H, B)
        check(True, 'S2. playing（bundle ×2）')

        # ── A. churn ×3 within grace ────────────────────────────────────────
        n_restore = 0
        for i in range(3):
            B.close()
            time.sleep(0.5)
            silence = ops(H.read_any(timeout=0.4))
            if silence:
                break
            Bc = login('Bob')
            Bc.send(3001)
            fb = [x for x in Bc.read_any(timeout=2) if x[0] != ALIVE]
            B = Bc   # 失敗路徑也重綁（舊 client 已關——Bad FD 防護）
            if ops(fb) != RESTORE_BUNDLE:
                check(False, f'A. churn#{i} restore（got {ops(fb)[:8]}...）')
                break
            n_restore += 1
            silence2 = ops(H.read_any(timeout=0.4))
            if silence2:
                break
        check(n_restore == 3 and proc.poll() is None,
              f'A. churn x3 grace 內全 restore（{n_restore}/3）＋H 全程靜默（無 76）')
        send_8499(H, 'Alice')
        fh = [x for x in H.read_any(timeout=2) if x[0] != ALIVE]
        fb = [x for x in B.read_any(timeout=2) if x[0] != ALIVE]
        check(ops(fh) == [8064] and ops(fb) == [8064],
              f'A2. churn x3 後完賽 8499 → 8064 x2（狀態無損）')

        # ── B. 雙 ghost 交錯 ─────────────────────────────────────────────────
        start_match(H, B)
        H.close()
        B.close()
        time.sleep(0.5)
        B2 = login('Bob')
        B2.send(3001)
        fb = [x for x in B2.read_any(timeout=2) if x[0] != ALIVE]
        check(ops(fb) == RESTORE_BUNDLE and not B2.eof,
              f'B1. 雙 ghost：B 先 rejoin → restore（{ops(fb)[:6]}...）')
        H2 = login('Alice')
        H2.send(3001)
        fh = [x for x in H2.read_any(timeout=2) if x[0] != ALIVE]
        check(ops(fh) == RESTORE_BUNDLE and not H2.eof,
              f'B2. H 再 rejoin → restore（{ops(fh)[:6]}...）')
        send_8499(H2, 'Alice')
        fh = [x for x in H2.read_any(timeout=2) if x[0] != ALIVE]
        fb = [x for x in B2.read_any(timeout=2) if x[0] != ALIVE]
        check(ops(fh) == [8064] and ops(fb) == [8064],
              f'B3. 雙 ghost 後完賽 8064 x2（雙席位恢復）')

        # ── C. playing 中第三人 join 被拒 ────────────────────────────────────
        start_match(H2, B2)
        C3 = login('gchurnC')
        C3.send(3001)
        C3.read_any(timeout=1.2)
        C3.send(3007, bytes(pj))
        fc = [x for x in C3.read_any(timeout=1.2) if x[0] != ALIVE]
        check(4010 not in ops(fc) and proc.poll() is None,
              f'C1. playing 中第三人 join → 無 4010（matchState 閘；got {ops(fc)[:6]}）')
        C3.send(6330, bytes([0]) + b'gC' + b'\x00' * 13)
        fc = C3.read_any(timeout=1.2)
        check(any(x[0] == 5002 for x in fc),
              f'C2. C lobby chat → 5002 回聲（被拒後健康；ops={ops(fc)[:6]}）')

        # ── D. grace 逾時 sweep ＋ 同名 fresh login＝正常入場 ──────────────────
        B2.close()
        time.sleep(GRACE_MS / 1000 + 0.6)
        fh = [x for x in H2.read_any(timeout=1.5) if x[0] != ALIVE]
        check(ops(fh)[:2] == [76, 6017],
              f'D1. sweep → H 收強制結束＋離場廣播（{ops(fh)[:6]}）')
        B5 = login('Bob')
        B5.send(3001)
        fb = [x for x in B5.read_any(timeout=1.5) if x[0] != ALIVE]
        check(4010 not in ops(fb) and len(fb) >= 10,
              f'D2. sweep 後同名 fresh login → 正常 entry 非 restore'
              f'（{ops(fb)[:6]}...；ghost 已清）')
        B5.send(3003)
        fb = [x for x in B5.read_any(timeout=1.0) if x[0] == 3002]
        keys = {struct.unpack_from('<I', x[1], 8)[0] for x in fb if len(x[1]) >= 12}
        check(keys == {ROOM_KEY},
              f'D3. 房存活（keys={keys}；H chief 留房）')
        B5.close()
        C3.close()
        B2.close()
        H2.close()
        time.sleep(0.5)

        # ── E. 終態 ──────────────────────────────────────────────────────────
        Z = login('gchurnZ')
        Z.send(3001)
        fz = [x for x in Z.read_any(timeout=1.5) if x[0] != ALIVE]
        check(len(fz) >= 10, f'E1. fresh login＋entry（{len(fz)} 帧）')
        Z.close()
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'E2. SIGTERM → exit 0（got {rc}）')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print(f'SOAK GHOSTCHURN DONE ({RUNTIME})' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
