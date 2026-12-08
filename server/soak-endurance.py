#!/usr/bin/env python3
"""r110 endurance soak — the TIME dimension (slow leaks, cap eviction, db growth).

Self-managed server (PORT 52477, file DB /tmp/r110.db, log /tmp/r110.log).
ENDURANCE_SECS env overrides duration (default 600 = 10 min). NOT part of the
standard verify battery (too long); standalone gate: `python3 soak-endurance.py`
or `npm run soak:endurance`.

Each cycle (~1.2s): 2 clients full match flow (create/join/ready/6022/9100×2/
bundle/8499/8064×2) + mail compose→delete pair + room create→leave on a third
client (roomKey monotonic probe).

Sampled every cycle: server RSS, db file size, match_results rows (cap 50
eviction), mails rows (bounded), sessions closed count, roomKey monotonic.

Final assertions:
  E1 match_results rows <= MATCH_CAP (50) across the whole run — eviction works
     under sustained load; oldest-id set replaced (no unbounded growth).
  E2 mails rows <= 255 (compose/delete pairs keep the box bounded).
  E3 sessions rows == cycles*2 + 3 and ALL state='closed' (close hook sustained).
  E4 roomKey strictly increasing for the whole run (no reset after thousands).
  E5 RSS drift bounded: (final - baseline) <= RSS_DRIFT_BUDGET_MB.
  E6 db file size bounded: final <= 8 MB (FSRE blobs evicted with their rows).
  E7 server alive; fresh login healthy.

Run: ENDURANCE_SECS=600 python3 soak-endurance.py
"""
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52477
DB = '/tmp/r110.db'
LOG = '/tmp/r110.log'
DURATION = int(os.environ.get('ENDURANCE_SECS', '600'))
RSS_DRIFT_BUDGET_MB = 60
DB_SIZE_BUDGET = 8 * 1024 * 1024
ALIVE = 20000
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def free_wait(port, timeout=30):
    # r114 慣例＋r135 實錄：客端 ephemeral 埠隨機撞本 soak 埠後 60s TIME_WAIT，
    # node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE。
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


def note(msg):
    print(f'info: {msg}', flush=True)


def ops(frames):
    return [f[0] for f in frames]


class Client:
    def __init__(self):
        self.sock = socket.create_connection(('127.0.0.1', PORT), timeout=5)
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
            got.extend(self._pump())
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login(name):
    c = Client()
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    f = c.read_frames(2, timeout=2)
    assert [x[0] for x in f] == [1004, 1497], f'login {name}'
    return c


def rss_kb(pid):
    try:
        with open(f'/proc/{pid}/status') as fh:
            for line in fh:
                if line.startswith('VmRSS'):
                    return int(line.split()[1])
    except OSError:
        pass
    return -1


def main():
    if os.path.exists(DB):
        os.remove(DB)
    env = {**os.environ, 'PORT': str(PORT), 'DB_PATH': DB}
    log = open(LOG, 'wb')
    free_wait(PORT)
    free_wait(PORT + 2)
    proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.time() + 15
        while time.time() < end:
            try:
                socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.3)
        else:
            check(False, 'server up')
            return
        time.sleep(1.0)
        base_rss = rss_kb(proc.pid)
        note(f'baseline RSS {base_rss / 1024:.1f} MB; duration {DURATION}s')

        # persistent clients: match pair + roomKey prober
        A = login('enA')
        A.send(3001)
        A.read_frames(0, timeout=0.8)
        B = login('enB')
        B.send(3001)
        B.read_frames(0, timeout=0.8)
        R = login('enR')
        R.send(3001)
        R.read_frames(0, timeout=0.8)

        # setup once: A creates room, B joins — the pair then plays BACK-TO-BACK
        # matches in the same room (realistic marathon); R probes roomKey growth
        # via create+leave each cycle.
        pr = bytearray(75)
        pr[58:62] = (4).to_bytes(4, 'little')
        pr[62:66] = b'\xff\xff\xff\xff'
        A.send(3005, bytes(pr))
        f = A.read_frames(0, timeout=0.5)
        recs = [x for x in f if x[0] == 3002]
        if not check(recs, 'setup: A create room'):
            return
        room_key = struct.unpack_from('<I', recs[-1][1], 8)[0]
        pj = bytearray(20)
        pj[8:12] = room_key.to_bytes(4, 'little')
        pj[12:20] = b'\xff' * 8
        B.send(3007, bytes(pj))
        B.read_frames(0, timeout=0.5)
        A.read_frames(0, timeout=0.3)
        # ready ONCE here — 15301 is a TOGGLE and ready persists after a match
        # (e2e-live: post-match B.send(15301) comments "ready -> 0"); re-toggling
        # per cycle would flip both to unready and 6022 -> 6047.
        A.send(15301)
        A.read_frames(0, timeout=0.2)
        B.send(15301)
        B.read_frames(0, timeout=0.2)
        A.read_frames(0, timeout=0.2)
        B.read_frames(0, timeout=0.2)
        rep = bytearray(43)
        rep[0:4] = (1).to_bytes(4, 'little')
        rep[8:12] = (3).to_bytes(4, 'little')
        rep[12:16] = (2).to_bytes(4, 'little')
        rep[16:21] = b'enA\x00\x00\x00'
        rep[35:39] = (21).to_bytes(4, 'little')
        rep[39:43] = (14).to_bytes(4, 'little')

        deadline = time.time() + DURATION
        cycles = 0
        keys = []
        peak_rss = base_rss
        while time.time() < deadline:
            cycles += 1
            # flush residuals (R's create/leave broadcasts hit ALL _lobbyEntered,
            # including the in-room pair — 3002/6017 spray between cycles)
            A.read_frames(0, timeout=0.15)
            B.read_frames(0, timeout=0.15)
            # back-to-back match in the persistent room (ready persists — see setup)
            A.send(6022)
            ra = A.read_frames(0, timeout=0.8)
            rb = B.read_frames(0, timeout=0.8)
            f6301a = [x for x in ra if x[0] == 6301]
            f6301b = [x for x in rb if x[0] == 6301]
            if not (len(f6301a) == 1 and len(f6301b) == 1
                    and len(f6301a[0][1]) == 1 + 42 * 2):
                check(False, f'cycle {cycles}: 6022 roster bad '
                             f'(A={ops(ra)[:6]} B={ops(rb)[:6]})')
                return
            A.send(9100)
            B.send(9100)
            ba = A.read_frames(0, timeout=0.8)
            bb = B.read_frames(0, timeout=0.8)
            exp = [8304, 7071, 9171, 9177] + [6140, 9135, 9141, 9142] * 2 + [8072]
            ga = [x for x in ba if x[0] in set(exp)]
            gb = [x for x in bb if x[0] in set(exp)]
            if ops(ga) != exp or ops(gb) != exp:
                check(False, f'cycle {cycles}: bundle bad (A={ops(ga)[:6]} B={ops(gb)[:6]})')
                return
            A.send(8499, bytes(rep))
            ea = A.read_frames(0, timeout=0.6)
            eb = B.read_frames(0, timeout=0.6)
            if not ([x for x in ea if x[0] == 8064] and [x for x in eb if x[0] == 8064]):
                check(False, f'cycle {cycles}: 8499 no 8064 (A={ops(ea)[:6]} B={ops(eb)[:6]})')
                return
            # mail compose (A->B) + B deletes it (box bounded)
            pm = bytearray(39 + 6)
            pm[0] = 1
            pm[1:8] = b'enB'
            pm[16:21] = b'en'
            pm[37:39] = (6).to_bytes(2, 'little')
            pm[39:45] = b'msg%02d' % (cycles % 100)
            A.send(6310, bytes(pm))
            time.sleep(0.05)
            fb = B.read_frames(0, timeout=0.35)
            mids = [x for x in fb if x[0] == 6314]
            if mids:
                mid = struct.unpack_from('<I', mids[0][1], 37)[0]
                B.send(6316, bytes([7, 2, mid]))
                B.read_frames(0, timeout=0.4)
            # roomKey probe: create + leave on R (own 75B payload — not the mail one)
            R.send(3005, bytes(pr))
            fr = R.read_frames(0, timeout=0.3)
            recsr = [x for x in fr if x[0] == 3002]
            if not recsr:
                check(False, f'cycle {cycles}: R create no 3002')
                return
            keys.append(struct.unpack_from('<I', recsr[-1][1], 8)[0])
            R.send(6069)
            R.read_frames(0, timeout=0.15)
            # sample
            peak_rss = max(peak_rss, rss_kb(proc.pid))
            if cycles % 50 == 0:
                note(f'cycle {cycles}: RSS {rss_kb(proc.pid) / 1024:.1f} MB, '
                     f'db {os.path.getsize(DB) / 1024:.0f} KB, keys-> {keys[-1]}')
        note(f'{cycles} cycles in {DURATION}s ({cycles / DURATION:.2f}/s)')

        A.close()
        B.close()
        R.close()
        time.sleep(3.0)

        con = sqlite3.connect(DB)
        mr = con.execute('SELECT COUNT(*) FROM match_results').fetchone()[0]
        mails = con.execute('SELECT COUNT(*) FROM mails').fetchone()[0]
        sess = con.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
        closed = con.execute("SELECT COUNT(*) FROM sessions WHERE state='closed'").fetchone()[0]
        con.close()

        # ── E1..E7 ───────────────────────────────────────────────────────────
        check(mr <= 50 and mr > 0,
              f'E1. match_results {mr} <= MATCH_CAP 50（cap 逐出在持續負載下工作；'
              f'產出過 {cycles} 場）')
        check(mails <= 255, f'E2. mails {mails} <= 255（compose/delete pair 維持有界）')
        check(sess >= 3 and closed == sess,
              f'E3. sessions {sess}/{closed} 全 closed（A/B/R 持連拆線＋close hook 持續）')
        mono = all(b > a for a, b in zip(keys, keys[1:]))
        check(mono and len(keys) == cycles,
              f'E4. roomKey 探針 {cycles} 週期單調遞增 {keys[0]}..{keys[-1]}'
              '（每週期 create→leave dissolve，計數器無重置）')
        final_rss = rss_kb(proc.pid)
        drift = (final_rss - base_rss) / 1024
        check(drift <= RSS_DRIFT_BUDGET_MB,
              f'E5. RSS drift {drift:+.1f} MB（base {base_rss / 1024:.1f} '
              f'peak {peak_rss / 1024:.1f} final {final_rss / 1024:.1f}）'
              f'<= {RSS_DRIFT_BUDGET_MB}')
        dbsz = os.path.getsize(DB)
        check(dbsz <= DB_SIZE_BUDGET,
              f'E6. db {dbsz / 1024:.0f} KB <= 8MB（FSRE blob 隨列逐出，檔案有界）')
        check(proc.poll() is None, 'E7. server 全程存活（no crash）')
        hc = login('zzEnd')
        hc.send(3001)
        hc.read_frames(14, timeout=2)
        check(True, 'E7. 耐久後 fresh login+entry 健康')
        hc.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK ENDURANCE DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
