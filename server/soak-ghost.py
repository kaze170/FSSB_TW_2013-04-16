#!/usr/bin/env python3
"""Ghost grace soak (r96): real-clock r81 ghost/rejoin flow against a
self-managed server with a SHORT grace (RECONNECT_GRACE_MS=3000) — no 60s
wait. Two scenarios in one run:
  A. rejoin within grace: member B disconnects mid-playing (match continues,
     host gets no 76) -> B2 re-login + 3001 -> restore bundle (17 frames) ->
     match finishable (8499 -> 8064)
  B. sweep after grace: member B2 disconnects again -> host receives the
     sweep leave broadcasts [76, 6017, 3002] within grace+margin -> match
     cancelled cleanly (6046), TCP main port still healthy
Run: python3 soak-ghost.py   (~20s; spawns its own server, PORT default 52420)
"""
import os, socket, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402

PORT = int(os.environ.get('PORT', '52420'))
GRACE_MS = int(os.environ.get('GHOST_GRACE_MS', '3000'))
PLAYING_BUNDLE = [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]   # r160 +dicts
RESTORE_BUNDLE = [4010, 6017, 6017, 6030, 6199, 6110] + PLAYING_BUNDLE
failures = 0

def check(cond, msg):
    global failures
    if not cond:
        print(f'FAIL: {msg}'); failures += 1
    else:
        print(f'ok: {msg}')

class Client:
    """main-channel client (e2e-live wire idiom, trimmed)."""
    def __init__(self, label, port=None):
        self.label = label
        self.sock = socket.create_connection(('127.0.0.1', port or PORT), timeout=3)
        self.buf = b''
        self.cli = None

    def handshake(self):
        self.sock.sendall(plain_wire(10))
        frames = self.read_frames(1, timeout=3)
        op, pl, ok = frames[0]
        assert op == 1497 and len(pl) == 16, f'{self.label}: no plain 1497 (got op={op})'
        skey, ckey = keys_from_handshake(pl)
        self.cli = Endpoint(skey, ckey, False)
        self.cli.enabled = True
        self.sock.sendall(plain_wire(12))

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def _pump(self):
        out = []
        while len(self.buf) >= 8:
            head = self.buf[:8]
            if self.cli is None or not self.cli.enabled:
                ln = int.from_bytes(head[6:8], 'little')
            else:
                w = self.cli.recv.w
                ln = ((head[2] | (head[4] << 8)) ^ w) & 0xFFFF
            if len(self.buf) < 8 + ln:
                break
            frame, self.buf = self.buf[:8 + ln], self.buf[8 + ln:]
            if self.cli is None:
                out.append((int.from_bytes(frame[4:6], 'little'), frame[8:], True))
            else:
                out.append(self.cli.decode(frame))
        return out

    def read_frames(self, want, timeout=1.0, drop_alive=True):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want == 0 or len(got) < want):
            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                self.buf += data
            except socket.timeout:
                continue
            for f in self._pump():
                if drop_alive and f[0] == 20000:
                    continue
                got.append(f)
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

def login(label, name):
    c = Client(label)
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    frames = c.read_frames(2, timeout=2)
    check([f[0] for f in frames] == [1004, 1497] and frames[0][1][0] == 0,
          f'{label}: login 1004(result=0) + 1497')
    return c

def ops(frames):
    return [f[0] for f in frames]

def wait_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False

def main():
    env = {**os.environ, 'PORT': str(PORT), 'RECONNECT_GRACE_MS': str(GRACE_MS)}
    log = open('/tmp/r96.log', 'wb')
    proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        # r180: spawn wait 15s→45s（r179b 實證——沙盒重置後冷 FS 首輪 >15s 未 bind 暫態；
        # 對齊 restart/fuzz/chaos 類 45s 檔）
        assert wait_port(PORT, timeout=45), 'server up'
        check(GRACE_MS < 5000, f'short grace {GRACE_MS}ms (env override)')

        # room setup: A creates (mode=4), B joins, ready, match start
        A = login('A', 'Alice')
        A.send(3001)
        A.read_frames(14, timeout=2)
        p = bytearray(75)
        p[58:62] = (4).to_bytes(4, 'little')
        p[62:66] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little')
        A.send(3005, bytes(p))
        f = A.read_frames(6, timeout=2)
        check(ops(f) == [4010, 6017, 6030, 6199, 6110, 3002], f'A 3005 create ops={ops(f)}')
        ROOM_KEY = struct.unpack_from('<I', f[5][1], 8)[0]
        B = login('B', 'Bob')
        B.send(3001)
        B.read_frames(14, timeout=2)
        pj = bytearray(20)
        pj[8:12] = ROOM_KEY.to_bytes(4, 'little')
        pj[12:20] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little') * 2
        B.send(3007, bytes(pj))
        fb = B.read_frames(7, timeout=2)
        check(ops(fb) == [4010, 6017, 6017, 6030, 6199, 6110, 3002], f'B 3007 join ops={ops(fb)}')
        A.read_frames(2, timeout=2)

        def start_match(ready_client):
            """ready toggle (if needed) + 6022 -> 6301 -> 9100 x2 -> playing."""
            ready_client.send(15301)
            A.read_frames(1, timeout=2); ready_client.read_frames(1, timeout=2)
            A.send(6022)
            fa = A.read_frames(1, timeout=2)
            if ops(fa) == [6047]:                       # not all ready (restore kept ready=0)
                ready_client.send(15301)
                A.read_frames(1, timeout=2); ready_client.read_frames(1, timeout=2)
                A.send(6022)
                fa = A.read_frames(1, timeout=2)
            check(ops(fa) == [6301], f'6022 -> 6301 (got {ops(fa)})')
            ready_client.read_frames(1, timeout=2)
            A.send(9100)
            check(A.read_frames(0, timeout=0.4) == [], 'no 8304 before all loaded')
            ready_client.send(9100)
            fa = A.read_frames(13, timeout=2)
            fb = ready_client.read_frames(13, timeout=2)
            check(ops(fa) == PLAYING_BUNDLE and ops(fb) == PLAYING_BUNDLE,
                  'playing bundle x2')

        # ── match 1: rejoin-within-grace scenario ────────────────────────────
        start_match(B)
        B.close()                                       # member ghost mid-playing
        time.sleep(0.5)
        check(ops(A.read_frames(0, timeout=0.4)) == [],
              'A.1 ghost disconnect: match continues (host gets no 76)')
        B2 = login('B2', 'Bob')                         # re-login within grace
        B2.send(3001)
        fb2 = B2.read_frames(len(RESTORE_BUNDLE), timeout=2)
        check(ops(fb2) == RESTORE_BUNDLE, f'A.2 rejoin restore bundle ops={ops(fb2)}')
        check(ops(A.read_frames(0, timeout=0.4)) == [],
              'A.3 rejoin silent for host (no 76/kind3)')
        rep = bytearray(43)
        rep[0:4] = (1).to_bytes(4, 'little')
        rep[8:12] = (3).to_bytes(4, 'little')
        rep[12:16] = (2).to_bytes(4, 'little')          # half=2 -> plain 8064
        rep[16:21] = b'Alice'
        rep[35:39] = (21).to_bytes(4, 'little')
        rep[39:43] = (14).to_bytes(4, 'little')
        A.send(8499, bytes(rep))
        fa = A.read_frames(1, timeout=2); fb2 = B2.read_frames(1, timeout=2)
        check(ops(fa) == [8064] and ops(fb2) == [8064], 'A.4 8499 -> 8064 (match finishable after rejoin)')

        # ── match 2: sweep-after-grace scenario ──────────────────────────────
        start_match(B2)
        B2.close()                                      # member ghost again
        time.sleep(0.5)
        check(ops(A.read_frames(0, timeout=0.4)) == [],
              'B.1 second ghost: match continues (host gets no 76)')
        print(f'   waiting {GRACE_MS / 1000 + 4:.0f}s for the ghost sweep...')
        time.sleep(GRACE_MS / 1000 + 4)
        swept = ops(A.read_frames(3, timeout=2))
        check(swept == [76, 6017, 3002], f'B.2 sweep leave broadcasts [76,6017,3002] (got {swept})')
        A.send(6046)                                    # cancel -> idle (clean end)
        A.read_frames(0, timeout=0.4)

        # ── host healthy ─────────────────────────────────────────────────────
        C = login('C', 'Carol')
        check(True, 'C.3 fresh login after sweep (host healthy)')
        C.send(3001)
        fc = C.read_frames(14, timeout=2)
        check(ops(fc) == [5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014,
                          6300, 6301, 6302, 6773, 6773, 6315, 3002],
              f"C.4 lobby entry intact (+3002: room persists) (got {ops(fc)})")
        A.close(); C.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait()

    print('GHOST SOAK PASS: rejoin-within-grace restore + sweep leave [76,6017,3002] + host healthy'
          if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)

if __name__ == '__main__':
    main()
