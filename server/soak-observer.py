#!/usr/bin/env python3
"""Observer flood soak (r95): 9004 upload flood -> recordCap shift -> close
flush -> match_results, verified against the file DB (self-managed server,
e2e-replay pattern) and fsre2pcap.parse_fsre; concurrent observers + host
health after the flood.
Run: python3 soak-observer.py   (~15s; spawns its own server, PORT default 52410)
Coverage:
  1. two concurrent observers register (9000 -> 9008)
  2. O1 uploads 1200 x 9004 chunks (8304 marker every 300, 2B 8064 markers,
     v2 times i*10ms) — per-session buffer cap 1000 shifts the oldest 200
  3. close -> flush: DB row room_id=1234 (mid-buffer 8304), FSRE count==1000,
     frames[0] = original chunk 200 (time 2000), frames[100] = 8304,
     frames[999].time = 11990 — buffer shift semantics measured live
  4. O3 registers after the flood (host healthy); O2 closes with an EMPTY
     buffer -> no flush (row count unchanged); TCP main port handshakes
"""
import os, socket, sqlite3, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fsre2pcap import parse_fsre

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402

PORT = int(os.environ.get('PORT', '52410'))
DB = os.environ.get('OBS_SOAK_DB', '/tmp/r95.db')
CAP = 1000                                # config.recordCap
failures = 0

def check(cond, msg):
    global failures
    if not cond:
        print(f'FAIL: {msg}'); failures += 1
    else:
        print(f'ok: {msg}')

def inner(op, payload):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body

class ObsClient:
    """observer-channel client (same handshake as the main channel, §4/§11)."""
    def __init__(self, label):
        self.label = label
        self.sock = socket.create_connection(('127.0.0.1', PORT + 2), timeout=3)
        self.buf = b''
        self.cli = None

    def handshake(self):
        self.sock.sendall(plain_wire(10))
        self.sock.settimeout(3)
        while len(self.buf) < 8 + 16:
            self.buf += self.sock.recv(4096)
        op = int.from_bytes(self.buf[4:6], 'little')
        assert op == 1497, f'{self.label}: no plain 1497 (got {op})'
        skey, ckey = keys_from_handshake(self.buf[8:24])
        self.buf = b''
        self.cli = Endpoint(skey, ckey, False)
        self.cli.enabled = True
        self.sock.sendall(plain_wire(12))

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def read_9008(self):
        end = time.time() + 2
        while time.time() < end:
            self.sock.settimeout(0.2)
            try:
                self.buf += self.sock.recv(4096)
            except socket.timeout:
                continue
            while len(self.buf) >= 8:
                w = self.cli.recv.w
                ln = ((self.buf[2] | (self.buf[4] << 8)) ^ w) & 0xFFFF
                if len(self.buf) < 8 + ln:
                    break
                frame, self.buf = self.buf[:8 + ln], self.buf[8 + ln:]
                op, pl, ok = self.cli.decode(frame)
                if op == 9008:
                    return True
        return False

    def close(self):
        self.sock.close()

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
    if os.path.exists(DB):
        os.remove(DB)
    env = {**os.environ, 'PORT': str(PORT), 'DB_PATH': DB}
    log = open('/tmp/r95.log', 'wb')
    proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        # r181: spawn wait 15s→45s（r179b 冷啟暫態教訓推廣——wait_port 早返回＝常態零成本）
        assert wait_port(PORT, timeout=45) and wait_port(PORT + 2, timeout=45), 'server up'

        # 1. two concurrent observers
        O1 = ObsClient('O1'); O1.handshake(); O1.send(9000)
        O2 = ObsClient('O2'); O2.handshake(); O2.send(9000)
        check(O1.read_9008() and O2.read_9008(), '1. two concurrent observers registered (9008 x2)')

        # 2. flood: 1200 chunks — cap shifts the oldest 200
        t0 = time.time()
        for i in range(1200):
            if i % 300 == 0:
                payload = inner(8304, struct.pack('<3I', 1234, 1, 1))
            else:
                payload = inner(8064, struct.pack('<H', i & 0xFFFF))
            up = bytes([0]) + (i * 10).to_bytes(4, 'little') + payload
            O1.send(9004, up)
        dt = time.time() - t0
        check(dt < 10, f'2. 1200 chunks uploaded in {dt:.2f}s')

        # 3. close -> flush -> DB row (roomKey from the mid-buffer 8304)
        time.sleep(0.3)
        O1.close()
        time.sleep(0.8)
        con = sqlite3.connect(DB)
        rows = con.execute('SELECT room_id, replay_blob FROM match_results').fetchall()
        con.close()
        check(len(rows) == 1, f'3. exactly one flush row (got {len(rows)})')
        room_id, blob = rows[0]
        check(room_id == 1234, f'3. room_id=1234 from mid-buffer 8304 (got {room_id})')
        ver, frames = parse_fsre(bytes(blob))
        check(len(frames) == CAP, f'3. FSRE count == cap 1000 (got {len(frames)})')
        check(frames[0]['op'] == 8064 and frames[0]['time'] == 2000,
              f'3. shift: frames[0] = original chunk 200 (op={frames[0]["op"]} time={frames[0]["time"]})')
        check(frames[100]['op'] == 8304, f'3. retained 8304 at index 100 (got {frames[100]["op"]})')
        check(frames[999]['time'] == 11990, f'3. frames[999].time=11990 (got {frames[999]["time"]})')

        # 4. host healthy after the flood; empty-buffer close = no flush
        O3 = ObsClient('O3'); O3.handshake(); O3.send(9000)
        check(O3.read_9008(), '4. O3 registers after the flood (host healthy)')
        O2.close()
        time.sleep(0.5)
        con = sqlite3.connect(DB)
        n = con.execute('SELECT COUNT(*) FROM match_results').fetchone()[0]
        con.close()
        check(n == 1, f'4. empty-buffer close -> no flush (rows={n})')
        t = socket.create_connection(('127.0.0.1', PORT), timeout=3)
        t.sendall(b'\x00\x00\x00\x00' + (10).to_bytes(2, 'little') + b'\x00\x00')
        t.settimeout(2)
        head = t.recv(8)
        check(len(head) >= 6 and int.from_bytes(head[4:6], 'little') == 1497,
              '4. TCP main port handshake after flood')
        t.close()
        O3.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('OBSERVER SOAK PASS: flood capped at 1000, flush verified via DB, host healthy'
          if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)

if __name__ == '__main__':
    main()
