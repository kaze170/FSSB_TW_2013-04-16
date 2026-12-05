#!/usr/bin/env python3
"""P2P UDP live soak (r94): real-clock rate-limit + peer sweep against the
running server's P2P host (r83 p2p.ts). Datagram wire = [0xD1][§6 inner]
(no TCP codec needed). Run against a live server (npm start):
  python3 soak-p2p.py    (~35s: flood → window reset → 30s sweep → health)
Phases:
  1. register: 20005 [u32 peerVal] -> reply [u32 counter][u32 peerVal]
  2. flood:    400 datagrams burst -> replies bounded by p2pRateLimitPerSec(240)
               (excess dropped, peer NOT evicted)
  3. window:   after 1.2s idle a fresh 20005 is answered again (sliding window)
  4. sweep:    after >30s silence the peer is swept (r83); next datagram
               re-registers and is answered — host healthy throughout
  5. TCP:      main port still handshakes after the flood
"""
import os, socket, struct, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'reference'))
PORT = int(os.environ.get('PORT', '52200'))
P2P_PORT = int(os.environ.get('P2P_PORT', str(PORT + 1)))
RATE_LIMIT = 240                     # config.p2pRateLimitPerSec
SWEEP_MS = 30_000                    # config.p2pPeerTimeoutMs
failures = 0

def check(cond, msg):
    global failures
    if not cond:
        print(f'FAIL: {msg}'); failures += 1
    else:
        print(f'ok: {msg}')

def inner(op, payload=b''):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body

def dgram(payload):
    return b'\xD1' + payload

def try_reply(sock, deadline_s=0.6):
    """receive one datagram within the deadline; returns bytes or None."""
    end = time.time() + deadline_s
    while time.time() < end:
        sock.settimeout(max(0.05, end - time.time()))
        try:
            data, _ = sock.recvfrom(4096)
            if len(data) >= 6 and data[0] == 0xD1:
                return data
        except socket.timeout:
            break
        except OSError:
            break
    return None

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    addr = ('127.0.0.1', P2P_PORT)

    # 1. register
    sock.sendto(dgram(inner(20005, struct.pack('<I', 77))), addr)
    r = try_reply(sock)
    ok = False
    if r and len(r) >= 14:                          # [0xD1][cksum][op2][len2][8B payload]
        op = int.from_bytes(r[2:4], 'little')
        counter, peer = struct.unpack_from('<2I', r, 6)
        ok = op == 20005 and peer == 77 and counter < 50000
    check(ok, f'1. register 20005 -> reply [counter][peerVal=77] '
              f'(counter={struct.unpack_from("<I", r, 6)[0] if r and len(r) >= 14 else "-"})')

    # 2. flood 400 datagrams — replies bounded by the rate limit (240/s window)
    flood = dgram(inner(20005, struct.pack('<I', 78)))
    t0 = time.time()
    for _ in range(400):
        sock.sendto(flood, addr)
    sent_s = 400 / max(time.time() - t0, 1e-6)
    replies = 0
    end = time.time() + 1.2
    while time.time() < end:
        if try_reply(sock, deadline_s=max(0.05, end - time.time())):
            replies += 1
    check(replies <= RATE_LIMIT,
          f'2. flood 400@{sent_s:.0f}/s -> {replies} replies <= rate cap {RATE_LIMIT}/s '
          f'(excess dropped, peer kept)')
    check(replies >= 50, f'2. bulk of the burst still served ({replies} >= 50)')

    # 3. sliding window resets after 1.2s idle
    time.sleep(1.2)
    sock.sendto(dgram(inner(20005, struct.pack('<I', 79))), addr)
    r = try_reply(sock)
    ok = bool(r) and len(r) >= 6 and int.from_bytes(r[2:4], 'little') == 20005
    check(ok, '3. fresh 20005 after 1.2s idle -> answered (window reset, peer alive)')

    # 4. sweep: >30s silence removes the peer; next datagram re-registers
    print(f'   waiting {SWEEP_MS / 1000 + 1.5:.0f}s for the r83 peer sweep...')
    time.sleep(SWEEP_MS / 1000 + 1.5)
    sock.sendto(dgram(inner(20005, struct.pack('<I', 80))), addr)
    r = try_reply(sock)
    ok = bool(r) and len(r) >= 6 and int.from_bytes(r[2:4], 'little') == 20005
    check(ok, f'4. 20005 after {SWEEP_MS / 1000:.0f}s silence -> answered (swept + re-registered)')

    # 5. TCP main port healthy after the flood
    import socket as s2
    t = s2.create_connection(('127.0.0.1', PORT), timeout=3)
    t.sendall(b'\x00\x00\x00\x00' + (10).to_bytes(2, 'little') + b'\x00\x00')   # plain HELLO(10)
    t.settimeout(2)
    head = t.recv(8)
    check(len(head) == 8 and int.from_bytes(head[4:6], 'little') == 1497,
          '5. TCP main port handshake after flood (host healthy)')
    t.close()

    sock.close()
    print('P2P SOAK PASS: rate limit bounded, window reset, sweep + re-register, TCP healthy'
          if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)

if __name__ == '__main__':
    main()
