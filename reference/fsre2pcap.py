#!/usr/bin/env python3
"""fsre2pcap.py — FSRE replay blob → synthetic capture (r90).

Converts a match_results.replay_blob (FSRE container v1/v2) into a
self-contained pcap holding a full TCP session (plain handshake 10/1497(16B)/12
+ the frames as the S→C encrypted stream), so fsdissect.py can dissect it
end-to-end — a closed-loop proof that the stored replay and a wire capture are
equivalent (same codec, same frames). FSRE v2 per-frame times become the pcap
timestamps (original pacing preserved); v1 blobs get a uniform 20ms cadence.

Usage:
  python3 reference/fsre2pcap.py replay.fsre -o replay.pcap            # raw blob file
  python3 reference/fsre2pcap.py --db server/freestyle.db --row 3 -o r.pcap
  (then) python3 reference/fsdissect.py replay.pcap                    # S→C frames = blob frames
"""
import argparse, os, random, socket, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fscodec_reference import Endpoint, make_handshake_payload, plain_wire  # noqa: E402

FSRE_MAGIC = 0x45525346                        # 'FSRE' LE (r64/r88)

def parse_fsre(blob):
    """store.parseFsre mirror: version dispatch → [{op, payload, time}]."""
    if len(blob) < 12:
        raise SystemExit('FSRE blob too short')
    dv = memoryview(blob)
    magic, ver, count = struct.unpack_from('<3I', blob)
    if magic != FSRE_MAGIC:
        raise SystemExit(f'bad FSRE magic {magic:#x}')
    if ver not in (1, 2):
        raise SystemExit(f'unsupported FSRE version {ver}')
    frames, off = [], 12
    for _ in range(count):
        op = struct.unpack_from('<I', blob, off)[0]
        if ver >= 2:
            time = struct.unpack_from('<I', blob, off + 4)[0]
            ln = struct.unpack_from('<I', blob, off + 8)[0]
            off += 12
        else:
            time = 0
            ln = struct.unpack_from('<I', blob, off + 4)[0]
            off += 8
        frames.append({'op': op, 'payload': bytes(dv[off:off + ln]), 'time': time})
        off += ln
    return ver, frames

def read_blob(args):
    if args.db:
        import sqlite3
        con = sqlite3.connect(args.db)
        try:
            row = con.execute('SELECT replay_blob FROM match_results WHERE id = ?',
                              (args.row,)).fetchone()
        finally:
            con.close()
        if not row:
            raise SystemExit(f'row {args.row} not found in {args.db}')
        return bytes(row[0])
    if not args.blob:
        raise SystemExit('need a blob file or --db/--row')
    return open(args.blob, 'rb').read()

def ip_checksum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)) + (b[-1] if len(b) % 2 else 0) * 256
    s = (s >> 16) + (s & 0xFFFF); s += s >> 16
    return (~s) & 0xFFFF

def tcp_packet(c2s_dir, seq, data, ts, mtu):
    src, sport = ('10.0.0.1', 49152) if c2s_dir else ('10.0.0.2', 52200)
    dst, dport = ('10.0.0.2', 52200) if c2s_dir else ('10.0.0.1', 49152)
    pkts = []
    for i in range(0, len(data), mtu) or [0]:
        chunk = data[i:i + mtu]
        tcp = struct.pack('!HHIIBBHHH', sport, dport, (seq + i) & 0xFFFFFFFF,
                          0, 5 << 4, 0x18, 8192, 0, 0) + chunk
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
        ip = ip[:10] + struct.pack('!H', ip_checksum(ip)) + ip[12:]
        eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb' + struct.pack('!H', 0x0800)
        pkts.append((ts, eth + ip + tcp))
    return pkts

def write_pcap(path, pkts):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))  # LE µs EN10MB
        for ts, data in pkts:
            f.write(struct.pack('<IIII', int(ts), int(round((ts % 1) * 1e6)),
                                len(data), len(data)))
            f.write(data)

def build_pcap(frames, out_path, mtu=1400):
    """full session: handshake + frames as S→C; v2 times → pcap ts (s)."""
    r1, r2 = random.getrandbits(32), random.getrandbits(32)
    skey, ckey = r1 ^ 0x45364919, r2 ^ 0x178177B2
    srv = Endpoint(skey, ckey, is_server=True)
    srv.enabled = True
    c2s = plain_wire(10) + plain_wire(12)
    s2c = plain_wire(1497, make_handshake_payload(r1, r2))
    timed = len(frames) >= 2 and all(isinstance(f['time'], int) and f['time'] > 0
                                     for f in frames)
    base, last, seq = 10.0, 10.0, 5000
    pkts = tcp_packet(True, 1000, c2s, base, mtu)
    pkts.extend(tcp_packet(False, seq, s2c, base, mtu))   # plain 1497 handshake
    seq += len(s2c)
    for f in frames:
        wire = srv.encode(f['op'], f['payload'])
        ts = base + f['time'] / 1000 if timed else last + 0.02
        ts = max(ts, last + 0.000001)          # monotonic
        last = ts
        pkts.extend(tcp_packet(False, seq, wire, ts, mtu))
        seq += len(wire)
    write_pcap(out_path, pkts)
    return {'skey': skey, 'ckey': ckey, 'K': skey ^ ckey,
            'timed': timed, 'packets': len(pkts) + 0}

def main():
    ap = argparse.ArgumentParser(description='FSRE replay blob -> synthetic pcap (r90)')
    ap.add_argument('blob', nargs='?', help='raw FSRE blob file')
    ap.add_argument('--db', help='SQLite match_results db (server DB_PATH file)')
    ap.add_argument('--row', type=int, help='match_results row id (with --db)')
    ap.add_argument('-o', '--out', required=True, help='output pcap path')
    a = ap.parse_args()
    ver, frames = parse_fsre(read_blob(a))
    info = build_pcap(frames, a.out)
    print(f'FSRE v{ver}: {len(frames)} frames -> {a.out} '
          f'({"timed" if info["timed"] else "uniform 20ms"} pacing, '
          f'{info["packets"]} pkts)')
    print(f'  skey={info["skey"]:#010x} ckey={info["ckey"]:#010x} K={info["K"]:#010x}')
    print(f'  dissect: python3 reference/fsdissect.py {a.out}')

if __name__ == '__main__':
    main()
