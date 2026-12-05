#!/usr/bin/env python3
"""Cross-verification self-test for the reconstructed FreeStyle TCP codec.
Run: python3 reference/codec_selftest.py   (pure stdlib)"""
import sys, os, random
sys.path.insert(0, os.path.dirname(__file__))
from fscodec_reference import Endpoint, make_handshake_payload, keys_from_handshake, SKEY_XOR, CKEY_XOR

def main():
    R1=random.getrandbits(32); R2=random.getrandbits(32)
    srv=Endpoint(R1^SKEY_XOR, R2^CKEY_XOR, is_server=True)
    cli=Endpoint(R1^SKEY_XOR, R2^CKEY_XOR, is_server=False)
    # handshake
    op,pl,ok=cli.decode(srv.encode(11, make_handshake_payload(R1,R2)))
    assert op==11 and ok and keys_from_handshake(pl)==(R1^SKEY_XOR, R2^CKEY_XOR)
    op,_,ok=srv.decode(cli.encode(12)); assert op==12 and ok
    srv.enabled=True; cli.enabled=True
    print('handshake 10->1497->12: OK')
    for n,p in [(0,b''),(1,b'\xAA'),(2,b'\xBB\xCC'),(3,b'\x11\x22\x33'),(4,b'\x44\x55\x66\x77'),
                (9,os.urandom(9)),(64,os.urandom(64)),(333,os.urandom(333)),(1024,os.urandom(1024))]:
        w=srv.encode(6009,p); op,pl,ok=cli.decode(w); assert ok and op==6009 and pl==p
        w=cli.encode(1023,p); op,pl,ok=srv.decode(w); assert ok and op==1023 and pl==p
    print('round-trips (0,1,2,3,4,9,64,333,1024): OK')
    random.seed(7)
    for _ in range(3000):
        n=random.randint(0,1500); p=os.urandom(n); o=random.choice([0,1023,6009,9111,32118,20000,65535])
        w=srv.encode(o,p); op,pl,ok=cli.decode(w); assert ok and op==o and pl==p
        w=cli.encode(o,p); op,pl,ok=srv.decode(w); assert ok and op==o and pl==p
    print('interleaved 6000 packets: OK')
    def flip(w, pos, mask=0x80):
        return w[:pos] + bytes([w[pos] ^ mask]) + w[pos+1:]
    # layout B tag bytes are P1/P3/P5/P7; P0/P6 are opcode, P2/P4 are len
    for pos in (1,3,5,7):
        w=flip(srv.encode(1,b'xyz'), pos)
        op,pl,ok=cli.decode(w); assert not ok, 'tag byte P%d corruption must fail the check'%pos
    w=flip(srv.encode(1,b'xyz'), 0)
    op,pl,ok=cli.decode(w); assert ok and op!=1, 'opcode byte corruption must NOT fail the tag check'
    print('tag corruption detection: OK (tag bytes P1/P3/P5/P7; opcode/len bytes orthogonal)')
    print('ALL SELF-TESTS PASSED')
if __name__=='__main__':
    main()
