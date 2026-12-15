#!/usr/bin/env python3
"""Cross-verification self-test for the reconstructed FreeStyle TCP codec.
Run: python3 reference/codec_selftest.py   (pure stdlib)"""
import sys, os, random
sys.path.insert(0, os.path.dirname(__file__))
from fscodec_reference import Endpoint, make_handshake_payload, keys_from_handshake, SKEY_XOR, CKEY_XOR, M32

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
    # r177 golden vectors (codec_golden.json): byte-exact cross-language pin — TS selftest.ts
    # asserts the SAME fixed vectors; any divergence between the two implementations (or vs
    # these recorded bytes) fails the battery. Sequences are ORDER-SENSITIVE (DirState
    # advances per encode). Also re-derives the §3.2 key schedule from the doc formulas
    # independently of the Endpoint constructor.
    import json as _json
    gold=_json.load(open(os.path.join(os.path.dirname(__file__),'codec_golden.json')))
    R1=gold['meta']['r1']; R2=gold['meta']['r2']
    sk=(R1^SKEY_XOR)&M32; ck=(R2^CKEY_XOR)&M32
    assert keys_from_handshake(bytes.fromhex(gold['handshake_1497_hex'])[8:])==(sk,ck)
    K=(sk^ck)&M32; ka=(K^0xAAAAAAAA)&M32; kb=(K^0x55555555)&M32
    doc_enc={'b1':(ka>>5)&0xFF,'w':(ka>>9)&0xFFFF,'b2':(ka>>17)&0xFF,'d':((ck>>21)|((ka<<11)&M32))&M32}
    doc_dec={'b1':(kb>>3)&0xFF,'w':(kb>>7)&0xFFFF,'b2':(kb>>2)&0xFF,'d':((sk>>5)|((kb<<27)&M32))&M32}
    probe=Endpoint(sk,ck,is_server=False)
    for name,st,doc in (('enc',probe.send,doc_enc),('dec',probe.recv,doc_dec)):
        for k in ('b1','w','b2','d'):
            assert getattr(st,k)==doc[k], f'§3.2 doc formula {name}.{k}'
    assert probe.send.seq==((K&0xFFF)^0xCCC) and probe.recv.seq==(K&0xFFF), '§3.2 seq inits'
    c=Endpoint(sk,ck,is_server=False); c.enabled=True
    for v in gold['c2s']:
        w=c.encode(v['op'], bytes.fromhex(v['payload_hex']))
        assert w.hex()==v['wire_hex'], f'golden c2s op={v["op"]} len={v["len"]}'
    s=Endpoint(sk,ck,is_server=True); s.enabled=True
    for v in gold['s2c']:
        w=s.encode(v['op'], bytes.fromhex(v['payload_hex']))
        assert w.hex()==v['wire_hex'], f'golden s2c op={v["op"]} len={v["len"]}'
    d1=Endpoint(sk,ck,is_server=True); d1.enabled=True
    for v in gold['c2s']:
        op,pl,ok=d1.decode(bytes.fromhex(v['wire_hex']))
        assert ok and op==v['op'] and pl.hex()==v['payload_hex'], f'golden c2s decode op={v["op"]}'
    print('golden vectors (18 wires byte-exact) + §3.2 doc-formula key schedule: OK')
    # r179 P2P/inner golden (p2p_golden.json): §6 5-byte header + 0xD1 tag cross-language pin
    pg=_json.load(open(os.path.join(os.path.dirname(__file__),'p2p_golden.json')))
    assert len(pg['fixtures'])==9
    for f in pg['fixtures']:
        pl=bytes.fromhex(f['payload_hex'])
        body=f['packet_num'].to_bytes(2,'little')+len(pl).to_bytes(2,'little')+pl
        inner=bytes([sum(body)&0xFF])+body
        assert inner.hex()==f['inner_hex'], f'p2p golden #{f["name"]} inner'
        assert (b'\xD1'+inner).hex()==f['dgram_hex'], f'p2p golden #{f["name"]} dgram'
        assert inner[0]==(sum(inner[1:])&0xFF), f'p2p golden #{f["name"]} checksum'
        pn=inner[1]|(inner[2]<<8); ln=inner[3]|(inner[4]<<8)
        assert pn==f['packet_num'] and ln==len(pl), f'p2p golden #{f["name"]} header parse'
    print('p2p/inner golden (9 fixtures, §6 formula + 0xD1 tag): OK')
    # r180 seeded fuzz: identical LCG stream in both languages — sha256 over the
    # concatenated inner bytes pins formula equivalence beyond the 9 fixed fixtures.
    import hashlib
    LENS=pg['meta']['fuzz_lens']; PNS=pg['meta']['fuzz_pns']
    _x=[pg['meta']['fuzz_seed']]
    def _lcg():
        _x[0]=(_x[0]*1103515245+12345)&0x7FFFFFFF
        return _x[0]
    _blob=bytearray()
    for _i in range(pg['meta']['fuzz_n']):
        _li=_lcg()%10; _pn=PNS[_lcg()%9]; _ln=LENS[_li]
        _pl=bytes(_lcg()&0xFF for _ in range(_ln))
        _body=_pn.to_bytes(2,'little')+_ln.to_bytes(2,'little')+_pl
        _inner=bytes([sum(_body)&0xFF])+_body
        assert _inner[0]==sum(_inner[1:])&0xFF and (_inner[1]|(_inner[2]<<8))==_pn \
            and (_inner[3]|(_inner[4]<<8))==_ln, f'p2p fuzz #{_i} header/checksum'
        _blob+=_inner
    assert hashlib.sha256(bytes(_blob)).hexdigest()==pg['meta']['fuzz_inner_sha256'], 'p2p fuzz digest'
    print(f'p2p/inner seeded fuzz ({pg["meta"]["fuzz_n"]}, sha256 digest): OK')
    # r182 TCP seeded fuzz: identical LCG replay script in both languages — sha256 over
    # the concatenated encrypted wire bytes pins encode/decode equivalence on random
    # shapes beyond the 18 fixed vectors (ORDER-SENSITIVE DirState streams).
    TLENS=gold['meta']['fuzz_lens']
    TPOOL=[[v['op'] for v in gold['c2s']],[v['op'] for v in gold['s2c']]]
    _tx=[gold['meta']['fuzz_seed']]
    def _tlcg():
        _tx[0]=(_tx[0]*1103515245+12345)&0x7FFFFFFF
        return _tx[0]
    _tc=Endpoint(sk,ck,is_server=False); _tc.enabled=True
    _ts=Endpoint(sk,ck,is_server=True); _ts.enabled=True
    _tblob=bytearray()
    for _i in range(gold['meta']['fuzz_n']):
        _li=_tlcg()%10; _d=_tlcg()%2; _op=TPOOL[_d][_tlcg()%9]; _ln=TLENS[_li]
        _pl=bytes(_tlcg()&0xFF for _ in range(_ln))
        _enc,_dec=(_tc,_ts) if _d==0 else (_ts,_tc)
        _w=_enc.encode(_op,_pl)
        _o,_p,_ok=_dec.decode(_w)
        assert _ok and _o==_op and _p==_pl, f'tcp fuzz #{_i} decode'
        _tblob+=_w
    assert hashlib.sha256(bytes(_tblob)).hexdigest()==gold['meta']['fuzz_wire_sha256'], 'tcp fuzz digest'
    print(f'tcp codec seeded fuzz ({gold["meta"]["fuzz_n"]} interleave steps, sha256 digest): OK')
    print('ALL SELF-TESTS PASSED')
if __name__=='__main__':
    main()
