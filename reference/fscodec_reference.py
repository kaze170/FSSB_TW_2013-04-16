# FreeStyleU_DEVM.exe TCP codec — faithful reconstruction
# Verified against disassembly: EncodePacket 0xC78BA0, DecodePacket 0xC78740,
# PeekPacket 0xC78660, CheckTag 0xC78E50, PreEncode 0xC78E90,
# SetServerKey 0xC73420, SetClientKey 0xC73480, InitializeInstance 0xC73070,
# ProcessCoderPacket 0xC72F40, ctor 0xC782E0.
M32=0xFFFFFFFF

def _crypt(buf, d, w, b1, b2):
    """payload XOR: 8-byte blocks use dword d twice, then 4-byte block with d;
    remainder 1 -> byte b1, 2 -> word w, 3 -> word w + byte b2."""
    out=bytearray(buf); i=0; n=len(out)
    while n-i>=8:
        for k in (0,4):
            v=int.from_bytes(out[i+k:i+k+4],'little')^d
            out[i+k:i+k+4]=v.to_bytes(4,'little')
        i+=8
    if n-i>=4:
        v=int.from_bytes(out[i:i+4],'little')^d
        out[i:i+4]=v.to_bytes(4,'little'); i+=4
    r=n-i
    if r==1: out[i]^=b1
    elif r==2:
        v=int.from_bytes(out[i:i+2],'little')^w; out[i:i+2]=v.to_bytes(2,'little')
    elif r==3:
        v=int.from_bytes(out[i:i+2],'little')^w; out[i:i+2]=v.to_bytes(2,'little'); out[i+2]^=b2
    return bytes(out)

class DirState:
    def __init__(self, layout, b1, w, b2, d, inc_b1, inc_w, inc_b2, inc_d, seq):
        self.layout=layout            # 'A' (client->server) or 'B' (server->client)
        self.b1,self.w,self.b2,self.d=b1,w,b2,d
        self.inc=[inc_b1,inc_w,inc_b2,inc_d]
        self.seq=seq
    def advance(self):
        k,i=_adv(self.b1,self.inc[0],0xFF);   self.b1=k; self.inc[0]=i
        k,i=_adv(self.w ,self.inc[1],0xFFFF); self.w =k; self.inc[1]=i
        k,i=_adv(self.b2,self.inc[2],0xFF);   self.b2=k; self.inc[2]=i
        k,i=_adv(self.d ,self.inc[3],M32);    self.d =k; self.inc[3]=i
def _adv(key,inc,width): key=(key+inc)&width; inc=(inc+1)&width; return key,inc

def head_A(opcode, ln, w, tag):
    """client->server layout: P0=t0 P1=opx_lo P2=t2 P3=t1 P4=lnx_hi P5=t3 P6=opx_hi P7=lnx_lo"""
    wl=w&0xFF; wh=(w>>8)&0xFF
    opx=((opcode&0xFF)^wl, ((opcode>>8)&0xFF)^wh); lnx=((ln&0xFF)^wl, ((ln>>8)&0xFF)^wh)
    t0,t1,t2,t3=tag&0xFF,(tag>>8)&0xFF,(tag>>16)&0xFF,(tag>>24)&0xFF
    return bytes([t0,opx[0],t2,t1,lnx[1],t3,opx[1],lnx[0]])
def head_B(opcode, ln, w, tag):
    """server->client layout: P0=opx_hi P1=t2 P2=lnx_lo P3=t0 P4=lnx_hi P5=t3 P6=opx_lo P7=t1"""
    wl=w&0xFF; wh=(w>>8)&0xFF
    opx=((opcode&0xFF)^wl, ((opcode>>8)&0xFF)^wh); lnx=((ln&0xFF)^wl, ((ln>>8)&0xFF)^wh)
    t0,t1,t2,t3=tag&0xFF,(tag>>8)&0xFF,(tag>>16)&0xFF,(tag>>24)&0xFF
    return bytes([opx[1],t2,lnx[0],t0,lnx[1],t3,opx[0],t1])

class Endpoint:
    """One endpoint's codec state. build_client() = state as the client has it;
       build_server() = state as the server must have it (mirrored)."""
    def __init__(self, skey, ckey, is_server=False):
        self.K=(skey^ckey)&M32
        ka=(self.K^0xAAAAAAAA)&M32
        kb=(self.K^0x55555555)&M32
        enc_keys=dict(b1=(ka>>5)&0xFF, w=(ka>>9)&0xFFFF, b2=(ka>>17)&0xFF,
                      d=((ckey>>21)|(ka<<11))&M32, inc_b1=5, inc_w=1, inc_b2=9, inc_d=1023)
        dec_keys=dict(b1=(kb>>3)&0xFF, w=(kb>>7)&0xFFFF, b2=(kb>>2)&0xFF,
                      d=((skey>>5)|(kb<<27))&M32, inc_b1=31, inc_w=12, inc_b2=3, inc_d=11)
        if not is_server:   # client: sends layout A with enc keys; receives layout B with dec keys
            self.send=DirState('A', seq=((self.K&0xFFF)^0xCCC), **enc_keys)
            self.recv=DirState('B', seq=(self.K&0xFFF), **dec_keys)
        else:               # server: sends layout B with dec keys; receives layout A with enc keys
            self.send=DirState('B', seq=(self.K&0xFFF), **dec_keys)
            self.recv=DirState('A', seq=((self.K&0xFFF)^0xCCC), **enc_keys)
        self.enabled=False
    def encode(self, opcode, payload=b''):
        if not self.enabled: return plain_wire(opcode,payload)
        self.send.seq=(self.send.seq+1)&M32
        tag=(self.send.seq^self.K)&M32
        head=(head_A if self.send.layout=='A' else head_B)(opcode,len(payload),self.send.w,tag)
        body=_crypt(payload,self.send.d,self.send.w,self.send.b1,self.send.b2)
        self.send.advance()
        return head+body
    def decode(self, wire):
        if not self.enabled:
            return int.from_bytes(wire[4:6],'little'), wire[8:], True
        P=wire[:8]; body=wire[8:]
        if self.recv.layout=='A': tag=(P[0]|(P[3]<<8)|(P[2]<<16)|(P[5]<<24))&M32
        else:                     tag=(P[3]|(P[7]<<8)|(P[1]<<16)|(P[5]<<24))&M32
        self.recv.seq=(self.recv.seq+1)&M32
        ok=(self.recv.seq==((self.K^tag)&M32))
        opcode=(((P[1]|(P[6]<<8)) if self.recv.layout=='A' else (P[6]|(P[0]<<8)))^self.recv.w)&0xFFFF
        plen =(((P[7]|(P[4]<<8)) if self.recv.layout=='A' else (P[2]|(P[4]<<8)))^self.recv.w)&0xFFFF
        payload=_crypt(body[:plen],self.recv.d,self.recv.w,self.recv.b1,self.recv.b2) if plen else b''
        self.recv.advance()
        return opcode,payload,ok
    @staticmethod
    def peek_len(wire8, w):
        return ((wire8[2]|(wire8[4]<<8))^w)&0xFFFF   # layout B; layout A: (P7|P4<<8)

def plain_wire(opcode, payload=b''):
    b=bytearray(8+len(payload))
    b[4:6]=(opcode&0xFFFF).to_bytes(2,'little'); b[6:8]=len(payload).to_bytes(2,'little')
    b[8:]=payload; return bytes(b)

# handshake helpers
SKEY_XOR=0x45364919
CKEY_XOR=0x178177B2
def make_handshake_payload(r1, r2, filler=None):
    """server->client opcode 11, 16 bytes; dwords at +3/+7 carry the two random values."""
    p=bytearray(16) if filler is None else bytearray(filler)
    p[3:7]=r1.to_bytes(4,'little'); p[7:11]=r2.to_bytes(4,'little')
    return bytes(p)
def keys_from_handshake(payload):
    r1=int.from_bytes(payload[3:7],'little'); r2=int.from_bytes(payload[7:11],'little')
    return r1^SKEY_XOR, r2^CKEY_XOR
