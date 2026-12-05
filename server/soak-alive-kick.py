#!/usr/bin/env python3
"""r62: ALIVE 真踢除 soak（§5.2 r54 契約——integration 7.8 注入時鐘的 live 對照）。

流程：
  1. 登入後**完全靜置、絕不 echo 20000**（lastAliveAt 停在 accept 時刻）；
  2. 記錄 server 週期推送（12s grid）與 **socket EOF 時刻**——
     kick 判定 = now - lastAliveAt > 120s，掃描週期 12s ⇒ EOF 應落在 (120, 132]s；
  3. 斷言：≥8 次推送、間隔 [11.0,13.5]s、EOF ∈ [118,135]s；
  4. EOF 後同帳重登 → 1004 成功 ⇒ server 存活且註冊表已清（重連族 r61 不誤踢新 session）。
用法：PORT=52200 python3 soak-alive-kick.py   # 需 server 已啟動；全程 ~125s
"""
import sys, time, os, socket, importlib.util
_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('e2e_live', os.path.join(_here, 'e2e-live.py'))
E = importlib.util.module_from_spec(_spec)
sys.modules['e2e_live'] = E
_spec.loader.exec_module(E)

def main():
    A = E.login('D', 'Dan')
    A.send(3001)
    A.read_frames(14, timeout=2)
    t0 = time.time()
    pushes = []
    kicked_at = None
    while True:
        for op, _pl, *_ in A.read_frames(0, timeout=1.0, drop_alive=False):
            if op == E.ALIVE:
                pushes.append(time.time() - t0)
        A.sock.settimeout(0.2)                 # MSG_PEEK：偵測 EOF 不消費 framing byte
        try:
            if A.sock.recv(1, socket.MSG_PEEK) == b'':
                kicked_at = time.time() - t0
                break
        except socket.timeout:                 # socket.timeout ⊂ OSError——先接，勿誤判 EOF
            pass
        except OSError:
            kicked_at = time.time() - t0
            break
        if time.time() - t0 > 150:
            break
    gaps = [round(b - a, 2) for a, b in zip(pushes, pushes[1:])]
    bad = [g for g in gaps if not (11.0 <= g <= 13.5)]
    assert kicked_at is not None, f'no EOF within 150s (pushes={pushes})'
    assert len(pushes) >= 8, f'only {len(pushes)} pushes before kick'
    assert not bad, f'push cadence drift: {bad}'
    assert 118.0 <= kicked_at <= 135.0, f'kick at {kicked_at:.1f}s outside [118,135] (12s sweep grid)'
    B = E.login('D', 'Dan')                    # 同帳重登：server 存活＋註冊表已清
    B.send(3001)                               # entry 建 lobby meta（6330 需 metaOf）
    eb = B.read_frames(14, timeout=2)
    assert len(eb) == 14, f're-login entry bundle {len(eb)} frames (expect 14)'
    B.send(6330, bytes([0]) + b'post-kick' + b'\x00' * 5)
    fb = B.read_frames(1, timeout=2)
    assert 5002 in E.ops(fb), 'server dead or registry stale after kick'
    B.sock.close()
    print(f'KICK SOAK PASS: {len(pushes)} pushes, gaps ok, EOF at {kicked_at:.1f}s '
          f'(window (120,132] + sweep phase), re-login ok')

if __name__ == '__main__':
    main()
