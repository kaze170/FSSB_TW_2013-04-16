#!/usr/bin/env python3
"""r60: ALIVE 真時鐘 soak（§5.2 r54 契約的 live 時間維度驗證）。

integration 7.8 用注入時鐘驗了 kick 判定邏輯；本腳本驗證**真實 setInterval 週期**：
  1. 登入後靜置 ~40s（故意不 echo——40s << 120s timeout，客端契約不滿足也不會踢）；
  2. 收集 server 週期推送的 20000（ALIVE_SEND_PERIOD_MS=12s）——無 echo 干擾，到達序列即純週期；
  3. 斷言 >=3 次推送、間隔皆在 [11.0, 13.5]s；
  4. 靜置後發 6330 → 5002 回應 ⇒ session 經 3+ 個 sweep 週期仍存活。
用法：PORT=52200 python3 soak-alive.py   # 需 server 已啟動；冪等可重跑
"""
import sys, time, os, importlib.util
_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('e2e_live', os.path.join(_here, 'e2e-live.py'))
E = importlib.util.module_from_spec(_spec)
sys.modules['e2e_live'] = E
_spec.loader.exec_module(E)   # 檔名帶 dash 無法普通 import；main guard（r60）使其可安全載入

def main():
    A = E.login('D', 'Dan')
    A.send(3001)
    A.read_frames(14, timeout=2)
    t0 = time.time()
    arrivals = []
    while time.time() - t0 < 40:
        for op, _payload, *_ in A.read_frames(0, timeout=1.0, drop_alive=False):
            if op == E.ALIVE:
                arrivals.append(time.time() - t0)
    gaps = [round(b - a, 2) for a, b in zip(arrivals, arrivals[1:])]
    bad = [g for g in gaps if not (11.0 <= g <= 13.5)]
    assert len(arrivals) >= 3, f'ALIVE pushes {len(arrivals)} < 3 (arrivals={arrivals})'
    assert not bad, f'period drift out of [11,13.5]s: {bad} (all={arrivals})'
    A.send(6330, bytes([0]) + b'soak' + b'\x00' * 11)
    fa = A.read_frames(1, timeout=2)
    assert 5002 in E.ops(fa), f'session dead after 40s idle (got {E.ops(fa)})'
    print(f'SOAK PASS: {len(arrivals)} periodic 20000 in 40s, gaps={gaps}, session alive')
    A.sock.close()

if __name__ == '__main__':
    main()
