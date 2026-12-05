// Lobby event/config packets (spec §9.14): 8713 channel table + 5203 flag batch.
import { concat, u16le, u32le } from '../codec/wire.ts';


/** 8713 頻道表：[u16 n] + n×[u16 idx][u16 val]（sub_5F0850：state+76+2×idx = val；init 7×u16=-1/0） */
export function build8713(channels: { idx: number; val: number }[]): Uint8Array {
  const chunks: Uint8Array[] = [u16le(channels.length)];
  for (const c of channels) chunks.push(u16le(c.idx), u16le(c.val));
  return concat(chunks);   // 2 + 4N
}

/** 5203 旗標批次：[u32×7] = 28B（f0→state+6697、f2→+6699、f3→+6698＋banner、dword_11B69D4→+6701） */
export function build5203(flags: number[]): Uint8Array {
  if (flags.length !== 7) throw new Error('5203 needs exactly 7 u32 flags');
  return concat(flags.map((f) => u32le(f)));
}

/** 6901 事件獎勵彈窗（sub_5FE6A0）：[u32 kind]＋kind2 補 [u32 season][u32 step][u32 sub]（sub==1 再補 [u32]） */
export function build6901(kind: number, extra: number[] = []): Uint8Array {
  const base = [u32le(kind >>> 0)];
  if (kind === 2) {
    if (extra.length < 3) throw new Error('6901 kind2 needs season/step/sub');
    base.push(u32le(extra[0] >>> 0), u32le(extra[1] >>> 0), u32le(extra[2] >>> 0));
    if (extra[2] === 1) {
      if (extra.length < 4) throw new Error('6901 sub==1 needs 4th dword');
      base.push(u32le(extra[3] >>> 0));
    }
  }
  return concat(base);
}

/** 8306 事件看板（sub_5EF0F0）：[u32 kind][u32][u32 type] = 12B（kind==130 → sub_5ECD30(this,type)） */
export function build8306(kind: number, x: number, type: number): Uint8Array {
  return concat([u32le(kind >>> 0), u32le(x >>> 0), u32le(type >>> 0)]);
}

/** 8309 比賽事件彈窗（sub_5FE0C0）：[u32×8] = 32B（T_EVENT_POPUP_COMP_%03d 選字串） */
export function build8309(d: number[]): Uint8Array {
  if (d.length !== 8) throw new Error('8309 needs exactly 8 dwords');
  return concat(d.map((v) => u32le(v >>> 0)));
}
