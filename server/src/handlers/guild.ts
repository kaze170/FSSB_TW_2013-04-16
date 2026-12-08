// Guild (Club) family (spec §9.11) + MVP club model. §13.4 item 12.
// S→C: 6441 member list / 6443 second list / 6446 info / 6451 join result /
//      6453 kick-dissolve notice / 6457 state change / 6009 join response (39B).
import type { PacketHandler, TcpSession } from '../transport/tcpSession.ts';
import type { ClubMember, ClubSearch } from '../state/seed.ts';
import { store } from '../state/store.ts';
import { concat, cstr, strField, u8, u32le } from '../codec/wire.ts';
import { dbg } from '../net/log.ts';

function lenStr(v: string): Uint8Array {
  const s = new TextEncoder().encode(v).subarray(0, 255);
  return concat([u8(s.length), s]);
}


// ---------- builders ----------

/** 6441 成員名單：[u8 n] + n×45B {[u32 id][char17 name][u32 grade][u8 len][char15][u8×4]}
 *  ＋尾 [u8 len][str] 公告（→this+301） */
export function build6441(members: ClubMember[], notice: string): Uint8Array {
  const mem = members.slice(0, 255);   // r163 u8 計數欄上限防護（成員列結構性小，防禦性 slice）
  const chunks: Uint8Array[] = [u8(mem.length)];
  for (const m of mem) {
    chunks.push(u32le(m.id), strField(m.name, 17), u32le(m.grade),
      u8(0), strField('', 15), u8(m.level & 0xff), u8(0), u8(0), u8(0));
  }
  chunks.push(lenStr(notice));
  return concat(chunks);   // 1 + 45N + 1 + len
}

/** 6443 第二名單（搜尋結果）：[u8 n] + n×{[u32 id][char17 name][u32 count][u8 len][str]}＋尾 [u8 len][str] */
export function build6443(records: ClubSearch[], notice: string): Uint8Array {
  const rec = records.slice(0, 255);   // r163 u8 計數欄上限防護——clubs 無界（6450 每用戶建會、
  const chunks: Uint8Array[] = [u8(rec.length)];   // id=MAX+1 非 u8 池）；分頁 cursor 無 RE＝MVP 降級（§15.5）
  for (const r of rec) {
    chunks.push(u32le(r.id), strField(r.name, 17), u32le(r.count), u8(0));
  }
  chunks.push(lenStr(notice));
  return concat(chunks);
}

/** 6446 公會資訊：[u8 kind][u32 clubId][char17 clubName][u32 memberCount][char15 leader]
 *  [u8][u32][u8×4][u8 len][str notice][u8 len][str][u8][u8]；kind==1 尾加 [u32×5] */
export function build6446(kind: number, clubId: number, clubName: string,
                          memberCount: number, leader: string, notice: string): Uint8Array {
  const chunks: Uint8Array[] = [
    u8(kind), u32le(clubId), strField(clubName, 17), u32le(memberCount),
    strField(leader, 15), u8(0), u32le(0), u8(0), u8(0), u8(0), u8(0),
    lenStr(notice), lenStr(''), u8(0), u8(0),
  ];
  if (kind === 1) for (let i = 0; i < 5; i++) chunks.push(u32le(0));
  return concat(chunks);
}

/** 6451 入會/申請結果：[char15 name][u8 result] = 16B（0/1/2/3/4 → T_MSG_CLUB_001/002/—/004/005） */
export function build6451(name: string, result: number): Uint8Array {
  const out = concat([strField(name, 15), u8(result)]);
  if (out.length !== 16) throw new Error(`6451 length ${out.length}`);
  return out;
}

/** 6453 被退會/解散通知：空 */
export function build6453(): Uint8Array { return new Uint8Array(0); }

/** 6457 公會狀態變更：[u8 kind]（0=離開/075、1=010、2=042、3=079、4=080） */
export function build6457(kind: number): Uint8Array { return u8(kind); }

/** 6009 入會回應：[u32 result][char15 name][16B oword][u32 clubId] = 39B（r30 逐行補記 16B 塊；
 *  負值=錯誤表 §9.11；0=彈窗路徑；MVP 16B 塊填零） */
export function build6009(result: number, name: string, clubId: number, oword = new Uint8Array(16)): Uint8Array {
  const out = concat([u32le(result), strField(name, 15),
    oword.length === 16 ? oword : new Uint8Array(16), u32le(clubId)]);
  if (out.length !== 39) throw new Error(`6009 length ${out.length}`);
  return out;
}

// ---------- handlers ----------

export function guildHandlers(): Record<number, PacketHandler> {
  function log(msg: string): void { dbg(`[guild] ${msg}`); }
  /** 我的公會視角回應（6440/6456 共用）：6446 info + 6441 名單。 */
  function sendMyClub(s: TcpSession, me: string): void {
    const club = store.myClub(me);
    s.send(6446, build6446(0, club.clubId, club.name, club.memberCount, club.leader, club.notice));
    s.send(6441, build6441(club.members, club.notice));
  }
  return {
    // 6440（r76 定案，送出端 sub_639970）＝公會清單/翻頁請求：
    //   [u32 clubId=*(this+63)][u8 kind]（0=層初始化、1=滾輪上頁、2=滾輪下頁）[asciiz name=當前搜尋字串]
    //   → **6443 清單頁（r161 對齊：ClubList this+58 清單唯一重建源＝6443 消費端 sub_6377A0；
    //      name 欄過濾）**＋6446 info + 6441 名單（既有 r30 映射保留——ClubList 同層消費端
    //      sub_637510/sub_637AC0 在）；MVP 全清單單頁退化（頁 cursor 無 server RE）
    6440: (_op, p, s) => {
      const me = s._userName ?? '';
      const clubId = p.length >= 4 ? new DataView(p.buffer, p.byteOffset, 4).getUint32(0, true) : -1;
      const kind = p.length >= 5 ? p[4] : -1;
      const name = p.length >= 6 ? cstr(p, 5) : '';
      log(`6440 list page kind=${kind} clubId=${clubId} name="${name}" user="${me}" -> 6443 + 6446 + 6441`);
      s.send(6443, build6443(store.clubSearch(name), name));
      sendMyClub(s, me);
    },
    // 6444（r76 定案，ClubList case3）＝公會搜尋：[u8 len][asciiz name] → 6443 搜尋結果
    //   （r161：name 過濾實作——store.clubSearch(filter)；空 len＝全清單）
    6444: (_op, p, s) => {
      const len = p.length >= 1 ? p[0] : 0;
      const name = len > 0 ? cstr(p, 1, len) : '';
      log(`6444 search "${name}" -> 6443 (${store.clubSearch(name).length} clubs)`);
      s.send(6443, build6443(store.clubSearch(name), name));
    },
    // 6450（r76 翻案）＝**建會**（原誤記「入會申請」；建會視窗送出，combo_jointype＋textinput_url/intro 為證）：
    //   [char17 name][u8 jointype（1=公開/2=審核）][u8 len][asciiz url][u8 len][asciiz intro]
    //   → clubs+club_members 落庫（建會者=會長 grade1）→ 6451(clubName, result=1) + 6009(1, clubName, newId)
    6450: (_op, p, s) => {
      const me = s._userName ?? '';
      const name = p.length >= 17 ? cstr(p, 0, 17) : '';
      if (!me || !name) { log(`6450 create rejected user="${me}" name="${name}"`); return; }
      const jointype = p.length >= 18 ? p[17] : 0;
      const urlLen = p.length >= 19 ? p[18] : 0;
      const url = urlLen > 0 ? cstr(p, 19, urlLen) : '';
      const introOff = 19 + urlLen;
      const introLen = p.length >= introOff + 1 ? p[introOff] : 0;
      const intro = introLen > 0 ? cstr(p, introOff + 1, introLen) : '';
      const clubId = store.createClub(name, me, jointype, url, intro);
      log(`6450 create "${name}" leader="${me}" jointype=${jointype} url="${url}" intro=${intro.length}ch -> club#${clubId} (6451 + 6009)`);
      s.send(6451, build6451(name, 1));
      s.send(6009, build6009(1, name, clubId));
    },
    // 6452（空）退會（r76 落庫）→ 移除成員列；最後一名離開連會刪除 → 6457 kind0（T_MSG_CLUB_075 離開）
    6452: (_op, _p, s) => {
      const me = s._userName ?? '';
      const r = store.leaveClub(me);
      log(`6452 leave user="${me}" -> removed=${r.removed} clubDeleted=${r.clubDeleted} -> 6457 kind=0`);
      s.send(6457, build6457(0));
    },
    // 6456（r76 定案，送出端 sub_639C80/sub_7338A0）＝我的公會資訊刷新（空 payload）→ 6446 + 6441
    6456: (_op, _p, s) => {
      log(`6456 refresh user="${s._userName ?? ''}" -> 6446 + 6441`);
      sendMyClub(s, s._userName ?? '');
    },
  };
}
