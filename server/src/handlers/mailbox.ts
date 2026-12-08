// Mailbox family (spec §9.12) + MVP mail model. §13.4 item 11.
// layer36 = CInterfaceLayer_PopupMailBox（信箱層；vftable 0x109AF34 slot40=sub_7AB0D0 泵，r40 實證）。
// S→C 內容載體（好友族表 6306/6308/6317/6341 → layer36 slot160(cmd) 對應 §9.12 subkind 0/1/2/5）：
//   6306 = subkind0 文字信、6308 = subkind1 禮物信、6317 = subkind2 刪除、6341 = subkind5 大型結構；
//   subkind3（庫刷新＋自動 6307）由 6314/6315 觸發、subkind4=選取遮罩同步（無 S→C 載體，Popup 內部→送 6316 [a][b][sel×n]）、
//   subkind5=大型巢狀結構（6341 載體）、subkind6=公會邀請信（載體 6728 ClubLobby）、
//   subkind7=領禮結果（載體 5202 lobby 直通＋6221 fire-and-forget）（r40/r41）。
// 清單批次 = 6773（r40 翻案：原誤記 6741；[u32 type][u32 count]+筆 → layer90 特殊服裝店
// CInterfaceLayer_SpecialClothesShop +2800/+2812 list，隨後 C→S 6065 空 ACK；6741 客端無綁定）。
// 信箱 UI 資料源 = 6301（訊息庫 state+1376 重建）/6302（禮物庫 state+1380 批次）（r39/r40）。
// 新禮物推播 = 6315（41B → layer36 cmd3(sub=1) 刷新禮物庫＋自動 6307 開首信）。
import type { PacketHandler, TcpSession } from '../transport/tcpSession.ts';
import type { Mail } from '../state/seed.ts';
import { store } from '../state/store.ts';
import { concat, cstr, strField, u16le, u8, u32le } from '../codec/wire.ts';
import { dbg } from '../net/log.ts';
import { onlineSession } from './auth.ts';

export function mailById(id: number, owner = ''): Mail | undefined {
  // r93：club mail（db kind=6，庫 1384）不在訊息/禮物庫——僅 6727→6728 路徑可及
  return store.mailsFor(owner).find((m) => m.id === (id & 0xff) && !m.clubId);
}



// ---------- builders ----------

/** 6773 特殊服裝店清單批次（r40 定案，原 6741 誤記）：[u32 type][u32 count] + type1 筆×12×u32 /
 *  type2 筆×5×u32 → layer90 +2800/+2812 std::list ingest；type1 rec[0]=itemID（sub_557630 查表）、
 *  rec[2]!=1 可領（sub_466B70）；MVP 以 mail id 欄占位 */
export function build6773(type: 1 | 2, mails: Mail[]): Uint8Array {
  const per = type === 1 ? 12 : 5;
  const chunks: Uint8Array[] = [u32le(type), u32le(mails.length)];
  for (const m of mails) {
    for (let j = 0; j < per; j++) chunks.push(u32le(j === 0 ? m.id : 0));
  }
  return concat(chunks);   // 8 + 4·per·N
}

/** 6301 訊息庫（state+1376）重建（r39/r40 定案）：[u8 N]+N×42B {u8 kind; u8 unread; char15 sender; char21 title; u32 id}
 *  （sub_A73C50/sub_64FDB0 清空後逐筆插入；排序 [rec[7]&0xF][rec+4][rec[0]] 降冪；unread==1 → 已讀）
 *  r163：**u8 計數欄上限防護**——mailsFor 結構性 ≤255（mail id＝u8 池 1..255，r104 滿盒
 *  實證）；slice 255＝防禦性守衛（wire [u8 N] 硬上限對齊）。 */
export function build6301Mails(mails: Mail[], kind = 1): Uint8Array {
  const m = mails.slice(0, 255);
  const chunks: Uint8Array[] = [u8(m.length)];
  for (const mail of m) chunks.push(u8(kind), u8(0), strField(mail.from, 15), strField(mail.title, 21), u32le(mail.id));
  return concat(chunks);   // 1 + 42N
}

/** 6302 禮物庫（state+1380）批次（r39/r40 定案）：[u32 flag][flag==1 → u8 N]+N×42B（記錄同 6301）
 *  （flag=0 → client 清空禮物庫；flag=1 → sub_604340 逐筆插入＋排序同上）
 *  r163：同 6301 u8 上限防護（mails 結構性 ≤255＝u8 id 池；slice 為防禦性）。 */
export function build6302Gifts(mails: Mail[], kind = 1): Uint8Array {
  const m = mails.slice(0, 255);
  const chunks: Uint8Array[] = [u32le(1), u8(m.length)];
  for (const mail of m) chunks.push(u8(kind), u8(0), strField(mail.from, 15), strField(mail.title, 21), u32le(mail.id));
  return concat(chunks);   // 5 + 42N
}

/** 6306 文字信內容（subkind0 原樣）：[u8 0][u8 id][u16 len][char text[len]] */
export function build6306(m: Mail): Uint8Array {
  const body = new TextEncoder().encode(m.text);
  return concat([u8(0), u8(m.id), u16le(body.length), body]);
}

/** 6308 禮物信內容（subkind1 原樣）：[u8 1][u8 id][u16 len][char text[len]][u32×6][u32 n][n×{u32 kind; u32 val}] */
export function build6308(m: Mail): Uint8Array {
  const body = new TextEncoder().encode(m.text);
  const chunks: Uint8Array[] = [u8(1), u8(m.id), u16le(body.length), body];
  for (let j = 0; j < 6; j++) chunks.push(u32le(m.giftFields?.[j] ?? 0));
  const gifts = m.gift ?? [];
  chunks.push(u32le(gifts.length));
  for (const g of gifts) chunks.push(u32le(g.kind), u32le(g.val));
  return concat(chunks);
}

/** 6315 新禮物通知（r39 定案）：[u8 kind][char15 sender][char21 title][u32 id] = 41B →
 *  sub_5EEA30 new(0x30) 記錄（unread 強制 0）插入 **state+1380 禮物庫**＋notify MainLayer(36) slot160 kind3 val1 */
export function build6315(m: Mail, kind = 1): Uint8Array {
  const out = concat([u8(kind), strField(m.from, 15), strField(m.title, 21), u32le(m.id)]);
  if (out.length !== 41) throw new Error(`6315 length ${out.length}`);
  return out;
}

/** 6314 新信件通知（r39 定案）：[u8 kind][char15 sender][char21 title][u32 id] = 41B →
 *  sub_71DBD0/sub_4597E0 記錄（unread 強制 0）插入 **state+1376 訊息庫**＋notify kind3 val0 */
export function build6314(m: Mail, kind = 1): Uint8Array {
  const out = concat([u8(kind), strField(m.from, 15), strField(m.title, 21), u32le(m.id)]);
  if (out.length !== 41) throw new Error(`6314 length ${out.length}`);
  return out;
}

/** 6317 刪除信（subkind2 原樣）：[u8 2][u8 flag][u8 n] + n×[u8 id] */
export function build6317(flag: 0 | 1, ids: number[]): Uint8Array {
  const chunks: Uint8Array[] = [u8(2), u8(flag), u8(ids.length)];
  for (const id of ids) chunks.push(u8(id));
  return concat(chunks);
}

/** 6728 公會邀請信內容（subkind6 載體，r93/r41 定案 row 1713）：[u8 6][u8 id][u32 clubId]
 *  [u16 len][char text[len]]——ClubLobby 分派器 case 0x1A48 → layer36 slot160(6)；
 *  啟用 button_stinvite_ok/stinvite_cancle（id→this+253、text→this+674）。 */
export function build6728(m: { id: number; clubId: number; text: string }): Uint8Array {
  const t = new TextEncoder().encode(m.text);
  return concat([u8(6), u8(m.id), u32le(m.clubId), u16le(t.length), t]);
}

/** 5202 領禮結果（subkind7 載體，r41 定案）：[u32 flag][u32 a]；
 *  flag==0 → slot160(7,&a) 更新（a 低 byte=id）＋（旗標 dword_11B6A1C!=0 時）client 回 6221；
 *  flag!=0 → client 靜默忽略（MVP 失敗不回幀）。 */
export function build5202(flag: number, mailId: number): Uint8Array {
  return concat([u32le(flag), u32le(mailId)]);
}

// ---------- handlers ----------

export function mailboxHandlers(): Record<number, PacketHandler> {
  function log(s: any, msg: string): void { dbg(`[mailbox] ${msg}`); void s; }
  /** 開讀單信（6307 禮物頁籤 u8 id／6305 訊息頁籤 u32 id）→ 6306/6308 內容；不可見/未知 → 不回。 */
  function openMail(s: any, id: number, me: string): void {
    const m = mailById(id, me);
    if (!m) { log(s, `open unknown id=${id} user="${me}"`); return; }
    log(s, `open id=${m.id} user="${me}" -> ${m.gift ? 6308 : 6306}`);
    s.send(m.gift ? 6308 : 6306, m.gift ? build6308(m) : build6306(m));
  }
  return {
    // 6316（r75 翻案）＝**button_del_choice 刪除勾選信**（sub_7AE380 三送出點全在刪除按鈕分支）：
    //   [u8 a][u8 b][u8 sel]×n（a/b 頁面前導；n≤6）→ 逐 id 刪除（僅本人可見信）→ 回 6317
    //   [u8 2][u8 flag][u8 n]+ids（flag：0=訊息庫 1376／1=禮物庫 1380，取首筆刪除信的種類；
    //   全數未知/不可見 → n=0 不回）。r42「逐 id 回內容」為誤讀，wire 解析不變。
    6316: (_op, p, s) => {
      const me = s._userName ?? '';
      const ids = [...p.subarray(Math.min(p.length, 2))].map((x) => x & 0xff);
      if (ids.length === 0) { log(s, `6316 delete empty sel user="${me}"`); return; }
      let flag: 0 | 1 = 0;
      const deleted: number[] = [];
      for (const id of ids) {
        const m = mailById(id, me);
        if (!m) continue;
        if (deleted.length === 0) flag = m.gift ? 1 : 0;   // r156：flag＝首筆成功刪除信種類（原寫法＝末筆，與本註解契約矛盾——混合批次實測釘死）
        store.deleteMail(id);
        deleted.push(id);
      }
      log(s, `6316 delete user="${me}" ids=[${ids}] -> ${deleted.length} removed (flag=${flag})`);
      if (deleted.length > 0) s.send(6317, build6317(flag, deleted));
    },
    // 6307 [u8 id] 禮物/當前頁籤開信 → 6306/6308 內容
    6307: (_op, p, s) => {
      openMail(s, p.length >= 1 ? p[0] & 0xff : -1, s._userName ?? '');
    },
    // 6305（r75 定案）[u32 id] 訊息頁籤開信（sub_7B3720 庫 1376 記錄首 dword=id）→ 6306/6308
    6305: (_op, p, s) => {
      const id = p.length >= 4 ? new DataView(p.buffer, p.byteOffset, 4).getUint32(0, true) : -1;
      openMail(s, id, s._userName ?? '');
    },
    // 6309（r75 定案）[u32 id] 領禮（button_receive_gift）→ claimed 落庫＋5202 [0][id]；
    //   非禮物信/未知 id → 不回（5202 flag!=0 為 client 靜默忽略路徑）
    6309: (_op, p, s) => {
      const me = s._userName ?? '';
      const id = p.length >= 4 ? new DataView(p.buffer, p.byteOffset, 4).getUint32(0, true) : -1;
      const m = id >= 0 ? mailById(id, me) : undefined;
      if (!m || !m.gift) { log(s, `6309 claim rejected id=${id} user="${me}" (no gift mail)`); return; }
      store.claimMail(m.id);
      log(s, `6309 claim id=${m.id} user="${me}" -> 5202(0)`);
      s.send(5202, build5202(0, m.id));
    },
    // 6310（r75 定案）寫信發送（button_new_message → 撰寫視窗送出）：
    //   [u8 kind][char15 to][char21 title][u16 len][char text[len]]
    //   → mails 落庫（sender=_userName）；收件人在線 → 推 6314 新信通知（41B）
    6310: (_op, p, s) => {
      const me = s._userName ?? '';
      if (p.length < 39) { log(s, `6310 short ${p.length}B — ignored`); return; }
      const to = cstr(p, 1, 15);
      const title = cstr(p, 16, 21);
      const len = p[37] | (p[38] << 8);
      const text = new TextDecoder().decode(p.subarray(39, Math.min(39 + len, p.length)));
      const id = store.insertMail(me, title, text, to || undefined);
      if (id === -1) { log(s, `6310 compose rejected user="${me}" — mails box full (255) (r104)`); return; }
      log(s, `6310 compose id=${id} from="${me}" to="${to}" title="${title}" ${text.length}ch`);
      const peer = to ? onlineSession(to) : undefined;
      if (peer) {
        peer.send(6314, build6314({ id, from: me, title, text }, 1));
        log(s, `6310 notify online recipient "${to}" -> 6314`);
      }
    },
    // 6065（空）6773 清單 ACK — 記錄
    6065: (_op, p, s) => log(s, `6065 list ACK ${p.length}B`),
    // 6727（r75/r93）[u32 id] 公會邀請信頁籤開信（sub_7B3CE0 庫 1384）→ **6728** subkind6
    //   內容載體（kind=2 club mail；u16 len + char text）——非公會信/未知 id → 不回
    6727: (_op, p, s) => {
      const id = p.length >= 4 ? new DataView(p.buffer, p.byteOffset, 4).getUint32(0, true) : -1;
      const m = id >= 0 ? store.clubMailById(id) : undefined;
      if (!m) { log(s, `6727 open unknown club mail id=${id} — no reply`); return; }
      log(s, `6727 open club mail id=${m.id} club=${m.clubId} -> 6728`);
      s.send(6728, build6728(m));
    },
    // 6729（CLUBMAIL_ACCEPT）[char16] 公會邀請信回覆（接受）——r92 訂正：非「刪除」
    // （附錄 C＋row 1701 button_stinvite_ok）；char16 定寬解碼；MVP 記錄不回（接受後的
    // S→C 反應無 RE 證據——零發明，留實機錄包）
    6729: (_op, p, s) => {
      const name = p.length >= 1 ? cstr(p, 0, 16) : '';
      log(s, `6729 guild-invite accept "${name}"`);
    },
  };
}
