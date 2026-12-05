// Room/lobby state (spec §9.3.0/9.3.1; MVP in-memory model).
import type { TcpSession } from '../transport/tcpSession.ts';
import { config } from '../config.ts';

export interface RoomMember {
  name: string;
  team: number;           // iTeamID 0/1
  chief: boolean;         // iChief
  ready: boolean;         // iReady
  newMail: number;        // u16
  actGate: number;        // u16（user+710；byte==0 禁碰撞路徑動作）
  sex: number;            // btUserSex u8
  inPCRoom: number;       // btInPCRoom u8
  level: number;          // iLevel
  iClass: number;         // iClass 1..8 → T_INFO_DATA_529..536
  unknown1: number;       // user[173] stored-only
  position: number;       // iPosition → T_INFO_DATA_317..323
  charType: number;       // iCharacterType user[6]
  face: number;           // iFace user[7]
  height: number;         // iHeight user[8] (cm, scale=height/100)
  items: number[];        // itemCount N + itemIDs
  clubNum: number; emblemNum: number; clubGrade: number; uniformNum: number;
  clubName: string;       // [17]
  missions: number[];     // Mission1..6
  clubLogo: number; slotNum: number; unknown2: number; titleID: number;
  pcbangItemType: number; pcbangItemID: number;
  // 6030 record fields (113B)
  boostCount: number;     // u8 user+712
  boostFlag: number;      // u8 user+713
  eventFlag: number;      // u32 user[179] (1 → call_event_xmas)
  mailCount: number;      // u32 user[5]
  abilities: number[];    // 14×u32 user[13..26] → self echo state+4096..
  // 6030 slot dwords — wire order v33,v35,v34,v32,v36 =
  // +186 slot3, +186 slot4, +202 slot0, +202 slot1, +202 slot2
  slot186_3: number; slot186_4: number;
  slot202_0: number; slot202_1: number; slot202_2: number;
  loaded: boolean;        // 9100 載入完成（比賽 loading 階段）
}

export function defaultMember(name: string, team: number, chief: boolean): RoomMember {
  return {
    name, team, chief, ready: chief,
    newMail: 0, actGate: 1, sex: 1, inPCRoom: 0,
    level: 1, iClass: 1, unknown1: 0, position: 1,
    charType: 0, face: 0, height: 180, items: [],
    clubNum: 0, emblemNum: 0, clubGrade: 0, uniformNum: 0,
    clubName: '', missions: [0, 0, 0, 0, 0, 0],
    clubLogo: 0, slotNum: 0, unknown2: 0, titleID: 0,
    pcbangItemType: 0, pcbangItemID: 0,
    boostCount: 0, boostFlag: 0, eventFlag: 0, mailCount: 0,
    abilities: [10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 0, 0],
    slot186_3: 0, slot186_4: 0, slot202_0: 0, slot202_1: 0, slot202_2: 0,
    loaded: false,
  };
}

export interface Room {
  roomKey: number;
  title: string;          // [33]
  pwd: string;            // [17]
  mapName: string;        // [17]
  roomNo: number;         // 列表顯示房號
  mode: number;           // 建房對話框 +220（3005 wire）
  levelLimit: number;     // +272（3005 wire）
  capacity: number;       // 6/10
  specialState: number;   // v109[42]
  listIcon: number;       // v109[40]
  state1: number; state2: number;   // v109[18] lo/hi
  f66: number; f70: number; f74: number; f83: number; f87: number; f89: number; // 4010 stored-only
  subMode: number;        // →state+1190（capacity 6→1、10→2）
  matchState: 'idle' | 'loading' | 'playing';  // §13.4 item 7 比賽流狀態機
  matchKeys: [number, number, number];         // 8304 事件記錄 [a][b][c]（r66 語義＝遊戲內事件 push；MVP 值為無害 no-op 占位）
  members: Map<string, RoomMember>;
  sessions: Set<TcpSession>;
}

export type BroadcastFn = (s: TcpSession, opcode: number, payload: Uint8Array) => void;

export class RoomManager {
  rooms = new Map<number, Room>();
  /** session → 暫存屬性（userName / 所在房） */
  private meta = new WeakMap<TcpSession, { userName?: string; roomKey?: number }>();
  nextRoomKey = 1;
  nextRoomNo = 1;
  private _bc: BroadcastFn;
  /** r51: match-frame tap（matchState==='playing' 的 broadcast 鏡像；觀戰 9005 用） */
  onMatchFrame: ((opcode: number, payload: Uint8Array) => void) | null = null;
  /** r64: 比賽幀錄製（playing 期間 broadcast 鏡像；8499 結束時經 onMatchEnd 落
   *  match_results.replay_blob——store.recordMatchResult；異常結束由 handler 棄錄）。 */
  private matchRecord = new Map<Room, { op: number; payload: Uint8Array; time: number }[]>();
  /** r64: 比賽結束 hook（lobby 8499 解析 a/b 後呼叫；index.ts 接 store.recordMatchResult）。 */
  onMatchEnd: ((info: { roomKey: number; mode: number; a: number; b: number; half: number;
    frames: { op: number; payload: Uint8Array }[] }) => void) | null = null;
  /** r81 P2-12: 斷線幽靈註冊表（userName → roomKey）——比賽中 TCP 斷線的成員保留席位，
   *  3001 同名 rejoin 接回（tryRejoin）；逾時/清理由 lobby.ts ghost timer 驅動。 */
  ghosts = new Map<string, number>();
  constructor(broadcast: BroadcastFn) { this._bc = broadcast; }

  metaOf(s: TcpSession) {
    let m = this.meta.get(s);
    if (!m) { m = {}; this.meta.set(s, m); }
    return m;
  }
  setUserName(s: TcpSession, name: string): void { this.metaOf(s).userName = name; }
  roomOf(s: TcpSession): Room | null {
    const k = this.metaOf(s).roomKey;
    return k !== undefined ? (this.rooms.get(k) ?? null) : null;
  }

  createRoom(s: TcpSession, title: string, pwd: string, mapName: string,
             mode: number, levelLimit: number, capacity = 8): Room | null {
    const name = this.metaOf(s).userName;
    if (!name || this.roomOf(s)) return null;
    const room: Room = {
      roomKey: this.nextRoomKey++, title, pwd, mapName,
      roomNo: this.nextRoomNo++, mode, levelLimit, capacity,
      specialState: 0, listIcon: 0, state1: 0, state2: 0,
      f66: 0, f70: 0, f74: 0, f83: 0, f87: 0, f89: 0,
      subMode: capacity <= 6 ? 1 : 2,
      matchState: 'idle', matchKeys: [0, 0, 0],
      members: new Map(), sessions: new Set(),
    };
    room.members.set(name, defaultMember(name, 0, true));
    room.sessions.add(s);
    this.rooms.set(room.roomKey, room);
    this.metaOf(s).roomKey = room.roomKey;
    return room;
  }

  joinRoom(s: TcpSession, roomKey: number, spectate: boolean): Room | null {
    const name = this.metaOf(s).userName;
    if (!name) return null;
    if (this.roomOf(s)) this.leave(s);            // 換房先離開（無廣播——client 正常流程先送 6069）
    const room = this.rooms.get(roomKey);
    if (!room || room.matchState !== 'idle') return null;   // 比賽中不可加入（MVP）
    if (!spectate && room.members.size >= room.capacity) return null;
    // r79 P1-10：觀戰者（3007 spectate=1，client layer+161==2）**只進 sessions 不進 members**——
    // 名冊 6301/ready 閘/startMatch/memberLoaded 全以 members 為準，觀戰者不參賽不佔位；
    // 房況廣播（6017/6030/5002）仍達觀戰者（room.sessions）。
    if (!spectate) {
      const team = [...room.members.values()].filter((m) => m.team === 0).length <=
                   [...room.members.values()].filter((m) => m.team === 1).length ? 0 : 1;
      room.members.set(name, defaultMember(name, team, false));
    }
    room.sessions.add(s);
    this.metaOf(s).roomKey = roomKey;
    return room;
  }

  /** 離開房間。回傳 room（解散後仍回傳參考供廣播 kind4）與被移交房主名。 */
  /** r81 P2-12: 斷線分離（ghost 前置）——僅拆 session↔房連結，**保留成員席位與 loaded/ready**；
   *  與 leave 的差別＝members 不動、不觸發房主移交/解散。 */
  detach(s: TcpSession): Room | null {
    const room = this.roomOf(s);
    if (room) { room.sessions.delete(s); this.metaOf(s).roomKey = undefined; }
    return room;
  }

  /** r81: 幽靈名單＝members 中沒有任何 live session 綁定者（依 room.sessions 的 meta userName）。 */
  ghostNames(room: Room): string[] {
    return [...room.members.keys()].filter((n) =>
      ![...room.sessions].some((sess) => this.metaOf(sess).userName === n));
  }

  markGhost(name: string, room: Room): void { this.ghosts.set(name, room.roomKey); }

  /** r81: 3001 同名 rejoin——ghost 註冊表有該名且席位仍在 → 重新綁 session↔房並回傳房；
   *  失敗（無 ghost/房已滅）→ 清註冊回 null。 */
  tryRejoin(s: TcpSession, name: string): Room | null {
    const k = this.ghosts.get(name);
    const room = k !== undefined ? this.rooms.get(k) : undefined;
    if (!room || !room.members.has(name) || this.roomOf(s)) {
      if (k !== undefined && !room) this.ghosts.delete(name);
      return null;
    }
    room.sessions.add(s);
    this.metaOf(s).roomKey = room.roomKey;
    this.ghosts.delete(name);
    return room;
  }

  /** r81: 以名除名（ghost sweep 用——沒有 live session 可走 leave）。
   *  房主移交/解散語義與 leave 相同；回傳 leftTeam 供 kind3 廣播。 */
  dropMember(roomKey: number, name: string): { room: Room | null; dissolved: boolean;
    newChiefName: string | null; leftTeam: number } {
    const room = this.rooms.get(roomKey);
    const team = room?.members.get(name)?.team ?? 0;
    if (!room || !room.members.has(name)) {
      return { room: null, dissolved: false, newChiefName: null, leftTeam: team };
    }
    room.members.delete(name);
    this.ghosts.delete(name);
    if (room.members.size === 0) {
      this.rooms.delete(roomKey);
      return { room, dissolved: true, newChiefName: null, leftTeam: team };
    }
    let newChiefName: string | null = null;
    if (![...room.members.values()].some((x) => x.chief)) {
      const next = [...room.members.values()][0];
      next.chief = true;
      newChiefName = next.name;
    }
    return { room, dissolved: false, newChiefName, leftTeam: team };
  }

  leave(s: TcpSession): { room: Room | null; dissolved: boolean; newChiefName: string | null } {
    const m = this.metaOf(s); const name = m.userName;
    const room = m.roomKey !== undefined ? this.rooms.get(m.roomKey) : undefined;
    if (!name || !room) return { room: null, dissolved: false, newChiefName: null };
    room.members.delete(name);
    room.sessions.delete(s);
    m.roomKey = undefined;
    if (room.members.size === 0) {
      this.rooms.delete(room.roomKey);
      return { room, dissolved: true, newChiefName: null };
    }
    // 房主移交：任取剩餘第一人（§13.4 item 6 MVP）
    let newChiefName: string | null = null;
    if (![...room.members.values()].some((x) => x.chief)) {
      const next = [...room.members.values()][0];
      next.chief = true;
      newChiefName = next.name;
    }
    return { room, dissolved: false, newChiefName };
  }

  toggleReady(s: TcpSession): RoomMember | null {
    const room = this.roomOf(s);
    const name = this.metaOf(s).userName;
    if (!room || !name) return null;
    const mem = room.members.get(name);
    if (!mem || mem.chief) return null;            // 房主無準備 toggle
    mem.ready = !mem.ready;
    return mem;
  }

  // ---------- 比賽流狀態機（§13.4 item 7） ----------

  /** 6022 開賽檢查：房主 + 全員準備。通過 → loading；回傳錯誤訊息或 null。 */
  startMatch(s: TcpSession): string | null {
    const room = this.roomOf(s);
    const name = this.metaOf(s).userName;
    if (!room || !name) return 'no room';
    if (room.matchState !== 'idle') return 'match already started';
    const mem = room.members.get(name);
    if (!mem?.chief) return 'not chief';
    for (const m of room.members.values()) {
      if (!m.chief && !m.ready) return 'not all ready';
    }
    room.matchState = 'loading';
    for (const m of room.members.values()) m.loaded = false;
    room.matchKeys = [room.roomKey, room.roomNo, room.members.size];
    return null;
  }

  /** 9100 載入完成：標記並回傳是否全員載入（loading→playing 轉移點）。 */
  memberLoaded(s: TcpSession): { all: boolean; room: Room | null } {
    const room = this.roomOf(s);
    const name = this.metaOf(s).userName;
    if (!room || !name || room.matchState !== 'loading') return { all: false, room: null };
    const mem = room.members.get(name);
    if (mem) mem.loaded = true;
    const all = [...room.members.values()].every((m) => m.loaded);
    if (all) {
      room.matchState = 'playing';
      this.matchRecord.set(room, []);   // r64: 開始錄製比賽幀
    }
    return { all, room };
  }

  /** 比賽結束/取消：回 idle、清 loaded。 */
  resetMatch(room: Room): void {
    room.matchState = 'idle';
    for (const m of room.members.values()) m.loaded = false;
  }

  /** r64: 取走（並清空）該房的比賽幀錄製——8499 結束路徑交 onMatchEnd；
   *  異常結束（6046 取消/比賽中離場）也可呼叫以棄錄、防 map 殘留。 */
  takeMatchRecord(room: Room): { op: number; payload: Uint8Array; time: number }[] {
    const rec = this.matchRecord.get(room) ?? [];
    this.matchRecord.delete(room);
    return rec;
  }

  changeTeam(s: TcpSession, team: number): RoomMember | null {
    const room = this.roomOf(s);
    const name = this.metaOf(s).userName;
    if (!room || !name) return null;
    const mem = room.members.get(name);
    if (!mem) return null;
    // r79 P1-10 RE 定案（§9.3.2）：button_teamchange 的 UI 閘＝開賽鎖 room+1853（sub_812240(1) 置 1），
    // **不是 ready**——客端換隊前只自查目標隊人數 `sub_834A00(1-team) < 3`（§9.3.2 Capstone）。
    // → ready 成員可換隊且 ready 持續（客端不送解除、顯示由 server 6017 kind2 權威驅動）；
    //   server 鏡像同一人數閘：目標隊 ≥ capacity/2（6 人房=3，與客端常數一致）→ 靜默拒絕。
    const perTeam = Math.ceil(room.capacity / 2);
    if ([...room.members.values()].filter((m) => m.team === (team & 1)).length >= perTeam) return null;
    mem.team = team & 1;
    return mem;
  }

  broadcast(room: Room, opcode: number, payload: Uint8Array = new Uint8Array(0), except?: TcpSession): void {
    if (room.matchState === 'playing' && !except) this.onMatchFrame?.(opcode, payload ?? new Uint8Array(0));
    if (room.matchState === 'playing' && !except) {
      const rec = this.matchRecord.get(room);
      if (rec) {
        rec.push({ op: opcode, payload: payload ?? new Uint8Array(0), time: Date.now() >>> 0 });
        if (rec.length > config.recordCap) rec.shift();   // cap：與觀戰 buffer 同（config.recordCap）
      }
    }
    for (const sess of room.sessions) {
      if (sess !== except) this._bc(sess, opcode, payload);
    }
  }
  sendTo(s: TcpSession, opcode: number, payload: Uint8Array): void {
    this._bc(s, opcode, payload);
  }
}
