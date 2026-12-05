# opnames — opcode 命名註冊表素材（附錄 C 產生器）

`FREESTYLE_PACKET_PROTOCOL.md` 附錄 C（opcode 全命名總表）的**唯一產生源**。重跑產生器即整段替換 MD 尾段，冪等。

| 檔案 | 內容 |
|---|---|
| `curated.py` | `CUR` dict：opcode → (名稱, 通道 T/P/O)。**752 op 唯一命名權威**（692 MD row-key 聯集＋server builders 補充：6110/6314/6317/76/3002/6047 等）。 |
| `opreg.json` | MD 全文表格解析出的 692 個 row-key（附錄 C 聯集來源；op → [name, …]）。 |
| `opbest.json` | 各 op 在 MD 表列的「最佳簡述」快取（§9/§10/§11/附錄 B；核心 op 由產生器內 `OVR` 覆寫）。 |
| `mods.json` | 97 個 server 具名 handler 的 op → 模組歸屬（room 35 / misc 14 / tournament 24 / auth 6 / friend 5 / mailbox 8 / guild 5；由 router 組合導出）。 |
| `generate_appendix_c.py` | 產生器：素材＋`OVR`（r79 定案語義：6020/6022/6046/3007/76/3002/6047）＋`SUBS`（C.1 34 枚舉族）→ 寫入 MD。內建 5 組斷言（MD 聯集⊆CUR、97 handlers⊆CUR、名稱唯一、C.1 載體存在、**server 發送 opcode⊆CUR** 動態 grep）＋同進程讀回驗證。 |

```bash
python3 server/opnames/generate_appendix_c.py
# → OK: appendix C regenerated — 752 rows / 752 ops / 34 families / 66 sent-ops named
```

更名流程：改 `curated.py`（或 `OVR` 簡述）→ 跑產生器 → 斷言全過即寫入 MD。新增 handler 時同步 `mods.json`；新 op 先補 `curated.py` 否則斷言 ⑤ 攔下。
