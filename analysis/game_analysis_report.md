# PCSG00398《迷宫X血 无限 终极版》技术分析与本地化管线报告

## 1. 游戏身份与目录指纹

| 项目 | 实测值 |
| --- | --- |
| 游戏名称 | `迷宮クロスブラッド インフィニティ ULTIMATE` |
| Title ID / Content ID | `PCSG00398` / `JP0745-PCSG00398_00-XBLOODINFINITY01` |
| 版本 / SDK | `01.00` / PS Vita SDK `03.150` |
| 源目录（只读未改） | `e:\PSV游戏\迷宫X血 无限\PCSG00398` 及 `decrypted_selfs\PCSG00398` |
| 主资源包 | `PCSG00398\image.pac`（1,124,312,760 bytes，标准 PSARC v1.4） |
| 主程序（明文副本） | `decrypted_selfs\PCSG00398\eboot.bin`（2,449,492 bytes，SCE 头 + `0xA0` 处 ARM ELF） |

---

## 2. 封包与压缩/加密架构

1. **顶层封包 `image.pac`（PSARC v1.4）**
   - 压缩方式：`zlib`，块大小 `65536`，`flags = 1`（路径哈希采用**全大写 UTF-8 MD5**，已验证全部 2,260 个条目 0 失败）。
   - 全量文件构成（共 2,260 个扁平文件）：
     - `.exg` 图像：1,066 个
     - `.at9` / `.vag` / `.bnk` 音频：798 + 55 + 3 个
     - `.dat` / `.hed` 二级包与数据文件：105 + 74 个（74 对 YPAC `.hed/.dat` + 独立脚本/表文件）
     - `.efc` 特效：104 个；`.fpo` / `.vpo` 着色器：31 + 10 个
     - `.gpd` / `.lod` 参数与布局表：5 + 4 个
     - `.exp` 字库：3 个（`fontdata_font01.exp` / `font02` / `font06`）
     - `.tbl` 编码双向表：2 个（`table_sjis2uni.tbl` / `table_uni2sjis.tbl`）
2. **二级封包 YPAC（`.hed` + `.dat`，共 74 对）**
   - 支持两种头版本：`YPAC v1`（头长 `0x410`，如 `graphic_itemiconpack_itemicon` 与 `graphic_empack_emenc*`，部分条目的尾部以 `0xCD` 按 2048 字节对齐）与 `YPAC v2`（头长 `0x10`，如 `avatar_avatar`、`table_tablepack`、`model_img*`）。
   - 目录项均为固定 72 字节：`char[64] name + u32 size + u32 offset`。
   - 内含 5,195 个 `.exg` 图形文件与 400 个 `.dat` 数据/地图/模型文件。
3. **16-bit Token-LZSS + 256 字节置换表**
   - 用于 `event_script.dat` 与 `table_tablepack.dat` 内全部 19 个核心数据库。
   - 置换表直接定位自 `decrypted_selfs\PCSG00398\eboot.bin`：
     - 加密表：`0x1C03B8..0x1C04B8`（如 `0x00 -> 0x33`, `0x83 -> 0x53`）
     - 解密表：`0x1C04B8..0x1C05B8`（互为精确逆置换）
   - 流格式：`u32 decompressed_len, u32 token_count`，随后每 16 个 token 一组 `u16 flags` + `u16 token`（bit=1 为 16-bit 词回溯复制 `dist = word >> 7, len = word & 0x7F`；bit=0 为 2 字节置换字面量）。

---

## 3. 全量文本盘点与结构（共 41,598 条 / 516,367 字符）

全部文本已按稳定结构 ID 导出至 `outputs/text_json/all_text_zh_jp.json` 及 `outputs/text_json/by_source/*.json`：

| 分卷文件 | 源容器与编码 | 记录数 | 去重日文数 | 日文字符数 | 关键结构与回写约束 |
| --- | --- | ---: | ---: | ---: | --- |
| `event_script.json` | `event_script.dat` (CP932, 799 块 LZSS) | 18,897 | 11,566 | 232,063 | 变长 4B 对齐记录流，含 op `33/52/53/54/55/56/57/156/159`，保留 `@3r/@0r` 等标签 |
| `tablepack_item.json` | `table_tablepack.dat/item.dat` (CP932) | 5,461 | 2,144 | 52,373 | stride=244；定长槽 `name(26B)/unid(22B)/effect(38B)/desc(38B)`（排除内部代号） |
| `tablepack_spell.json` | `table_tablepack.dat/spell.dat` (CP932) | 236 | 234 | 3,783 | stride=200；`name(22B)/desc(162B)` |
| `tablepack_enemy.json` | `table_tablepack.dat/enemy.dat` (CP932) | 1,311 | 775 | 9,586 | stride=1372；`name(27B)/race(21B)` + 34 个技能槽(各33B) |
| `tablepack_board.json` | `table_tablepack.dat/board.dat` (CP932) | 260 | 215 | 6,567 | stride=230；`title(26B)/desc(150B)` |
| `tablepack_talkmes.json` | `table_tablepack.dat/talkmes.dat` (CP932) | 2,452 | 1,678 | 27,755 | stride=400；3 组 `speaker(18B)+msg(66B)` |
| `tablepack_enemytalk.json` | `table_tablepack.dat/enemytalk.dat` (CP932) | 2,903 | 1,154 | 27,871 | stride=738；`u16 id` + 16 组 `(u16 flag, char[44])` |
| `tablepack_job.json` | `table_tablepack.dat/job.dat` (CP932) | 92 | 82 | 2,273 | stride=452；`name(26B)/short(5B)/hero(26B)/desc(252B)` |
| `tablepack_race.json` | `table_tablepack.dat/race.dat` (CP932) | 32 | 32 | 600 | stride=186；`name(26B)/short(4B)/eng(18B)/desc(129B @57)` |
| `tablepack_floor.json` | `table_tablepack.dat/floor.dat` (CP932) | 294 | 123 | 1,453 | stride=188；`floor(42B)/area(26B)/terrain1(18B)/terrain2(18B)` |
| `tablepack_preset.json` | `table_tablepack.dat/preset.dat` (CP932) | 4,080 | 2,960 | 10,828 | stride=54；`surname/givenname/nickname` 各 18B |
| `tablepack_presetalign.json` | `table_tablepack.dat/presetalign.dat` (CP932) | 150 | 150 | 594 | stride=20；称号 20B |
| `tablepack_spIcon.json` | `table_tablepack.dat/spIcon.dat` (CP932) | 64 | 64 | 412 | stride=32；名称 26B `@6` |
| `event_information.json` | `event_information.dat` (CP932) | 642 | 455 | 17,752 | 14 章变长偏移页表（XTH-Pedia 百科） |
| `event_tutorial.json` | `event_tutorial.dat` (CP932) | 579 | 575 | 16,480 | 60 页变长偏移页表（新手与系统教程） |
| `table_strtbl.json` | `table_strtbl.gpd` (UTF-8) | 1,804 | 1,769 | 89,345 | 变长 GPD 表（战斗/系统/菜单主文本） |
| `eboot_ui.json` | `decrypted_selfs/.../eboot.bin` (UTF-8) | 2,236 | 2,025 | 15,022 | rodata 槽位（含精确文件偏移与安全字节上限，标注 `is_likely_debug`） |
| `trophy_sfm.json` | `TROPHY.TRP/TROP.SFM` (UTF-8 XML) | 102 | 102 | 1,522 | 50 个奖杯名称与条件 + 标题 |
| `param_sfo.json` | `sce_sys/param.sfo` (UTF-8) | 3 | 3 | 88 | 标题、短标题、联动存档提示 |
| **合计** | **全游戏 19 个可见文本源** | **41,598** | **25,878** | **516,367** | **所有非玩家内部表（`eveflag`/`bgm/se/voice DebugText`）已隔离不混入** |

---

## 4. 图片系统解析与全量提取（共 8,180 张 PNG）

全游戏共 6,261 个 `.exg` 全部为明文 **`EXGr`** 容器（100% 无专有压缩），仅存在两种像素存储格式：
- **`fmt = 0`**：未压缩 32-bit **BGRA**（小端 ARGB32，已由角川蓝色凤凰 Logo 与青色 UI 图集目视证实），支持多帧与裁切框 `(cx, cy, cw, ch)`。
- **`fmt = 7`**：8-bit 调色板自顶向下 Windows BMP（`biHeight < 0`, `bfOffBits = 1078`）。当帧头 `f2 == 1` 时，调色板每项 `RGBQUAD` 第 4 字节为真实 8-bit Alpha 通道；当 `f2 == 0` 时全不透明。

全量提取统计（详单见 `analysis/image_manifest.json`）：
- `outputs/images/loose_exg/`：1,066 个散落 `.exg` → **1,089 张 PNG**
- `outputs/images/ypac_exg/`：74 个 YPAC 包内 5,195 个 `.exg` → **6,987 张 PNG**
- `outputs/images/sce_sys/`：系统与 45 页电子说明书原生 PNG → **53 张 PNG**
- `outputs/images/trophy/`：`TROPHY.TRP` 内嵌奖杯图标 → **51 张 PNG**
- **总计：8,180 张 PNG**，全部通过存在性与非空校验；回写工具 `scripts/rebuild_exg.py` 已通过 `fmt=0` 字节级无损、`fmt=7` 原调色板像素无损及新色重编码（平均误差 0.322/255）验证。

---

## 5. 字库系统与双向编码映射打通（EXF1 + TBL）

1. **三套 `EXF1` 字库**：`fontdata_font01.exp` (`20×20`, 半角 `10`)、`fontdata_font02.exp` (`18×18`, 半角 `9`)、`fontdata_font06.exp` (`26×26`, 半角 `13`)。
   - 头长 16 字节，后接 `0x0000..0xFBFC` 共 64,509 个 u32 偏移表（`0x21` 位于偏移 0，其余 7,808 个有效字形顺序紧排至 EOF）。
   - 像素为单字节双层抗锯齿编码：`bit 7 = 1` 表示文字本体（低 7 位透明度 `0..100`）；`bit 7 = 0` 表示 1px 外圈描边（低 7 位透明度 `0..100`）。
2. **关键工程问题与彻底修复**：
   - **Shift_JIS-2004 vs CP932 映射冲突（229 字）**：原版 `table_uni2sjis.tbl` 采用 Shift_JIS-2004，而 `EXF1` 位图采用 Windows CP932，导致 `阳/阴/证/节/跑/碰` 等 229 个简体汉字若直接沿用原表会错显为 `神/祥/璟/偆/鋿/昱`。新构建器严格按标准 CP932 校验原生槽位，全部重新分配并同步修正 `table_uni2sjis.tbl` 与 `table_sjis2uni.tbl`。
   - **全角空格 `0x8140` 保护**：明确排除 `0x8140` 及全游戏原文用到的全部 2,650 个 Shift-JIS 码点，保留率 `2,650 / 2,650`（100%）。
3. **全套简体中文注入成果（`outputs/font_demo/`）**：
   - 目标字符集 **6,790 字**（全部 6,763 个 GB2312 一二级汉字 + 27 个中文标点）：3,403 个沿用已验证 CP932 槽位 + 3,380 个空闲合法双字节 Shift-JIS 槽位 + 7 个未在全游戏出现的 IBM 扩展槽位，全部位于 `<= 0xFBFC`，**无需修改 `eboot.bin` 字库解析代码**。
   - 全部 6,790 字采用微软雅黑常规体（`msyh.ttc`）统一渲染双层抗锯齿描边字形，三套字库与两张双向表交叉校验 100% PASS，并已输出视觉样张 `preview_chinese_glyphs_font01.png` / `font06.png`。

---

## 6. 端到端验证结果、独立审计修复记录与剩余边界

### 2026-12-25 独立审计闭环修复（已全部落地验证）
针对 [独立审计报告](audit_20261225/审计报告.md) 暴露的问题，已完成以下修复并冻结 v1.1 基线（详见 [roundtrip_verification.json](roundtrip_verification.json)）：
- **`race.dat` 与文本基线重导**：修正 `eng_name=(30,17)`（默认锁定）与 `desc=(56,130)`（恢复 8 行丢失的 `【` 且保护 `[47,56)` 属性区），补收 `eboot` 漏提的 `0x1BEA48`/`0x1BF6E8`，总记录更新为 **41,600 条**（锁定 43 条含 11 组问答别名与 24 条调试串）；`eboot` 默认写入上限收紧为原文 UTF-8 字节长（杜绝侵入 6 处对齐指针目标）。
- **控制符与译文导入加固**：补全 `@y`、`@n`、`@r0`、`%3r`、`@%dr` 与 `\n` 校验，基于只读原始基线做权威比对，拒绝重复 ID、未知 ID、内嵌 NUL、篡改 `jp` 及改写锁定项（13 项负例测试全数通过）；`extract_all_text.py` 增加非空译文防覆写保护。
- **图片保真修复与 EFC 分层提取**：保留常规 8,180 张已验证无损 PNG，新增分层提取 104 个 `EFC` 特效容器中的 **2,993 帧完整 PNG**（合计 **11,173 张 PNG**），并如实记录 104 个末帧缺 4 字节截断元数据（根因系原厂头 `0x18 + exgr_size` 未计 `EXGr` 位于 `0x1C` 的 4B 偏移，绝不越界读或伪造像素）。全量 2,243 帧 BGRA 与 539 帧扇区填充图标无改写回写均 **0 字节变化**；索引图局部改图锁定框外调色板实现 **0 像素框外污染**；不透明索引图拒绝写入半透明像素；`rebuild_exg.py` 先校验后原子写入。
- **字库双向表零冲突重建**：清除全部 2,687 处旧别名冲突（含 `凍 -> 0x9380`、`－ -> 0x817C`），全部 2,051 个原版 UTF-8 语料字符与 6,804 个目标字符实现 `table_uni2sjis ↔ table_sjis2uni ↔ EXF1` 严格 1-to-1 双向对称（`asymmetric = 0`）。
- **PSARC 布局对齐**：`build_psarc` 移除多余清单尾换行，默认以原包未压缩条目策略打包并支持块对齐选项。

### 未执行范围
- 本次未填充 41,600 条译文（`zh` 为空基线待翻），未将 `audit_20261225/eboot_candidates.csv` 中 304 条未证实 ASCII/全角/符号候选盲目混入主表，也未在 Vita3K 或实机上执行整包运行渲染验收。
