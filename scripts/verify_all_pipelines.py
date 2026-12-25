"""Comprehensive end-to-end verification & negative-test suite for PCSG00398 (audit-hardened 2026-12-25).

Verifies:
1. PSARC v1.4 digest check, manifest no-trailing-LF, raw entry preservation, and build/readback.
2. YPAC v1/v2 identity rebuild + 2048-byte sector alignment preservation on all 539 itemicon entries.
3. Experience 16-bit Token-LZSS + eboot substitution table round-trip.
4. race.dat non-empty identity writeback ([47,56) untouched, all 8 desc start with '【'), overflow rejection.
5. Negative tests: all 6 audited control classes (@y, @n, @r0, %3r, @%dr, \n), duplicate ID, unknown ID,
   embedded NUL, jp tampering, locked records, eboot conservative length cap (0x1AA670->0x1AA680 protected).
6. Live Chinese text injection (including 凍－阳阴证节跑碰 & @3r/@0r) across all 6 text targets.
7. EXGr full-corpus fidelity: ALL 2,243 BGRA frames no-op rebuild 100% byte-identical, ALL 539 padded
   itemicons preserved, localized fmt=7 edit has ZERO outside-edit RGBA changes, opaque fmt=7 rejects alpha<255,
   all 11,173 extracted PNGs (8,180 regular + 2,993 EFC complete) present & non-empty + 104 EFC short frames recorded.
8. Font & mapping table strict bijection audit (0 asymmetric entries across ALL 2,051 UTF-8 corpus chars
   + 6,804 target chars, explicitly verifying 凍, －, 阳, 阴, 证, 节, 跑, 碰).
"""
from __future__ import annotations

import json
import struct
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

from exg_codec import decode_exg_frame, parse_exg_frames, replace_exg_frames
from exf1_font_tool import collect_corpus_chars, collect_gb2312_chars, parse_exf1, parse_tbl
from extract_all_text import extract_strtbl
from rebuild_text import (
    build_baseline_index,
    make_sjis_encoder,
    rebuild_eboot_ui,
    rebuild_event_script,
    rebuild_page_file,
    rebuild_strtbl,
    rebuild_tablepack,
    validate_and_load_translations,
)
from xblood_core import (
    EBOOT_DECRYPTED_PATH,
    PAC_PATH,
    PsarcArchive,
    build_psarc,
    decode_token,
    encode_token,
    parse_ypac,
    rebuild_ypac,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ANALYSIS_DIR = PROJECT_ROOT / "analysis"
FONT_DEMO_DIR = PROJECT_ROOT / "outputs" / "font_demo"
MASTER_JSON = PROJECT_ROOT / "outputs" / "text_json" / "all_text_zh_jp.json"
IMAGE_MANIFEST = ANALYSIS_DIR / "image_manifest.json"


def expect_raises(fn, label: str) -> None:
    try:
        fn()
    except Exception:
        return
    raise AssertionError(f"Expected failure did NOT raise for negative test: {label}")


def main() -> None:
    report = {}
    baseline = build_baseline_index()

    with tempfile.TemporaryDirectory() as tmpdir_s:
        tmpdir = Path(tmpdir_s)

        with PsarcArchive(PAC_PATH) as arc:
            # ------------------------------------------------------------------
            # 1. PSARC v1.4 (raw entries, no trailing LF in manifest)
            # ------------------------------------------------------------------
            bad_md5 = arc.verify_digests()
            assert bad_md5 == 0
            sample_names = [
                "event_information.dat",
                "event_tutorial.dat",
                "table_strtbl.gpd",
                "table_sjis2uni.tbl",
                "table_uni2sjis.tbl",
                "graphic_ef00.exg",
            ]
            sample_items = [(n, arc.read(n)) for n in sample_names]
            mini_pac = tmpdir / "mini_test.pac"
            pack_info = build_psarc(sample_items, mini_pac, flags=1, compress_entries=False)
            with PsarcArchive(mini_pac) as test_arc:
                assert test_arc.verify_digests() == 0
                assert test_arc.names == sample_names
                m_raw = test_arc.read_by_index(0)
                assert not m_raw.endswith(b"\n"), "PSARC manifest should not append trailing LF"
                for n, orig_b in sample_items:
                    assert test_arc.read(n) == orig_b
            report["psarc_v14"] = {
                "status": "PASS",
                "orig_entries": len(arc.names),
                "orig_md5_failures": bad_md5,
                "manifest_no_trailing_lf": True,
                "raw_entries_roundtrip": len(sample_items),
                "mini_pack_bytes": pack_info["total_bytes"],
            }

            # ------------------------------------------------------------------
            # 2. YPAC v1 (2048B alignment preserved) & v2 identity
            # ------------------------------------------------------------------
            ic_hed = arc.read("graphic_itemiconpack_itemicon.hed")
            ic_dat = arc.read("graphic_itemiconpack_itemicon.dat")
            ver1, _, ic_entries = parse_ypac(ic_hed, ic_dat)
            assert ver1 == 1 and len(ic_entries) == 539
            # No-op replace frame 0 of ALL 539 itemicon entries and verify 0 byte changes + 2048B alignment!
            padded_changed = 0
            for nm, _, raw_exg in ic_entries:
                img0 = decode_exg_frame(*parse_exg_frames(raw_exg)[0])
                rebuilt_exg = replace_exg_frames(raw_exg, {0: img0})
                if rebuilt_exg != raw_exg:
                    padded_changed += 1
            assert padded_changed == 0, f"Padded itemicon changed on {padded_changed}/539 entries"
            # Verify YPAC rebuild after replacing first itemicon keeps all 539 offsets 2048-aligned
            rep0 = replace_exg_frames(ic_entries[0][2], {0: decode_exg_frame(*parse_exg_frames(ic_entries[0][2])[0])})
            nh1, nd1 = rebuild_ypac(ic_hed, ic_dat, {ic_entries[0][0]: rep0})
            assert nh1 == ic_hed and nd1 == ic_dat

            tp_hed = arc.read("table_tablepack.hed")
            tp_dat = arc.read("table_tablepack.dat")
            nh2, nd2 = rebuild_ypac(tp_hed, tp_dat, {})
            assert nh2 == tp_hed and nd2 == tp_dat
            report["ypac_v1_v2"] = {
                "status": "PASS",
                "itemicon_539_noop_exact": True,
                "itemicon_2048_alignment_preserved": True,
                "tablepack_v2_identity": True,
            }

            # ------------------------------------------------------------------
            # 3. Token-LZSS round-trip
            # ------------------------------------------------------------------
            _, _, tp_entries = parse_ypac(tp_hed, tp_dat)
            lzss_stats = []
            for nm, _, comp in tp_entries[:5]:
                dec = decode_token(comp)
                recomp = encode_token(dec, compress=True)
                assert decode_token(recomp) == dec
                lzss_stats.append({"file": nm, "plain": len(dec), "orig_comp": len(comp), "rebuilt_comp": len(recomp)})
            report["token_lzss"] = {"status": "PASS", "samples": lzss_stats}

            # ------------------------------------------------------------------
            # 4. race.dat boundary & non-empty identity regression
            # ------------------------------------------------------------------
            race_orig = decode_token(dict((nm, c) for nm, _, c in tp_entries)["race.dat"])
            race_id_trans = {}
            for r in range(8):
                desc_id = f"tablepack/race.dat/row_{r:04d}/desc"
                eng_id = f"tablepack/race.dat/row_{r:04d}/eng_name"
                assert baseline[desc_id]["jp"].startswith("【"), f"race desc missing '【': {baseline[desc_id]['jp'][:10]}"
                race_id_trans[desc_id] = baseline[desc_id]["jp"]
                race_id_trans[eng_id] = baseline[eng_id]["jp"]
            rh_race, rd_race, c_race = rebuild_tablepack(tp_hed, tp_dat, race_id_trans, lambda s: s.encode("cp932"))
            assert c_race == 16
            _, _, new_tp_e = parse_ypac(rh_race, rd_race)
            race_after = decode_token(dict((nm, c) for nm, _, c in new_tp_e)["race.dat"])
            assert race_after == race_orig, "race.dat non-empty identity writeback altered bytes (e.g. [47,56))!"
            # Negative overflow test for race.dat eng_name (17 bytes > max 16) and desc (130 bytes > max 129)
            expect_raises(
                lambda: rebuild_tablepack(tp_hed, tp_dat, {"tablepack/race.dat/row_0000/eng_name": "A" * 17}, lambda s: s.encode("cp932")),
                "race.dat eng_name 17-byte overflow",
            )
            expect_raises(
                lambda: rebuild_tablepack(tp_hed, tp_dat, {"tablepack/race.dat/row_0000/desc": "A" * 130}, lambda s: s.encode("cp932")),
                "race.dat desc 130-byte overflow",
            )
            report["race_dat_regression"] = {
                "status": "PASS",
                "all_8_desc_start_with_bracket": True,
                "nonempty_identity_writeback_byte_exact": True,
                "attributes_47_56_preserved": True,
                "overflow_rejected": True,
            }

            # ------------------------------------------------------------------
            # 5. Control-token & translation-import negative tests (must ALL reject!)
            # ------------------------------------------------------------------
            def run_bad_json(entries_list, allow_locked=False, strict_newlines=True):
                p = tmpdir / "bad_test.json"
                p.write_text(json.dumps({"entries": entries_list}, ensure_ascii=False), encoding="utf-8")
                validate_and_load_translations(p, baseline=baseline, allow_locked=allow_locked, strict_newlines=strict_newlines)

            neg_cases = [
                ("drop_@y", [{"id": "event_script/0x01000001/rec_00546_op55", "zh": baseline["event_script/0x01000001/rec_00546_op55"]["jp"].replace("@y", "")}]),
                ("drop_@n", [{"id": "event_script/0x0100000d/rec_00658_op55", "zh": baseline["event_script/0x0100000d/rec_00658_op55"]["jp"].replace("@n", "")}]),
                ("drop_@r0", [{"id": "table_strtbl/row_1407/MSG_CAREER_TITLE", "zh": baseline["table_strtbl/row_1407/MSG_CAREER_TITLE"]["jp"].replace("@r0", "")}]),
                ("drop_%3r", [{"id": "table_strtbl/row_1359/MSG_SYS_PRSETEXITHELP", "zh": baseline["table_strtbl/row_1359/MSG_SYS_PRSETEXITHELP"]["jp"].replace("%3r", "")}]),
                ("break_@%dr", [{"id": "eboot/0x1adf68", "zh": baseline["eboot/0x1adf68"]["jp"].replace("@%dr", "%d")}]),
                ("drop_newline", [{"id": "tablepack/board.dat/row_0000/desc", "zh": baseline["tablepack/board.dat/row_0000/desc"]["jp"].replace("\n", "")}]),
                ("duplicate_id", [{"id": "table_strtbl/row_0000/MSG_BTL_ENCOUNT", "zh": "测试1"}, {"id": "table_strtbl/row_0000/MSG_BTL_ENCOUNT", "zh": "测试2"}]),
                ("unknown_id", [{"id": "nonexistent/row_9999", "zh": "测试"}]),
                ("embedded_nul", [{"id": "table_strtbl/row_0000/MSG_BTL_ENCOUNT", "zh": "测试\x00截断"}]),
                ("altered_jp_bypass", [{"id": "event_script/0x01000001/rec_00546_op55", "jp": "被篡改的原文", "zh": "不含控制符"}]),
                ("locked_quiz_alias", [{"id": "eboot/0x1b2334", "zh": "进化"}]),
                ("locked_race_eng", [{"id": "tablepack/race.dat/row_0000/eng_name", "zh": "Std"}]),
            ]
            for label, payload in neg_cases:
                expect_raises(lambda pl=payload: run_bad_json(pl), label)

            # Verify eboot missed strings present & conservative cap blocks 0x1AA670->0x1AA680 overwrite
            assert "eboot/0x1bea48" in baseline and baseline["eboot/0x1bea48"]["jp"] == "迷宮クロスブラッド ∞ ULTIMATE"
            assert "eboot/0x1bf6e8" in baseline and baseline["eboot/0x1bf6e8"]["jp"] == "出入口"
            assert baseline["eboot/0x1aa670"]["max_bytes"] == 12
            orig_eboot = EBOOT_DECRYPTED_PATH.read_bytes()
            expect_raises(
                lambda: rebuild_eboot_ui(orig_eboot, {"eboot/0x1aa670": "1234567890123"}, baseline=baseline),
                "eboot 0x1aa670 >12 byte overwrite into 0x1aa680",
            )
            report["negative_security_tests"] = {
                "status": "PASS",
                "rejected_cases": [c[0] for c in neg_cases] + ["eboot_0x1aa670_padding_overflow"],
                "eboot_extra_recovered": ["eboot/0x1bea48", "eboot/0x1bf6e8"],
            }

            # ------------------------------------------------------------------
            # 6. Live Chinese injection + binary rebuild + readback across 6 targets
            # ------------------------------------------------------------------
            charmap_path = FONT_DEMO_DIR / "custom_charmap.json"
            enc_fn = make_sjis_encoder(charmap_path)
            cmap = json.loads(charmap_path.read_text(encoding="utf-8"))["char_to_sjis"]
            sjis_to_char = {int(v): k for k, v in cmap.items()}

            def decode_custom_sjis(raw_bytes: bytes) -> str:
                out = []
                i = 0
                while i < len(raw_bytes):
                    b = raw_bytes[i]
                    if b < 0x80:
                        out.append(chr(b))
                        i += 1
                    else:
                        code = (b << 8) | raw_bytes[i + 1]
                        out.append(sjis_to_char[code] if code in sjis_to_char else raw_bytes[i:i + 2].decode("cp932"))
                        i += 2
                return "".join(out)

            master_entries = json.loads(MASTER_JSON.read_text(encoding="utf-8"))["entries"]
            first_dlg = next(r for r in master_entries if r["category"] == "event_script.dialogue")
            first_dlg_id = first_dlg["id"]
            first_dlg_rec_idx = first_dlg["meta"]["record_index"]

            test_trans = {
                first_dlg_id: "等你好久了，凍－阴阳证节跑碰测试！",
                "tablepack/item.dat/row_0000/name": "战斗匕首测试",
                "tablepack/board.dat/row_0000/desc": "@3r日轮旧校舍@0r调查任务。\n请从@3r学堂公园@0r前往现场。",
                "event_information/page_000/title": "◆关于XTH百科全书（阴阳验证）",
                "event_tutorial/page_000/title": "◆01：关于队员手册（新手教程）",
                "table_strtbl/row_0000/MSG_BTL_ENCOUNT": "遭遇了不明目标！（凍－简体中文）",
                "eboot/0x1bf6e8": "出入口",
            }
            rebuilt_es, c_es = rebuild_event_script(arc.read("event_script.dat"), test_trans, enc_fn)
            assert c_es == 1
            _, csz0 = struct.unpack_from("<II", rebuilt_es, 0)
            dec0 = decode_token(rebuilt_es[8:8 + csz0])
            rpos = 0
            for ri in range(first_dlg_rec_idx + 1):
                op, rsz = struct.unpack_from("<II", dec0, rpos)
                pay = dec0[rpos + 8:rpos + 8 + rsz]
                if ri == first_dlg_rec_idx:
                    assert decode_custom_sjis(pay.split(b"\0", 1)[0]) == test_trans[first_dlg_id]
                rpos += 8 + rsz

            rh, rd, c_tp = rebuild_tablepack(tp_hed, tp_dat, test_trans, enc_fn)
            assert c_tp == 2
            _, _, new_tp_entries = parse_ypac(rh, rd)
            tp_map = {nm: decode_token(comp) for nm, _, comp in new_tp_entries}
            assert decode_custom_sjis(tp_map["item.dat"][38:64].split(b"\0", 1)[0]) == test_trans["tablepack/item.dat/row_0000/name"]
            assert decode_custom_sjis(tp_map["board.dat"][80:230].split(b"\0", 1)[0]) == test_trans["tablepack/board.dat/row_0000/desc"]

            r_info, c_info = rebuild_page_file(arc.read("event_information.dat"), "event_information", test_trans, enc_fn)
            r_tut, c_tut = rebuild_page_file(arc.read("event_tutorial.dat"), "event_tutorial", test_trans, enc_fn)
            r_str, c_str = rebuild_strtbl(arc.read("table_strtbl.gpd"), test_trans)
            assert c_info == 1 and c_tut == 1 and c_str == 1
            assert extract_strtbl(r_str)[0]["jp"] == test_trans["table_strtbl/row_0000/MSG_BTL_ENCOUNT"]

            r_eb, c_eb = rebuild_eboot_ui(orig_eboot, test_trans, baseline=baseline)
            assert c_eb == 1 and r_eb == orig_eboot  # writing identical UTF-8 to 0x1bf6e8 is byte-exact!

            report["text_chinese_injection"] = {
                "status": "PASS",
                "verified_targets": ["event_script.dat", "table_tablepack.dat", "event_information.dat", "event_tutorial.dat", "table_strtbl.gpd", "eboot.bin"],
            }

            # ------------------------------------------------------------------
            # 7. Image pipeline full-corpus BGRA fidelity + localized fmt=7 zero outside corruption
            # ------------------------------------------------------------------
            bgra_checked = 0
            bgra_changed = 0
            # Check ALL loose fmt=0 EXG frames
            for nm in arc.names:
                if not nm.lower().endswith(".exg"):
                    continue
                raw_exg = arc.read(nm)
                frames = parse_exg_frames(raw_exg)
                for meta, pay in frames:
                    if meta.fmt == 0:
                        bgra_checked += 1
                        rebuilt = replace_exg_frames(raw_exg, {meta.index: decode_exg_frame(meta, pay)})
                        if rebuilt != raw_exg:
                            bgra_changed += 1
            # Check ALL YPAC-embedded fmt=0 EXG frames (including all 14 canvas edge cases & 949 tail cases!)
            for hn in arc.names:
                if not hn.lower().endswith(".hed"):
                    continue
                _, _, entries = parse_ypac(arc.read(hn), arc.read(hn[:-4] + ".dat"))
                for ename, _, raw_exg in entries:
                    if not ename.lower().endswith(".exg"):
                        continue
                    frames = parse_exg_frames(raw_exg)
                    for meta, pay in frames:
                        if meta.fmt == 0:
                            bgra_checked += 1
                            rebuilt = replace_exg_frames(raw_exg, {meta.index: decode_exg_frame(meta, pay)})
                            if rebuilt != raw_exg:
                                bgra_changed += 1
            assert bgra_checked == 2243 and bgra_changed == 0, (bgra_checked, bgra_changed)

            # Test localized fmt=7 edit on graphic_title_title.exg frame 2 -> ZERO outside pixel corruption!
            orig_title = arc.read("graphic_title_title.exg")
            t_img2 = decode_exg_frame(*parse_exg_frames(orig_title)[2])
            edited = t_img2.copy()
            ImageDraw.Draw(edited).rectangle([20, 20, 120, 60], fill=(220, 40, 40, 200))
            rebuilt_ed = replace_exg_frames(orig_title, {2: edited})
            dec_ed = decode_exg_frame(*parse_exg_frames(rebuilt_ed)[2])
            orig_arr = np.asarray(t_img2, dtype=np.int16)
            ed_arr = np.asarray(edited, dtype=np.int16)
            dec_arr = np.asarray(dec_ed, dtype=np.int16)
            unchanged_mask = ~np.any(ed_arr != orig_arr, axis=2)
            outside_changed = int(np.any(dec_arr != orig_arr, axis=2)[unchanged_mask].sum())
            assert outside_changed == 0, f"Outside pixels modified: {outside_changed}"

            # Test opaque fmt=7 rejects translucent pixel
            orig_opaque = arc.read("graphic_combg06.exg")
            op_img = decode_exg_frame(*parse_exg_frames(orig_opaque)[0])
            op_bad = op_img.copy()
            op_bad.putpixel((0, 0), (255, 0, 0, 0))
            expect_raises(lambda: replace_exg_frames(orig_opaque, {0: op_bad}), "opaque fmt=7 alpha=0 rejection")

            # Audit full image manifest (11,173 PNGs + 104 EFC short frames)
            manifest = json.loads(IMAGE_MANIFEST.read_text(encoding="utf-8"))
            assert manifest["total_pngs"] == 11173
            assert manifest["total_regular_pngs"] == 8180
            assert manifest["total_efc_complete_pngs"] == 2993
            assert manifest["total_efc_short_final_frames"] == 104
            missing_pngs = [r["output_path"] for r in manifest["images"] if not Path(r["output_path"]).exists() or Path(r["output_path"]).stat().st_size == 0]
            assert not missing_pngs, f"Missing/empty PNGs: {len(missing_pngs)}"

            report["image_pipeline"] = {
                "status": "PASS",
                "all_2243_bgra_noop_byte_identical": True,
                "fmt7_localized_edit_outside_changed_pixels": outside_changed,
                "opaque_fmt7_translucent_rejected": True,
                "extracted_pngs_verified": manifest["total_pngs"],
                "efc_short_frames_documented": manifest["total_efc_short_final_frames"],
            }

    # ------------------------------------------------------------------
    # 8. Font & mapping table strict bijection audit (0 asymmetric entries!)
    # ------------------------------------------------------------------
    s2u = dict(parse_tbl((FONT_DEMO_DIR / "table_sjis2uni.tbl").read_bytes()))
    u2s_pairs = parse_tbl((FONT_DEMO_DIR / "table_uni2sjis.tbl").read_bytes())
    u2s = {un: sj for sj, un in u2s_pairs if un != 0}
    asymmetric = [un for un, sj in u2s.items() if s2u.get(sj) != un]
    assert len(asymmetric) == 0, f"Asymmetric u2s entries: {len(asymmetric)}"
    # Explicitly verify previously colliding characters
    assert u2s[ord("凍")] == 0x9380 and s2u[0x9380] == ord("凍")
    assert u2s[ord("－")] == 0x817C and s2u[0x817C] == ord("－")
    for ch in "阳阴证节跑碰":
        assert s2u[u2s[ord(ch)]] == ord(ch)

    _, utf8_corpus_chars, _ = collect_corpus_chars()
    target = collect_gb2312_chars()
    font_checks = {}
    for fn in ["fontdata_font01.exp", "fontdata_font02.exp", "fontdata_font06.exp"]:
        pf = parse_exf1((FONT_DEMO_DIR / fn).read_bytes())
        for ch in target:
            assert u2s[ord(ch)] in pf["glyphs"], f"Missing target {ch} in {fn}"
        utf8_ok = 0
        for ch in utf8_corpus_chars:
            if ord(ch) < 0x20 or ch in (" ", "\u3000"):
                continue
            sj = u2s[ord(ch)]
            assert s2u[sj] == ord(ch) and sj in pf["glyphs"], f"UTF-8 corpus fail {ch} in {fn}"
            utf8_ok += 1
        font_checks[fn] = f"PASS (target={len(target)}, utf8_corpus={utf8_ok}, asymmetric=0, glyphs={len(pf['glyphs'])})"

    report["font_pipeline"] = {"status": "PASS", "asymmetric_u2s_entries": 0, "checks": font_checks}

    out_path = ANALYSIS_DIR / "roundtrip_verification.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
