"""Round-trip, IP-leakage, diff-pair/zone/DRU parity, and real KiCad DRC tests for the MIT Blind-Copper Scrubber."""

from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from plugins import calligraphy_action_plugin as plugin
from plugins import calligraphy_scrubber as scrubber


_REAL_PROOF_BOARD = Path("/home/bill/blanket/benchmarks/verified_proofs_clean/canadapter_2l_routed.kicad_pcb")


def _make_synthetic_project(tmp_dir: Path) -> tuple[Path, Path, Path, Path]:
    pcb = tmp_dir / "acme_secret_rev3.kicad_pcb"
    pro = tmp_dir / "acme_secret_rev3.kicad_pro"
    dru = tmp_dir / "acme_secret_rev3.kicad_dru"
    sch = tmp_dir / "acme_secret_rev3.kicad_sch"

    sch.write_text('(kicad_sch (property "Secret" "TOP_SECRET_SCHEMATIC_CONTENT"))\n', encoding="utf-8")

    pcb.write_text(
        """(kicad_pcb (version 20240108) (generator "pcbnew")
  (title_block
    (title "Acme Secret Biometric Engine")
    (company "Acme Stealth Labs Inc")
    (comment 1 "Confidential Prototype Rev 3")
  )
  (layers
    (0 "F.Cu" signal)
    (31 "B.Cu" signal)
    (37 "F.SilkS" user "F.Silkscreen")
    (44 "Edge.Cuts" user)
    (49 "F.Fab" user)
  )
  (net 0 "")
  (net 1 "GND")
  (net 2 "+3V3_BATT_KILL")
  (net 3 "AES_KEY_SPI_MOSI")
  (net 4 "USB_HOST_D+")
  (net 5 "USB_HOST_D-")
  (footprint "Package_QFP:LQFP-48_7x7mm_P0.5mm" (layer "F.Cu")
    (at 20 20 0)
    (descr "STM32H743 secret MCU")
    (tags "secret_mcu_tag")
    (path "/abcd-1234/secret_sheet")
    (sheetname "CryptoCore")
    (sheetfile "crypto_core.kicad_sch")
    (property "Reference" "U_CRYPTO" (at 0 -4 0) (layer "F.SilkS"))
    (property "Value" "STM32H743VIT6" (at 0 4 0) (layer "F.Fab"))
    (property "Footprint" "Package_QFP:LQFP-48_7x7mm_P0.5mm" (at 0 0 0) (layer "F.Fab"))
    (property "MPN" "STM32H743VIT6" (at 0 0 0) (layer "F.Fab"))
    (property "LCSC" "C123456" (at 0 0 0) (layer "F.Fab"))
    (property "Datasheet" "https://internal.acme.example/secret_ds.pdf" (at 0 0 0) (layer "F.Fab"))
    (pad "1" smd rect (at -1 0) (size 0.5 0.5) (layers "F.Cu" "F.Paste" "F.Mask") (net 1 "GND"))
    (pad "2" smd rect (at 0 0) (size 0.5 0.5) (layers "F.Cu" "F.Paste" "F.Mask") (net 2 "+3V3_BATT_KILL"))
    (pad "3" smd rect (at 1 0) (size 0.5 0.5) (layers "F.Cu" "F.Paste" "F.Mask") (net 3 "AES_KEY_SPI_MOSI"))
    (pad "4" smd rect (at 2 0) (size 0.5 0.5) (layers "F.Cu" "F.Paste" "F.Mask") (net 4 "USB_HOST_D+"))
    (pad "5" smd rect (at 3 0) (size 0.5 0.5) (layers "F.Cu" "F.Paste" "F.Mask") (net 5 "USB_HOST_D-"))
    (model "${ACME_3D}/STM32H743_CUSTOM.step" (offset (xyz 0 0 0)))
  )
  (gr_rect (start 0 0) (end 40 30) (stroke (width 0.15) (type solid)) (layer "Edge.Cuts"))
  (gr_text "ACME STEALTH CORP - REV 3" (at 20 5 0) (layer "F.SilkS"))
  (gr_text "INTERNAL BOM NOTE" (at 20 25 0) (layer "Cmts.User"))
  (zone (net 1) (net_name "GND") (name "MAIN_GND_PLANE") (layer "B.Cu")
    (polygon (pts (xy 1 1) (xy 39 1) (xy 39 29) (xy 1 29)))
    (filled_polygon (layer "B.Cu") (pts (xy 1 1) (xy 39 1) (xy 39 29) (xy 1 29)))
  )
)
""",
        encoding="utf-8",
    )

    pro.write_text(
        json.dumps(
            {
                "meta": {"filename": "acme_secret_rev3.kicad_pro", "version": 1},
                "text_variables": {"COMPANY": "Acme Stealth Labs Inc"},
                "net_settings": {
                    "classes": [
                        {"name": "Default", "clearance": 0.15, "track_width": 0.2},
                        {"name": "USB_90R_SECRET", "clearance": 0.15, "track_width": 0.22, "diff_pair_width": 0.22, "diff_pair_gap": 0.15},
                        {"name": "PWR_HIGH_CURRENT", "clearance": 0.25, "track_width": 0.5},
                    ],
                    "netclass_assignments": {
                        "+3V3_BATT_KILL": ["PWR_HIGH_CURRENT"],
                    },
                    "netclass_patterns": [
                        {"pattern": "USB_HOST_*", "netclass": "USB_90R_SECRET"},
                    ],
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    dru.write_text(
        """# Confidential Acme DRC rules for biometric board
(version 1)
(rule "AcmeCryptoClearance"
  (constraint clearance (min 0.30mm))
  (condition "A.inNet('AES_KEY_SPI_MOSI') && B.NetClass == 'PWR_HIGH_CURRENT'")
)
(rule "UsbSecretPair"
  (constraint track_width (min 0.22mm))
  (condition "A.Reference == 'U_CRYPTO' && A.inDiffPair('USB_HOST_D')")
)
(rule "DynamicWildcardRule"
  (constraint clearance (min 0.20mm))
  (condition "A.NetName == 'AES_*'")
)
""",
        encoding="utf-8",
    )
    return pcb, pro, dru, sch


class TestScrubberRoundtrip(unittest.TestCase):
    def test_synthetic_cross_file_scrub_zero_ip_leaks_and_fidelity(self):
        with tempfile.TemporaryDirectory() as td:
            pcb, pro, dru, _sch = _make_synthetic_project(Path(td))
            res = scrubber.scrub_kicad_project(str(pcb))

            s_pcb = res["scrubbed_pcb_text"]
            s_pro = res["scrubbed_pro_text"]
            s_dru = res["scrubbed_dru_text"]
            smap = res["scrub_map"]
            combined = "\n".join([s_pcb, s_pro or "", s_dru or ""])

            # 1. Zero secret IP strings may remain anywhere in outbound files
            for secret in (
                "TOP_SECRET_SCHEMATIC_CONTENT",
                "Acme Secret Biometric",
                "Acme Stealth Labs",
                "ACME STEALTH CORP",
                "Confidential Prototype",
                "INTERNAL BOM NOTE",
                "STM32H743",
                "C123456",
                "secret_ds.pdf",
                "ACME_3D",
                "CryptoCore",
                "crypto_core.kicad_sch",
                "secret_mcu_tag",
                "AES_KEY_SPI_MOSI",
                "BATT_KILL",
                "USB_HOST_D+",
                "USB_HOST_D-",
                "U_CRYPTO",
                "USB_90R_SECRET",
                "PWR_HIGH_CURRENT",
                "AcmeCryptoClearance",
                "UsbSecretPair",
                "MAIN_GND_PLANE",
                "Confidential Acme DRC",
                "acme_secret_rev3",
            ):
                self.assertNotIn(secret, combined, f"Secret IP leaked: {secret}")

            # 2. Diff-pair _P/_N suffixes and solver-compatible GND/VCC/Default/RF_50R preserved
            o2s = smap["orig_to_scrub_net"]
            self.assertEqual(o2s["USB_HOST_D+"], "DIFF_001_P")
            self.assertEqual(o2s["USB_HOST_D-"], "DIFF_001_N")
            self.assertEqual(o2s["GND"], "GND")
            self.assertTrue(o2s["+3V3_BATT_KILL"].startswith("VCC_"))
            self.assertTrue(o2s["AES_KEY_SPI_MOSI"].startswith("N_"))

            # Footprint lib ID anonymized too
            self.assertNotIn("LQFP-48_7x7mm_P0.5mm", combined)
            self.assertIn("FP_0001", s_pcb)

            # 3. .kicad_pro materialized netclass_patterns -> explicit assignments and cleared patterns
            pro_obj = json.loads(s_pro)
            ns = pro_obj["net_settings"]
            self.assertEqual(ns["netclass_patterns"], [])
            assign = ns["netclass_assignments"]
            self.assertIn("DIFF_001_P", assign)
            self.assertIn("DIFF_001_N", assign)
            self.assertEqual(assign["DIFF_001_P"], assign["DIFF_001_N"])
            self.assertIn(o2s["+3V3_BATT_KILL"], assign)

            # 4. .kicad_dru selectors remapped AND unmappable wildcard rule omitted + warned
            self.assertIn(f"A.inNet('{o2s['AES_KEY_SPI_MOSI']}')", s_dru)
            self.assertIn("B.NetClass == 'NC_", s_dru)
            self.assertIn("A.Reference == 'C_0001'", s_dru)
            self.assertIn("A.inDiffPair('DIFF_001')", s_dru)
            self.assertNotIn("AES_*", s_dru)
            self.assertTrue(any("wildcard" in w.lower() for w in res["warnings"]))

            # 5. Outbound byte inspector is plain ASCII and reports zero .kicad_sch
            report = scrubber.build_outbound_inspection_report(res, max_preview_lines=30)
            self.assertIn("0 (schematics stay offline)", report)
            self.assertIn("0 (stored strictly on your local disk)", report)
            self.assertIn("DIFF_001_P", report)
            self.assertIn("WARNINGS", report)
            for ch in ("—", "–", "’", "“", "”", "…"):
                self.assertNotIn(ch, report)

            # 6. Rehydration preserves original metadata & detects footprint drift
            routed_scrub = s_pcb[:-2] + '\n  (segment (start 19 20) (end 21 20) (width 0.25) (layer "F.Cu") (net 3))\n  (via (at 21 20) (size 0.6) (drill 0.3) (layers "F.Cu" "B.Cu") (net 3))\n)\n'
            reh = scrubber.rehydrate_routed_pcb(pcb.read_text(encoding="utf-8"), routed_scrub, smap)
            self.assertTrue(reh["netlist_parity_ok"])
            self.assertEqual(reh["segments_merged"], 1)
            self.assertEqual(reh["vias_merged"], 1)
            self.assertEqual(reh["max_footprint_drift_mm"], 0.0)
            r_txt = reh["rehydrated_pcb_text"]
            self.assertIn("Acme Stealth Labs Inc", r_txt)
            self.assertIn("STM32H743VIT6", r_txt)
            self.assertIn("AES_KEY_SPI_MOSI", r_txt)
            self.assertIn("MAIN_GND_PLANE", r_txt)
            self.assertNotIn("filled_polygon", r_txt)  # cleared for fresh KiCad B refill

            # Drift must fail closed
            drifted = routed_scrub.replace("(at 20 20 0)", "(at 20.5 20 0)")
            with self.assertRaises(ValueError):
                scrubber.rehydrate_routed_pcb(pcb.read_text(encoding="utf-8"), drifted, smap)

    def test_plugin_blind_copper_upload_and_auto_rehydrate(self):
        with tempfile.TemporaryDirectory() as td:
            pcb, _pro, _dru, _sch = _make_synthetic_project(Path(td))
            captured = {}

            def fake_urlopen(req, timeout=30):
                captured["body"] = json.loads(req.data.decode("utf-8"))
                class _R:
                    def read(self):
                        return json.dumps({"intake_status": "OK", "layer_count": 2, "p_total": 5}).encode("utf-8")
                    def __enter__(self): return self
                    def __exit__(self, *_a): return False
                return _R()

            with mock.patch.object(plugin.urllib.request, "urlopen", side_effect=fake_urlopen):
                resp = plugin.request_preflight_quote(str(pcb), blind_copper_mode=True)

            self.assertTrue(resp["blind_copper_mode"])
            self.assertEqual(captured["body"]["filename"], "blind_copper_board.zip")
            zbytes = base64.b64decode(captured["body"]["upload_b64"])
            with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
                names = set(zf.namelist())
                self.assertEqual(
                    names,
                    {"blind_copper_board.kicad_pcb", "blind_copper_board.kicad_pro", "blind_copper_board.kicad_dru"},
                )
                for nm in names:
                    txt = zf.read(nm).decode("utf-8")
                    self.assertNotIn("AES_KEY_SPI_MOSI", txt)
                    self.assertNotIn("STM32H743", txt)
                    self.assertNotIn("acme_secret_rev3", txt)

            # Confirm scrub map saved outside Git tree under cache dir with 0600 mode
            smap_path = Path(plugin.scrub_map_path_for_board(str(pcb)))
            self.assertTrue(smap_path.is_file())
            self.assertNotEqual(smap_path.parent.resolve(), pcb.parent.resolve())
            self.assertEqual(os.stat(smap_path).st_mode & 0o777, 0o600)

            # Test automatic rehydration on import_routed_file_safely
            scrub_res = scrubber.scrub_kicad_project(str(pcb))
            routed_scrub_txt = (
                scrub_res["scrubbed_pcb_text"][:-2]
                + '\n  (segment (start 19 20) (end 21 20) (width 0.25) (layer "F.Cu") (net 3))\n)\n'
            )
            routed_zip = Path(td) / "returned.zip"
            with zipfile.ZipFile(routed_zip, "w") as zf:
                zf.writestr("blind_copper_board.kicad_pcb", routed_scrub_txt.encode("utf-8"))

            ok, msg = plugin.import_routed_file_safely(str(pcb), str(routed_zip))
            self.assertTrue(ok, msg)
            self.assertIn("Re-hydrated 1 segs", msg)
            final_txt = pcb.read_text(encoding="utf-8")
            self.assertIn("AES_KEY_SPI_MOSI", final_txt)
            self.assertIn("STM32H743VIT6", final_txt)
            self.assertIn("(segment", final_txt)
            self.assertIn("(start 19 20)", final_txt)
            self.assertIn("(end 21 20)", final_txt)
            self.assertIn("(net 3)", final_txt)

    def test_offline_preflight_audit_zero_network(self):
        with tempfile.TemporaryDirectory() as td:
            pcb, _pro, _dru, _sch = _make_synthetic_project(Path(td))
            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("Network forbidden!")):
                audit = scrubber.run_offline_preflight_audit(str(pcb))
            self.assertTrue(audit["ok"])
            self.assertEqual(audit["network_calls"], 0)
            self.assertEqual(audit["copper_layers"], 2)
            self.assertEqual(audit["footprints"], 1)
            self.assertEqual(audit["total_pads"], 5)
            self.assertTrue(audit["has_edge_cuts"])
            self.assertTrue(audit["has_kicad_pro"])
            self.assertTrue(audit["has_kicad_dru"])
            self.assertIn("OPENHW", audit["estimated_tier"])

    @unittest.skipUnless(_REAL_PROOF_BOARD.is_file() and shutil.which("kicad-cli"), "Real Proof Wall board or kicad-cli unavailable")
    def test_real_proof_wall_board_kicad_roundtrip_drc_zero(self):
        """Scrub a real Proof Wall board, re-hydrate its copper back into an unrouted copy, refill zones, run DRC."""
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            routed_copy = tdir / "canadapter_2l.kicad_pcb"
            routed_copy.write_bytes(_REAL_PROOF_BOARD.read_bytes())

            # Scrub the routed board to produce a scrubbed routed PCB + local scrub_map
            scrub_res = scrubber.scrub_kicad_project(str(routed_copy))
            routed_scrubbed_text = scrub_res["scrubbed_pcb_text"]

            # Create an unrouted original (same original metadata/footprints/nets, 0 copper)
            orig_top = scrubber.parse_sexpr(routed_copy.read_text(encoding="utf-8"))
            orig_root = orig_top[0]
            stripped_root = [
                c for c in orig_root if not (isinstance(c, list) and c and str(c[0]) in ("segment", "via", "arc"))
            ]
            unrouted_orig_text = scrubber.dump_sexpr(stripped_root, 0) + "\n"

            # Re-hydrate copper from scrubbed board into unrouted original
            reh = scrubber.rehydrate_routed_pcb(unrouted_orig_text, routed_scrubbed_text, scrub_res["scrub_map"])
            self.assertTrue(reh["netlist_parity_ok"])
            self.assertEqual(reh["max_footprint_drift_mm"], 0.0)
            self.assertGreater(reh["segments_merged"], 0)

            out_pcb = tdir / "canadapter_rehydrated.kicad_pcb"
            out_pcb.write_text(reh["rehydrated_pcb_text"], encoding="utf-8")

            # Native KiCad ZONE_FILLER + DRC --severity-all on BOTH unmodified original and rehydrated copy
            env = {**os.environ, "XDG_DATA_HOME": "/tmp"}
            fill_code = (
                "import pcbnew, sys; "
                "kb = pcbnew.LoadBoard(sys.argv[1]); "
                "pcbnew.ZONE_FILLER(kb).Fill(kb.Zones()); "
                "kb.Save(sys.argv[1])"
            )
            orig_filled = tdir / "canadapter_orig_filled.kicad_pcb"
            orig_filled.write_bytes(_REAL_PROOF_BOARD.read_bytes())
            subprocess.run(["/usr/bin/python3", "-c", fill_code, str(orig_filled)], check=True, env=env)
            subprocess.run(["/usr/bin/python3", "-c", fill_code, str(out_pcb)], check=True, env=env)

            def _run_drc(board_file: Path, out_json: Path) -> tuple[int, int]:
                subprocess.run(
                    [
                        "kicad-cli", "pcb", "drc",
                        "--severity-all",
                        "--format", "json",
                        "--output", str(out_json),
                        str(board_file),
                    ],
                    check=False,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                rep = json.loads(out_json.read_text(encoding="utf-8"))
                u = len(rep.get("unconnected_items", []))
                e = sum(1 for v in rep.get("violations", []) if v.get("severity") == "error")
                return u, e

            orig_uncon, orig_err = _run_drc(orig_filled, tdir / "drc_orig.json")
            reh_uncon, reh_err = _run_drc(out_pcb, tdir / "drc_reh.json")
            self.assertEqual(reh_uncon, 0, f"Unconnected items after rehydration: {reh_uncon}")
            self.assertEqual(reh_uncon, orig_uncon)

            # Assert exact bit-for-bit copper geometry parity (excl. regenerated UUIDs/tstamps)
            def _copper_sigs(root_node, tag):
                return sorted(
                    scrubber.dump_sexpr(
                        [x for x in c if not (isinstance(x, list) and x and str(x[0]) in ("uuid", "tstamp"))],
                        0,
                    )
                    for c in scrubber._find_children(root_node, tag)
                )

            reh_root = scrubber.parse_sexpr(reh["rehydrated_pcb_text"])[0]
            for tag in ("segment", "via", "arc"):
                self.assertEqual(_copper_sigs(orig_root, tag), _copper_sigs(reh_root, tag), f"{tag} mismatch")
            # Without companion .kicad_pro, KiCad flags 231 bare-default clearance violations whose
            # per-item dedup order shifts by +-1..2 when segment UUIDs are regenerated.
            self.assertLessEqual(abs(reh_err - orig_err), 3, f"DRC error delta: orig={orig_err} reh={reh_err}")

    def test_v141_leak_fixes_and_fail_closed_dru(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            pcb = tdir / "leakboard.kicad_pcb"
            pro = tdir / "leakboard.kicad_pro"
            dru = tdir / "leakboard.kicad_dru"
            pcb.write_text(
                """(kicad_pcb (version 20240108) (generator "pcbnew")
  (layers (0 "F.Cu" signal) (31 "B.Cu" signal) (44 "Edge.Cuts" user))
  (net 0 "")
  (net 1 "GND")
  (net 2 "AGND")
  (net 3 "SECRET_SPI#1")
  (net_class "VendorCustomClass" "Top Secret Class Desc" (add_net "SECRET_SPI#1"))
  (embedded_files (file (name "secret_datasheet.pdf") (data "AAA")))
  (group "SECRET_CRYPTO_BLOCK" (uuid "0001"))
  (table (name "SECRET_BOM_TABLE"))
  (dimension (type aligned) (layer "Dwgs.User"))
  (gr_text "SECRET_COPPER_LOGO" (at 5 5 0) (layer "F.Cu"))
  (gr_text "SECRET_DWGS_NOTE" (at 5 6 0) (layer "Dwgs.User"))
  (gr_text "SECRET_MASK_TEXT" (at 5 7 0) (layer "F.Mask"))
  (footprint "VendorSecretLib:CryptoChip_V9" (layer "F.Cu") (at 10 10 -90)
    (property "Reference" "U1" (at 0 0 0) (layer "F.SilkS"))
    (property "Value" "TOPSECRET_PART" (at 0 0 0) (layer "F.Fab"))
    (property "Footprint" "VendorSecretLib:CryptoChip_V9" (at 0 0 0) (layer "F.Fab"))
    (fp_text_box "SECRET_BOX_TEXT" (layer "F.Fab"))
    (pad "1" smd rect (at 0 0) (size 0.5 0.5) (layers "F.Cu") (net 3 "SECRET_SPI#1") (pinfunction "AES_KEY_IN") (pintype "input"))
    (pad "2" smd rect (at 1 0) (size 0.5 0.5) (layers "F.Cu") (net 1 "GND"))
    (zone (net 1) (net_name "GND") (name "SECRET_KEEPOUT") (layer "F.Cu") (keepout (tracks not_allowed)))
  )
  (gr_rect (start 0 0) (end 20 20) (layer "Edge.Cuts"))
)
""",
                encoding="utf-8",
            )
            pro.write_text(
                json.dumps({
                    "meta": {"filename": "leakboard.kicad_pro", "version": 1},
                    "sheets": [["SECRET_SHEET_NAME", "secret.kicad_sch"]],
                    "erc": {"rule_severities": {"SECRET_ERC": "error"}},
                    "pcbnew": {"last_paths": {"netlist": "/home/secret/proj.net"}},
                    "net_settings": {
                        "classes": [
                            {"name": "Default", "clearance": 0.15},
                            {"name": "RF_50R", "clearance": 0.2, "track_width": 0.35},
                        ],
                        "netclass_assignments": {
                            "ORPHAN_STALE_NET_NAME": ["Default"],
                            "SECRET_SPI#1": ["RF_50R"],
                        },
                    },
                }),
                encoding="utf-8",
            )
            # Malformed .kicad_dru must FAIL CLOSED (return empty, not raw text!)
            dru.write_text('(rule "SECRET_UNPARSED_RULE" (condition "A.inNet(\'SECRET_LEAK\')"', encoding="utf-8")

            res = scrubber.scrub_kicad_project(str(pcb))
            combined = "\n".join([res["scrubbed_pcb_text"], res["scrubbed_pro_text"] or "", res["scrubbed_dru_text"] or ""])
            for leak in (
                "VendorCustomClass", "Top Secret Class Desc", "secret_datasheet.pdf",
                "SECRET_CRYPTO_BLOCK", "SECRET_BOM_TABLE", "SECRET_COPPER_LOGO",
                "SECRET_DWGS_NOTE", "SECRET_MASK_TEXT", "VendorSecretLib", "CryptoChip_V9",
                "TOPSECRET_PART", "SECRET_BOX_TEXT", "AES_KEY_IN", "SECRET_KEEPOUT",
                "SECRET_SHEET_NAME", "SECRET_ERC", "/home/secret/proj.net",
                "ORPHAN_STALE_NET_NAME", "SECRET_UNPARSED_RULE", "SECRET_LEAK", "SECRET_SPI#1",
            ):
                self.assertNotIn(leak, combined, f"IP leaked: {leak}")

            # Preserved: GND, secondary AGND, RF_50R, and keepout geometry!
            self.assertEqual(res["scrub_map"]["orig_to_scrub_net"]["GND"], "GND")
            self.assertEqual(res["scrub_map"]["orig_to_scrub_net"]["AGND"], "AGND")
            self.assertIn("RF_50R", res["scrubbed_pro_text"])
            self.assertIn("keepout", res["scrubbed_pcb_text"])
            self.assertEqual(res["scrubbed_dru_text"], "")

            # Unterminated EOF quote must raise ValueError
            with self.assertRaises(ValueError):
                scrubber.parse_sexpr('(kicad_pcb (net 1 "UNTERMINATED))')

    def test_v141_rehydrate_compacted_net_ids_mod360_and_cloud_zones(self):
        with tempfile.TemporaryDirectory() as td:
            pcb, _pro, _dru, _sch = _make_synthetic_project(Path(td))
            orig_txt = pcb.read_text(encoding="utf-8")
            res = scrubber.scrub_kicad_project(str(pcb))
            smap = res["scrub_map"]
            scrub_aes = smap["orig_to_scrub_net"]["AES_KEY_SPI_MOSI"]
            scrub_3v3 = smap["orig_to_scrub_net"]["+3V3_BATT_KILL"]

            # Simulate cloud net-ID swap (net 2 <-> net 3), angle -90 vs 270 parity, plus added teardrop zone
            routed_scrub = (
                res["scrubbed_pcb_text"]
                .replace(f'(net 2 "{scrub_3v3}")', f'(net 99 "{scrub_3v3}")')
                .replace(f'(net 3 "{scrub_aes}")', f'(net 2 "{scrub_aes}")')
                .replace(f'(net 99 "{scrub_3v3}")', f'(net 3 "{scrub_3v3}")')
                .replace("(at 20 20 0)", "(at 20 20 360)")
            )
            routed_scrub = routed_scrub[:-2] + (
                '\n  (segment (start 19 20) (end 21 20) (width 0.25) (layer "F.Cu") (net 2))'
                '\n  (zone (net 2) (net_name "' + scrub_aes + '") (layer "F.Cu") (teardrop (enabled yes))'
                '\n    (polygon (pts (xy 18 18) (xy 19 18) (xy 19 19) (xy 18 19))))\n)\n'
            )
            reh = scrubber.rehydrate_routed_pcb(orig_txt, routed_scrub, smap)
            self.assertTrue(reh["netlist_parity_ok"])
            self.assertEqual(reh["zones_added"], 1)
            r_txt = reh["rehydrated_pcb_text"]
            # Routed net 2 was scrub_aes -> MUST map back to ORIGINAL net 3 ("AES_KEY_SPI_MOSI")!
            seg_nodes = [
                c for c in scrubber.parse_sexpr(r_txt)[0]
                if isinstance(c, list) and c and str(c[0]) == "segment"
            ]
            self.assertEqual(len(seg_nodes), 1)
            seg_net = scrubber._find_first(seg_nodes[0], "net")
            self.assertEqual(str(seg_net[1]), "3")
            self.assertIn('(net_name "AES_KEY_SPI_MOSI")', r_txt)
            self.assertIn("teardrop", r_txt)

            # Layer flip MUST fail closed
            flipped = routed_scrub.replace('(layer "F.Cu")', '(layer "B.Cu")', 1)
            self.assertNotEqual(flipped, routed_scrub)
            with self.assertRaises(ValueError):
                scrubber.rehydrate_routed_pcb(orig_txt, flipped, smap)

    def test_v141_import_guard_refuses_mismatched_board_and_zip_cap(self):
        with tempfile.TemporaryDirectory() as td:
            pcb, _pro, _dru, _sch = _make_synthetic_project(Path(td))
            orig_bytes = pcb.read_bytes()
            scrub_res = scrubber.scrub_kicad_project(str(pcb))
            smap_path = plugin._write_private_json_atomic(
                plugin.scrub_map_path_for_board(str(pcb)), scrub_res["scrub_map"]
            )

            # Completely unrelated board MUST be refused (not overwrite real board!)
            bogus = Path(td) / "unrelated.kicad_pcb"
            bogus.write_text('(kicad_pcb (version 20240108) (net 0 "") (net 1 "OTHER_BOARD_NET"))\n', encoding="utf-8")
            ok, msg = plugin.import_routed_file_safely(str(pcb), str(bogus), scrub_map_path=smap_path)
            self.assertFalse(ok)
            self.assertIn("Refusing to overwrite", msg)
            self.assertEqual(pcb.read_bytes(), orig_bytes)

            # Oversized ZIP member (> MAX_PCB_BYTES) must fail closed
            with mock.patch.object(plugin, "MAX_PCB_BYTES", 64):
                big_zip = Path(td) / "big.zip"
                with zipfile.ZipFile(big_zip, "w") as zf:
                    zf.writestr("big.kicad_pcb", b"x" * 128)
                ok2, msg2 = plugin.import_routed_file_safely(str(pcb), str(big_zip), scrub_map_path=smap_path)
                self.assertFalse(ok2)
                self.assertIn("safety limit", msg2)

    def test_v142_companion_pro_import_and_preserve_existing(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            # Case 1: Standalone .kicad_pcb (no sibling .kicad_pro) imports + re-hydrates routed.kicad_pro
            d1 = tdir / "standalone"
            d1.mkdir()
            pcb1 = d1 / "my_board.kicad_pcb"
            pcb1.write_text(
                '(kicad_pcb (version 20240108) (net 0 "") (net 1 "GND") (net 2 "SPI_MOSI_SECRET")\n'
                '  (footprint "Pkg:QFN" (layer "F.Cu") (at 10 10 0)\n'
                '    (property "Reference" "U1" (at 0 0 0) (layer "F.SilkS"))\n'
                '    (pad "1" smd rect (at 0 0) (size 0.5 0.5) (layers "F.Cu") (net 2 "SPI_MOSI_SECRET"))))\n',
                encoding="utf-8",
            )
            scrub_res = scrubber.scrub_kicad_project(str(pcb1))
            smap = scrub_res["scrub_map"]
            scrub_sig = smap["orig_to_scrub_net"]["SPI_MOSI_SECRET"]
            smap_path = plugin._write_private_json_atomic(plugin.scrub_map_path_for_board(str(pcb1)), smap)

            routed_scrub_txt = (
                scrub_res["scrubbed_pcb_text"][:-2]
                + '\n  (segment (start 10 10) (end 12 10) (width 0.15) (layer "F.Cu") (net 2))\n)\n'
            )
            pro_payload = {
                "meta": {"filename": "routed.kicad_pro", "version": 3},
                "board": {"design_settings": {"rules": {"min_clearance": 0.127, "min_via_diameter": 0.45}}},
                "net_settings": {
                    "classes": [{"name": "Default", "clearance": 0.127}],
                    "netclass_assignments": {scrub_sig: ["Default"]},
                },
            }
            dl_zip = tdir / "delivery.zip"
            with zipfile.ZipFile(dl_zip, "w") as zf:
                zf.writestr("routed.kicad_pcb", routed_scrub_txt.encode("utf-8"))
                zf.writestr("routed.kicad_pro", json.dumps(pro_payload).encode("utf-8"))

            ok1, msg1 = plugin.import_routed_file_safely(str(pcb1), str(dl_zip), scrub_map_path=smap_path)
            self.assertTrue(ok1, msg1)
            self.assertIn("Saved companion design rules to my_board.kicad_pro", msg1)
            pro1_path = d1 / "my_board.kicad_pro"
            self.assertTrue(pro1_path.is_file())
            pro1_obj = json.loads(pro1_path.read_text(encoding="utf-8"))
            self.assertEqual(pro1_obj["meta"]["filename"], "my_board.kicad_pro")
            self.assertEqual(pro1_obj["board"]["design_settings"]["rules"]["min_via_diameter"], 0.45)
            self.assertIn("SPI_MOSI_SECRET", pro1_obj["net_settings"]["netclass_assignments"])
            self.assertNotIn(scrub_sig, pro1_obj["net_settings"]["netclass_assignments"])

            # Case 2: Existing sibling .kicad_pro MUST NEVER be overwritten
            d2 = tdir / "has_pro"
            d2.mkdir()
            pcb2 = d2 / "existing.kicad_pcb"
            pcb2.write_bytes(pcb1.read_bytes())
            pro2 = d2 / "existing.kicad_pro"
            orig_pro2 = b'{"meta": {"filename": "existing.kicad_pro", "version": 3}, "custom": "KEEP_ME"}\n'
            pro2.write_bytes(orig_pro2)
            ok2, msg2 = plugin.import_routed_file_safely(str(pcb2), str(dl_zip), scrub_map_path=smap_path)
            self.assertTrue(ok2, msg2)
            self.assertNotIn("Saved companion design rules", msg2)
            self.assertEqual(pro2.read_bytes(), orig_pro2)

            # Case 3: Oversized companion .kicad_pro (> MAX_PRO_BYTES) fails closed cleanly
            d3 = tdir / "oversized_pro"
            d3.mkdir()
            pcb3 = d3 / "bigpro.kicad_pcb"
            pcb3.write_bytes(pcb1.read_bytes())
            with mock.patch.object(plugin, "MAX_PRO_BYTES", 32):
                ok3, msg3 = plugin.import_routed_file_safely(str(pcb3), str(dl_zip), scrub_map_path=smap_path)
                self.assertFalse(ok3)
                self.assertIn("safety limit", msg3)
                self.assertFalse((d3 / "bigpro.kicad_pro").exists())

    def test_v143_strips_vector_logos_images_and_regenerates_uuids(self):
        import re
        with tempfile.TemporaryDirectory() as td:
            pcb = Path(td) / "logo_uuid_board.kicad_pcb"
            orig_uuids = [
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333",
                "44444444-4444-4444-8444-444444444444",
                "55555555-5555-4555-8555-555555555555",
                "66666666-6666-4666-8666-666666666666",
            ]
            orig_txt = (
                f'(kicad_pcb (version 20241229) (generator "pcbnew")\n'
                f'  (layers (0 "F.Cu" signal) (31 "B.Cu" signal) (37 "F.SilkS" user) (44 "Edge.Cuts" user) (47 "F.CrtYd" user) (49 "F.Fab" user))\n'
                f'  (net 0 "") (net 1 "GND") (net 2 "SECRET_SIG")\n'
                f'  (image (at 10 10) (layer "F.SilkS") (uuid "{orig_uuids[0]}") (data "iVBORw0KGgo="))\n'
                f'  (gr_poly (pts (xy 1 1) (xy 2 1) (xy 2 2)) (layer "F.SilkS") (uuid "{orig_uuids[1]}"))\n'
                f'  (gr_line (start 3 3) (end 4 4) (layer "Dwgs.User") (uuid "{orig_uuids[2]}"))\n'
                f'  (gr_line (start 5 5) (end 6 6) (layer "F.Cu") (stroke (width 0.2) (type solid)) (uuid "{orig_uuids[3]}"))\n'
                f'  (gr_rect (start 0 0) (end 20 20) (layer "Edge.Cuts") (uuid "{orig_uuids[4]}"))\n'
                f'  (footprint "Vendor:Part" (layer "F.Cu") (at 10 10 0) (uuid "{orig_uuids[5]}")\n'
                f'    (property "Reference" "U1" (at 0 0 0) (layer "F.SilkS"))\n'
                f'    (fp_poly (pts (xy 0 0) (xy 1 0) (xy 1 1)) (layer "F.SilkS"))\n'
                f'    (fp_line (start 0 0) (end 2 0) (layer "F.Fab"))\n'
                f'    (fp_rect (start -1 -1) (end 1 1) (layer "F.CrtYd"))\n'
                f'    (image (at 0 0) (layer "F.SilkS") (data "AAAA"))\n'
                f'    (pad "1" smd rect (at 0 0) (size 0.5 0.5) (layers "F.Cu") (net 2 "SECRET_SIG") (tstamp 5F1234AB))\n'
                f'  )\n)\n'
            )
            pcb.write_text(orig_txt, encoding="utf-8")

            res1 = scrubber.scrub_kicad_project(str(pcb))
            res2 = scrubber.scrub_kicad_project(str(pcb))
            s_pcb = res1["scrubbed_pcb_text"]
            self.assertEqual(s_pcb, res2["scrubbed_pcb_text"])  # deterministic

            # Logos, vector graphics on SilkS/Fab/Dwgs, images, and original UUIDs/tstamps all gone
            for gone in ("iVBORw0KGgo=", "AAAA", "5F1234AB", "(image", "(gr_poly", "(fp_poly", "(fp_line", *orig_uuids):
                self.assertNotIn(gone, s_pcb, f"Unexpected remnant: {gone}")
            s_root = scrubber.parse_sexpr(s_pcb)[0]
            for g in s_root[1:]:
                if isinstance(g, list) and g and str(g[0]) in scrubber._TOP_GRAPHIC_TAGS:
                    self.assertNotEqual(scrubber._node_layer_name(g), "Dwgs.User")
                    self.assertFalse(scrubber._is_strip_graphic_layer(scrubber._node_layer_name(g)))

            # Essential geometry kept intact: Edge.Cuts, F.CrtYd, F.Cu graphic
            self.assertIn('(layer "Edge.Cuts")', s_pcb)
            self.assertIn('(layer "F.CrtYd")', s_pcb)
            self.assertIn('(layer "F.Cu")', s_pcb)
            self.assertGreaterEqual(res1["stats"]["graphic_shapes_stripped"], 4)
            self.assertGreaterEqual(res1["stats"]["uuids_replaced"], 4)

            # Replacement UUIDs must be valid RFC 4122 UUIDs
            uuid_re = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
            found_uuids = re.findall(r'\(uuid "([^"]+)"\)', s_pcb)
            self.assertGreater(len(found_uuids), 0)
            for u in found_uuids:
                self.assertRegex(u, uuid_re)

            # Re-hydration restores original logos, images, UUIDs, and 0.000000 mm drift
            routed_scrub = s_pcb[:-2] + '\n  (segment (start 10 10) (end 12 10) (width 0.2) (layer "F.Cu") (net 2))\n)\n'
            reh = scrubber.rehydrate_routed_pcb(orig_txt, routed_scrub, res1["scrub_map"])
            self.assertEqual(reh["max_footprint_drift_mm"], 0.0)
            self.assertIn("iVBORw0KGgo=", reh["rehydrated_pcb_text"])
            self.assertIn(orig_uuids[5], reh["rehydrated_pcb_text"])
            self.assertIn("5F1234AB", reh["rehydrated_pcb_text"])

    def test_v144_kicad10_name_only_nets_and_cross_version_rehydration(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            pcb = tdir / "k10_board.kicad_pcb"
            pro = tdir / "k10_board.kicad_pro"
            dru = tdir / "k10_board.kicad_dru"
            orig_k10 = (
                '(kicad_pcb (version 20260206) (generator "pcbnew") (generator_version "10.0")\n'
                '  (layers (0 "F.Cu" signal) (2 "B.Cu" signal) (25 "Edge.Cuts" user))\n'
                '  (net "GND")\n'
                '  (net "+3V3_CORE")\n'
                '  (net "SECRET_SPI_CLK")\n'
                '  (net "USB_D+")\n'
                '  (net "USB_D-")\n'
                '  (footprint "VendorLib:SecretMCU" (layer "F.Cu") (at 10 10 0)\n'
                '    (property "Reference" "U1" (at 0 0 0) (layer "F.SilkS"))\n'
                '    (pad "1" smd rect (at 0 0) (size 0.5 0.5) (layers "F.Cu") (net "GND"))\n'
                '    (pad "2" smd rect (at 1 0) (size 0.5 0.5) (layers "F.Cu") (net "+3V3_CORE"))\n'
                '    (pad "3" smd rect (at 2 0) (size 0.5 0.5) (layers "F.Cu") (net "SECRET_SPI_CLK"))\n'
                '    (pad "4" smd rect (at 3 0) (size 0.5 0.5) (layers "F.Cu") (net "USB_D+"))\n'
                '    (pad "5" smd rect (at 4 0) (size 0.5 0.5) (layers "F.Cu") (net "USB_D-"))\n'
                '  )\n'
                '  (gr_rect (start 0 0) (end 20 20) (layer "Edge.Cuts"))\n'
                '  (zone (net "GND") (layer "B.Cu") (polygon (pts (xy 1 1) (xy 19 1) (xy 19 19) (xy 1 19))))\n'
                '  (generated (type tuning_pattern) (name "Tuning Pattern") (last_netname "SECRET_SPI_CLK"))\n'
                '  (segment (start 12 10) (end 13 10) (width 0.2) (layer "F.Cu") (net "SECRET_SPI_CLK"))\n'
                ')\n'
            )
            pcb.write_text(orig_k10, encoding="utf-8")
            pro.write_text(json.dumps({
                "meta": {"filename": "k10_board.kicad_pro", "version": 3},
                "net_settings": {"classes": [{"name": "Default", "clearance": 0.15}],
                                 "netclass_assignments": {"SECRET_SPI_CLK": ["Default"]}},
            }), encoding="utf-8")
            dru.write_text('(version 1)\n(rule "R" (constraint clearance (min 0.2mm)) (condition "A.inNet(\'SECRET_SPI_CLK\')"))\n', encoding="utf-8")

            # Offline preflight MUST count all 5 nets on KiCad 10
            pf = scrubber.run_offline_preflight_audit(str(pcb))
            self.assertEqual(pf["net_count"], 5)

            res = scrubber.scrub_kicad_project(str(pcb))
            smap = res["scrub_map"]
            self.assertTrue(smap["orig_uses_string_nets"])
            self.assertEqual(res["stats"]["nets_anonymized"], 5)
            combined = "\n".join([res["scrubbed_pcb_text"], res["scrubbed_pro_text"] or "", res["scrubbed_dru_text"] or ""])
            for leak in ("+3V3_CORE", "SECRET_SPI_CLK", "USB_D+", "USB_D-", "VendorLib", "SecretMCU", "last_netname", "tuning_pattern"):
                self.assertNotIn(leak, combined, f"KiCad 10 IP leak: {leak}")
            self.assertEqual(smap["orig_to_scrub_net"]["USB_D+"], "DIFF_001_P")
            self.assertEqual(smap["orig_to_scrub_net"]["USB_D-"], "DIFF_001_N")
            self.assertEqual(smap["orig_to_scrub_net"]["GND"], "GND")

            # Simulate cloud return converted to KiCad 8/9 integer net IDs -> MUST rehydrate as KiCad 10 (net "REAL_NAME")
            scrub_spi = smap["orig_to_scrub_net"]["SECRET_SPI_CLK"]
            scrub_3v3 = smap["orig_to_scrub_net"]["+3V3_CORE"]
            cloud_ret = (
                '(kicad_pcb (version 20240108) (generator "pcbnew")\n'
                '  (layers (0 "F.Cu" signal) (31 "B.Cu" signal) (44 "Edge.Cuts" user))\n'
                '  (net 0 "") (net 1 "GND") (net 2 "' + scrub_3v3 + '") (net 3 "' + scrub_spi + '")\n'
                '  (footprint "FP_0001" (layer "F.Cu") (at 10 10 0)\n'
                '    (property "Reference" "C_0001" (at 0 0 0) (layer "F.SilkS"))\n'
                '    (pad "1" smd rect (at 0 0) (size 0.5 0.5) (layers "F.Cu") (net 1 "GND")))\n'
                '  (segment (start 12 10) (end 15 10) (width 0.2) (layer "F.Cu") (net 3))\n'
                '  (via (at 15 10) (size 0.5) (drill 0.25) (layers "F.Cu" "B.Cu") (net 2))\n'
                ')\n'
            )
            reh = scrubber.rehydrate_routed_pcb(orig_k10, cloud_ret, smap)
            self.assertTrue(reh["netlist_parity_ok"])
            self.assertEqual(reh["max_footprint_drift_mm"], 0.0)
            reh_root = scrubber.parse_sexpr(reh["rehydrated_pcb_text"])[0]
            segs = scrubber._find_children(reh_root, "segment")
            vias = scrubber._find_children(reh_root, "via")
            self.assertEqual(len(segs), 1)
            self.assertEqual(len(vias), 1)
            self.assertEqual(scrubber._find_first(segs[0], "net"), ["net", "SECRET_SPI_CLK"])
            self.assertIsInstance(scrubber._find_first(segs[0], "net")[1], scrubber._QuotedStr)
            self.assertEqual(scrubber._find_first(vias[0], "net"), ["net", "+3V3_CORE"])
            # Original (generated ...) tuning block must be preserved on local rehydration
            self.assertIn('(last_netname "SECRET_SPI_CLK")', reh["rehydrated_pcb_text"])
            # Cloud-added zone in KiCad 10 mode must NOT carry legacy (net_name ...)
            cloud_ret_z = cloud_ret[:-2] + '\n  (zone (net 2) (net_name "' + scrub_3v3 + '") (layer "F.Cu") (polygon (pts (xy 2 2) (xy 5 2) (xy 5 5) (xy 2 5))))\n)\n'
            reh_z = scrubber.rehydrate_routed_pcb(orig_k10, cloud_ret_z, smap)
            reh_z_root = scrubber.parse_sexpr(reh_z["rehydrated_pcb_text"])[0]
            added_z = [z for z in scrubber._find_children(reh_z_root, "zone") if scrubber._node_layer_name(z) == "F.Cu"]
            self.assertEqual(len(added_z), 1)
            self.assertEqual(scrubber._find_first(added_z[0], "net"), ["net", "+3V3_CORE"])
            self.assertIsNone(scrubber._find_first(added_z[0], "net_name"))

            # Also test KiCad 10 board with ZERO top-level (net ...) declarations (nets only on pads)
            no_top = orig_k10.replace('  (net "GND")\n', "").replace('  (net "+3V3_CORE")\n', "").replace(
                '  (net "SECRET_SPI_CLK")\n', ""
            ).replace('  (net "USB_D+")\n', "").replace('  (net "USB_D-")\n', "")
            pcb.write_text(no_top, encoding="utf-8")
            pf2 = scrubber.run_offline_preflight_audit(str(pcb))
            self.assertEqual(pf2["net_count"], 5)
            res2 = scrubber.scrub_kicad_project(str(pcb))
            self.assertNotIn("SECRET_SPI_CLK", res2["scrubbed_pcb_text"])

    @unittest.skipUnless(Path("/usr/share/kicad/demos/pic_programmer/pic_programmer.kicad_pcb").is_file(), "pic_programmer demo missing")
    def test_v144_kicad10_pic_programmer_demo_all_nets_renamed(self):
        import re
        src = Path("/usr/share/kicad/demos/pic_programmer/pic_programmer.kicad_pcb").read_text(encoding="utf-8")
        # Convert to authentic KiCad 10 name-only syntax: drop top-level (net <id> "<name>") and strip numeric IDs on items
        k10 = re.sub(r"\(version\s+\d+\)", "(version 20260206)", src, count=1)
        k10 = re.sub(r'^\t\(net\s+\d+\s+"[^"]*"\)\s*\n', "", k10, flags=re.MULTILINE)
        k10 = re.sub(r'\(net\s+\d+\s+"([^"]*)"\)', r'(net "\1")', k10)
        k10 = re.sub(r'\(zone\s+\(net\s+\d+\)\s+\(net_name\s+"([^"]*)"\)', r'(zone (net "\1")', k10)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pic_programmer_k10.kicad_pcb"
            p.write_text(k10, encoding="utf-8")
            orig_root = scrubber.parse_sexpr(k10)[0]
            _, orig_nets, _, uses_str = scrubber._extract_all_board_nets(orig_root)
            self.assertTrue(uses_str)
            self.assertGreaterEqual(len(orig_nets), 100)

            res = scrubber.scrub_kicad_project(str(p))
            self.assertEqual(res["stats"]["nets_anonymized"], len(orig_nets))
            s_root = scrubber.parse_sexpr(res["scrubbed_pcb_text"])[0]
            _, scrubbed_nets, _, _ = scrubber._extract_all_board_nets(s_root)
            non_gnd_leaks = {n for n in orig_nets if n != "GND"} & scrubbed_nets
            self.assertEqual(non_gnd_leaks, set(), f"Unrenamed KiCad 10 pic_programmer nets: {non_gnd_leaks}")

    def test_v144_fail_closed_blocks_unrenamed_nets(self):
        with tempfile.TemporaryDirectory() as td:
            pcb = Path(td) / "block_me.kicad_pcb"
            pcb.write_text(
                '(kicad_pcb (version 20260206) (layers (0 "F.Cu" signal))\n'
                '  (net "GND") (net "TOP_SECRET_NET")\n'
                '  (footprint "V:IC" (layer "F.Cu") (at 5 5 0)\n'
                '    (property "Reference" "U1" (at 0 0 0) (layer "F.SilkS"))\n'
                '    (pad "1" smd rect (at 0 0) (size 0.5 0.5) (layers "F.Cu") (net "TOP_SECRET_NET"))))\n',
                encoding="utf-8",
            )
            fake_map = ({"GND": "GND", "TOP_SECRET_NET": "TOP_SECRET_NET"}, {"GND": "GND", "TOP_SECRET_NET": "TOP_SECRET_NET"}, {}, 0)
            with mock.patch.object(scrubber, "_build_net_pseudonym_map", return_value=fake_map):
                with self.assertRaisesRegex(ValueError, "Blind-Copper safety block"):
                    plugin._prepare_upload_payload(str(pcb), blind_copper_mode=True)


if __name__ == "__main__":
    unittest.main()
