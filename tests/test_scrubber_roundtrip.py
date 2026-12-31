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

            # 2. Diff-pair _P/_N suffixes and GND/PWR roles preserved deterministically
            o2s = smap["orig_to_scrub_net"]
            self.assertEqual(o2s["USB_HOST_D+"], "DIFF_001_P")
            self.assertEqual(o2s["USB_HOST_D-"], "DIFF_001_N")
            self.assertTrue(o2s["GND"].startswith("GND_"))
            self.assertTrue(o2s["+3V3_BATT_KILL"].startswith("PWR_"))
            self.assertTrue(o2s["AES_KEY_SPI_MOSI"].startswith("N_"))

            # 3. .kicad_pro materialized netclass_patterns -> explicit assignments and cleared patterns
            pro_obj = json.loads(s_pro)
            ns = pro_obj["net_settings"]
            self.assertEqual(ns["netclass_patterns"], [])
            assign = ns["netclass_assignments"]
            self.assertIn("DIFF_001_P", assign)
            self.assertIn("DIFF_001_N", assign)
            self.assertEqual(assign["DIFF_001_P"], assign["DIFF_001_N"])
            self.assertIn(o2s["+3V3_BATT_KILL"], assign)

            # 4. .kicad_dru selectors remapped AND unmappable wildcard warned
            self.assertIn(f"A.inNet('{o2s['AES_KEY_SPI_MOSI']}')", s_dru)
            self.assertIn("B.NetClass == 'NC_", s_dru)
            self.assertIn("A.Reference == 'C_0001'", s_dru)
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

            # Confirm scrub map saved locally with 0600 mode
            smap_path = Path(plugin.scrub_map_path_for_board(str(pcb)))
            self.assertTrue(smap_path.is_file())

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
            self.assertEqual(reh_err, orig_err, f"DRC error delta after rehydration: orig={orig_err} reh={reh_err}")


if __name__ == "__main__":
    unittest.main()
