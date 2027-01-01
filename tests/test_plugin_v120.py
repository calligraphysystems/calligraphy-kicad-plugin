"""Offline unit tests for Calligraphy EDA KiCad Action Plugin v1.2.0."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from plugins import calligraphy_action_plugin as plugin


class _MockHTTPResponse:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status

    def read(self, amt: int = -1) -> bytes:
        if amt is None or amt < 0:
            return self._body
        return self._body[:amt]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestPluginV120(unittest.TestCase):
    def test_version_and_headless_safe_imports(self):
        self.assertEqual(plugin.PLUGIN_VERSION, "1.4.2")
        self.assertIn("KiCad 8/9/10", plugin.__doc__)

    def test_headless_import_without_wx_or_pcbnew(self):
        mod_path = REPO_ROOT / "plugins" / "calligraphy_action_plugin.py"
        spec = importlib.util.spec_from_file_location("headless_calligraphy_plugin", mod_path)
        mod = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {"pcbnew": None, "kipy": None, "wx": None}):
            spec.loader.exec_module(mod)
        self.assertIsNone(mod.pcbnew)
        self.assertIsNone(mod.kipy)
        self.assertIsNone(mod.wx)
        self.assertEqual(mod.PLUGIN_VERSION, "1.4.2")
        self.assertEqual(
            mod.build_portal_job_url("j1", "t1"),
            f"{mod.FOUNDRY_BASE_URL}/?job_id=j1&token=t1&utm_source=kicad_pcm_plugin",
        )

    def test_apply_promo_http_error_parses_json_error(self):
        err_body = json.dumps({
            "error": "DAILY_CAP_REACHED: Try again tomorrow.",
            "error_code": "DAILY_CAP_REACHED",
        }).encode("utf-8")
        http_err = urllib.error.HTTPError(
            url="https://calligraphyeda.com/api/v1/jobs/j1/apply-promo",
            code=400,
            msg="Bad Request",
            hdrs=None,
            fp=io.BytesIO(err_body),
        )
        with mock.patch.object(plugin.urllib.request, "urlopen", side_effect=http_err):
            with self.assertRaises(plugin.FoundryAPIError) as ctx:
                plugin.apply_promo_code("j1", "tok1", "OPENHW", "ee@example.com")
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.error_code, "DAILY_CAP_REACHED")
        self.assertIn("DAILY_CAP_REACHED", str(ctx.exception))

    def test_request_preflight_quote_payload(self):
        captured = {}

        def fake_urlopen(req, timeout=30):
            captured["url"] = req.full_url
            captured["method"] = req.get_method()
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return _MockHTTPResponse(json.dumps({
                "intake_status": "OK",
                "layer_count": 2,
                "p_total": 180,
                "p_unrouted": 90,
                "effective_sku": "route_2l_micro",
                "final_price_usd": 3.0,
                "openhw_eligible": True,
            }).encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            pcb = Path(tmp) / "test_board.kicad_pcb"
            pcb.write_text("(kicad_pcb (version 20240108))\n", encoding="utf-8")
            with mock.patch.object(plugin.urllib.request, "urlopen", side_effect=fake_urlopen):
                resp = plugin.request_preflight_quote(str(pcb))

        self.assertEqual(captured["method"], "POST")
        self.assertTrue(captured["url"].endswith("/api/v1/quote"))
        self.assertEqual(captured["headers"]["user-agent"], "Calligraphy-KiCad-Plugin/1.4.2")
        self.assertEqual(captured["body"]["requested_sku"], "route_2l_micro")
        self.assertEqual(captured["body"]["filename"], "test_board.kicad_pcb")
        self.assertEqual(captured["body"]["utm_source"], "kicad_pcm_plugin")
        self.assertEqual(captured["body"]["utm_medium"], "action_plugin")
        self.assertTrue(resp["openhw_eligible"])

    def test_format_report_text_openhw_and_coprocessor_tiers(self):
        # Explicit openhw_eligible=True
        txt_explicit = plugin.format_report_text(
            "/tmp/demo.kicad_pcb",
            {"copper_layers": 2, "total_pads": 240},
            {
                "layer_count": 2,
                "p_total": 240,
                "p_unrouted": 120,
                "effective_sku": "route_2l_micro",
                "final_price_usd": 3.0,
                "openhw_eligible": True,
            },
        )
        self.assertIn("OPENHW", txt_explicit)
        self.assertIn("2L <= 250 pads", txt_explicit)
        self.assertIn("$19-$49", txt_explicit)
        self.assertIn("$149-$295", txt_explicit)
        self.assertIn("$495-$1,495", txt_explicit)
        self.assertIn("route_2l_micro", txt_explicit)

        # Fallback when openhw_eligible is None: 250 pads eligible, 251 rejected
        txt_250 = plugin.format_report_text(
            "/tmp/edge250.kicad_pcb",
            {"copper_layers": 2, "total_pads": 250},
            {"layer_count": 2, "p_total": 250, "p_unrouted": 50, "final_price_usd": 3.0},
        )
        self.assertIn("OPENHW", txt_250)

        txt_251 = plugin.format_report_text(
            "/tmp/edge251.kicad_pcb",
            {"copper_layers": 2, "total_pads": 251},
            {"layer_count": 2, "p_total": 251, "p_unrouted": 50, "final_price_usd": 3.0},
        )
        self.assertNotIn("OPENHW", txt_251)

        # Explicit openhw_eligible=False overrides fallback (e.g. BGA on 2L)
        txt_false = plugin.format_report_text(
            "/tmp/bga2l.kicad_pcb",
            {"copper_layers": 2, "total_pads": 100},
            {"layer_count": 2, "p_total": 100, "p_unrouted": 40, "openhw_eligible": False},
        )
        self.assertNotIn("OPENHW", txt_false)

    def test_config_load_save_preserves_0600_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "sub", "plugin_cfg.json")
            self.assertEqual(plugin.load_plugin_config(cfg_path), {})

            plugin.save_plugin_config({"customer_email": "ee@example.com"}, config_path=cfg_path)
            mode = stat.S_IMODE(os.stat(cfg_path).st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(plugin.load_plugin_config(cfg_path), {"customer_email": "ee@example.com"})

            # Corrupt file safely returns {}
            Path(cfg_path).write_text("{not-json", encoding="utf-8")
            self.assertEqual(plugin.load_plugin_config(cfg_path), {})

    def test_end_to_end_openhw_flow_mocked_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            board_path = Path(tmp) / "maker_board.kicad_pcb"
            original_pcb = "(kicad_pcb (version 20240108) (unrouted))\n"
            routed_pcb = b"(kicad_pcb (version 20240108) (routed_45deg_0drc))\n"
            board_path.write_text(original_pcb, encoding="utf-8")

            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("maker_board_routed/maker_board.kicad_pcb", routed_pcb)
            zip_bytes = zip_buf.getvalue()

            calls = []

            def fake_urlopen(req, timeout=30):
                url = req.full_url
                method = req.get_method()
                hdrs = {k.lower(): v for k, v in req.header_items()}
                body = json.loads(req.data.decode("utf-8")) if req.data else None
                calls.append((method, url, hdrs, body))

                if url.endswith("/api/v1/jobs") and method == "POST":
                    return _MockHTTPResponse(json.dumps({
                        "job_id": "job_abc123",
                        "download_token": "tok_xyz+99",
                    }).encode("utf-8"))
                if "/api/v1/jobs/job_abc123/progress?lightweight=1" in url and method == "GET":
                    return _MockHTTPResponse(json.dumps({
                        "status": "SYNTHESIS_COMPLETE_100PCT",
                        "board_revealed": True,
                        "progress_pct": 100,
                        "stage_label": "Complete: 0 Unconnected Nets • 0 DRC Errors",
                    }).encode("utf-8"))
                if url.endswith("/api/v1/jobs/job_abc123/apply-promo") and method == "POST":
                    return _MockHTTPResponse(json.dumps({
                        "unlocked": True,
                        "final_price_usd": 0.0,
                    }).encode("utf-8"))
                if "/api/v1/jobs/job_abc123/download?format=zip" in url and method == "GET":
                    return _MockHTTPResponse(zip_bytes)
                raise AssertionError(f"Unexpected request: {method} {url}")

            with mock.patch.object(plugin.urllib.request, "urlopen", side_effect=fake_urlopen):
                job = plugin.submit_routing_job(str(board_path), "hw@example.org", requested_sku="route_2l_micro")
                self.assertEqual(job["job_id"], "job_abc123")

                prog = plugin.poll_job_progress(job["job_id"], job["download_token"])
                self.assertTrue(prog["board_revealed"])

                # Blank repo_url MUST still default showcase_opt_in=False (no silent opt-in)
                promo_blank = plugin.apply_promo_code(
                    job["job_id"], job["download_token"], "OPENHW", "hw@example.org", repo_url=""
                )
                self.assertTrue(promo_blank["unlocked"])

                # Explicit showcase_opt_in=True sends True
                plugin.apply_promo_code(
                    job["job_id"], job["download_token"], "OPENHW", "hw@example.org", repo_url="", showcase_opt_in=True
                )

                dst_zip = os.path.join(tmp, "dl", "bundle.zip")
                out_path = plugin.download_job_zip(job["job_id"], job["download_token"], dst_zip)
                self.assertEqual(out_path, dst_zip)
                self.assertTrue(os.path.isfile(dst_zip))

                ok, msg = plugin.import_routed_file_safely(str(board_path), dst_zip)
                self.assertTrue(ok, msg)

            # Verify backup created with original contents and board overwritten with routed contents
            backups = list(Path(tmp).glob("maker_board.kicad_pcb.backup_*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), original_pcb)
            self.assertEqual(board_path.read_bytes(), routed_pcb)

            # Verify request details
            submit_call = calls[0]
            self.assertEqual(submit_call[2]["user-agent"], "Calligraphy-KiCad-Plugin/1.4.2")
            self.assertTrue(submit_call[3]["tos_accepted"])
            self.assertTrue(submit_call[3]["fab_liability_cap_accepted"])
            self.assertTrue(submit_call[3]["export_control_certified"])
            self.assertEqual(submit_call[3]["utm_source"], "kicad_pcm_plugin")
            self.assertEqual(submit_call[3]["utm_medium"], "action_plugin")

            poll_call = calls[1]
            self.assertEqual(poll_call[2]["x-download-token"], "tok_xyz+99")

            promo_call_blank = calls[2]
            self.assertEqual(promo_call_blank[2]["x-download-token"], "tok_xyz+99")
            self.assertEqual(promo_call_blank[3]["social_or_repo_url"], "")
            self.assertFalse(promo_call_blank[3]["showcase_opt_in"])

            promo_call_optin = calls[3]
            self.assertEqual(promo_call_optin[3]["social_or_repo_url"], "")
            self.assertTrue(promo_call_optin[3]["showcase_opt_in"])

            dl_call = calls[4]
            self.assertEqual(dl_call[2]["x-download-token"], "tok_xyz+99")

    def test_build_portal_job_url_exact_query_format(self):
        url = plugin.build_portal_job_url("job 1/a", "tok+b=c")
        self.assertEqual(
            url,
            f"{plugin.FOUNDRY_BASE_URL}/?job_id=job%201/a&token=tok%2Bb%3Dc&utm_source=kicad_pcm_plugin",
        )

    def test_transient_retries_and_submit_timeout_no_retry(self):
        # 1. Idempotent quote retries 429/503 up to 2 times and succeeds
        attempts = {"quote": 0, "poll": 0, "submit": 0}
        timeouts = {}

        def fake_urlopen(req, timeout=30):
            url = req.full_url
            if url.endswith("/api/v1/quote"):
                attempts["quote"] += 1
                if attempts["quote"] < 3:
                    code = 429 if attempts["quote"] == 1 else 503
                    raise urllib.error.HTTPError(url, code, "Transient", None, io.BytesIO(b"{}"))
                return _MockHTTPResponse(json.dumps({"intake_status": "OK"}).encode("utf-8"))
            if "/progress" in url:
                attempts["poll"] += 1
                if attempts["poll"] == 1:
                    raise urllib.error.HTTPError(url, 503, "Unavailable", None, io.BytesIO(b"{}"))
                return _MockHTTPResponse(json.dumps({"progress_pct": 50}).encode("utf-8"))
            if url.endswith("/api/v1/jobs"):
                attempts["submit"] += 1
                timeouts["submit"] = timeout
                raise urllib.error.HTTPError(url, 429, "Rate Limited", None, io.BytesIO(b'{"error":"busy"}'))
            raise AssertionError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            pcb = Path(tmp) / "retry_test.kicad_pcb"
            pcb.write_text("(kicad_pcb (version 20240108))\n", encoding="utf-8")
            with mock.patch.object(plugin.urllib.request, "urlopen", side_effect=fake_urlopen), mock.patch.object(
                plugin.time, "sleep", return_value=None
            ):
                q_res = plugin.request_preflight_quote(str(pcb))
                self.assertEqual(q_res["intake_status"], "OK")
                self.assertEqual(attempts["quote"], 3)

                p_res = plugin.poll_job_progress("j1", "tok1")
                self.assertEqual(p_res["progress_pct"], 50)
                self.assertEqual(attempts["poll"], 2)

                with self.assertRaises(plugin.FoundryAPIError) as ctx:
                    plugin.submit_routing_job(str(pcb), "ee@example.com")
                self.assertEqual(ctx.exception.status_code, 429)
                self.assertEqual(attempts["submit"], 1)
                self.assertEqual(timeouts["submit"], 240)

    def test_opsec_public_surfaces_clean(self):
        forbidden_patterns = [
            r"\boptimal\s+transport\b",
            r"\bmonge\b",
            r"\bkantorovich\b",
            r"\bwasserstein\b",
            r"\bsinkhorn\b",
            r"\bbrenier\b",
            r"\bhodge\b",
            r"\bhelmholtz\b",
            r"\bharmonic\b",
            r"\bde\s+rham\b",
            r"\bcohomology\b",
            r"\bschwarz[\s\-–]+christoffel\b",
            r"\bconformal\b",
            r"\bdiscrete\s+exterior\s+calculus\b",
            r"\bholonomy\b",
            r"\bwilson\s+loop\b",
            r"\btropical\b",
            r"\bmin[\s\-]+plus\b",
            r"\bmaslov\b",
            r"\bsimplicial\b",
            r"\bentropic\b",
            r"\bcontact\s+geometry\b",
            r"\blegendrian\b",
            r"\bsub[\s\-]+riemannian\b",
            r"\bthurston[\s\-–]+bennequin\b",
            r"\bgeodesic\b",
            r"\bmanifold\b",
            r"\bdelaunay\b",
            r"\bcdt\b",
            r"\brubber[\s\-]+band\b",
            r"\bpathfinder\b",
            r"\b3d\s+a\*",
            r"\bsimulated\s+annealing\b",
            r"\bcircuitforge\b",
            r"\bsentinel\b",
            r"\bstatus\s+solutions\b",
            r"\bcurvilinear\b",
            r"\bg1\s+arc\b",
            r"\belapsed_s\b",
            r"\bruntime_s\b",
            r"\bgeneration_time_ms\b",
        ]
        targets = [
            REPO_ROOT / "metadata.json",
            REPO_ROOT / "packages.json",
            REPO_ROOT / "README.md",
            REPO_ROOT / "plugins" / "plugin.json",
            REPO_ROOT / "plugins" / "requirements.txt",
            *(REPO_ROOT / "plugins").glob("*.py"),
        ]
        for path in targets:
            text = path.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                self.assertIsNone(
                    re.search(pat, text, flags=re.IGNORECASE),
                    f"OPSEC violation ({pat}) found in {path}",
                )


if __name__ == "__main__":
    unittest.main()
