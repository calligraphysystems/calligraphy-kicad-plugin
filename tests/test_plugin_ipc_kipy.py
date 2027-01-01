"""Offline unit tests for KiCad 9/10/11 kipy IPC dual-path migration & legacy SWIG fallback."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from plugins import calligraphy_action_plugin as plugin


def _load_fresh_plugin(mock_modules: dict):
    mod_path = REPO_ROOT / "plugins" / "calligraphy_action_plugin.py"
    spec = importlib.util.spec_from_file_location("dualpath_calligraphy_plugin", mod_path)
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, mock_modules):
        spec.loader.exec_module(mod)
    return mod


class _Vec2:
    def __init__(self, x: int, y: int):
        self.x = x
        self.y = y


class _IdVal:
    def __init__(self, value: str):
        self.value = value


class _KipyPad:
    def __init__(self, x_mm: float, y_mm: float, pad_type="PT_SMD", parent_id: str = ""):
        self.position = _Vec2(int(round(x_mm * 1_000_000)), int(round(y_mm * 1_000_000)))
        self.pad_type = pad_type
        self.parent = _IdVal(parent_id) if parent_id else None


class _KipyFootprint:
    def __init__(self, fp_id: str, pads: list[_KipyPad]):
        self.id = _IdVal(fp_id)
        self.definition = types.SimpleNamespace(pads=pads)


class _MockKipyBoard:
    __module__ = "kipy.board"

    def __init__(
        self,
        *,
        copper_layers: int = 4,
        footprints=None,
        board_pads=None,
        board_filename: str = "demo.kicad_pcb",
        project_path: str = "",
    ):
        self._layers = copper_layers
        self._footprints = footprints or []
        self._board_pads = board_pads or []
        self.document = types.SimpleNamespace(
            board_filename=board_filename,
            project=types.SimpleNamespace(path=project_path),
        )
        self.reverted = False

    def get_copper_layer_count(self):
        return self._layers

    def get_footprints(self):
        return self._footprints

    def get_pads(self):
        return self._board_pads

    def get_nets(self):
        return ["GND", "+3V3", "SIG_A"]

    def get_zones(self):
        return ["Z1", "Z2"]

    def get_tracks(self):
        return ["T1", "T2", "T3"]

    def get_vias(self):
        return ["V1"]

    def revert(self):
        self.reverted = True


class _SwigPad:
    def __init__(self, x_mm: float, y_mm: float, is_smd: bool = True):
        self._x_nm = int(round(x_mm * 1_000_000))
        self._y_nm = int(round(y_mm * 1_000_000))
        self._is_smd = is_smd

    def GetAttribute(self):
        return 0 if self._is_smd else 1  # PAD_ATTRIB_SMD=0, PAD_ATTRIB_PTH=1

    def GetPosition(self):
        return _Vec2(self._x_nm, self._y_nm)


class _SwigFootprint:
    def __init__(self, pads: list[_SwigPad]):
        self._pads = pads

    def Pads(self):
        return self._pads


class _SwigConnectivity:
    def __init__(self, ki8_sig: bool = False):
        self._ki8_sig = ki8_sig

    def RecalculateRatsnest(self):
        return None

    def GetUnconnectedCount(self, *args):
        if self._ki8_sig and args:
            raise TypeError("KiCad 8 GetUnconnectedCount takes no arguments")
        return 7


class _MockSwigBoard:
    def __init__(self, filename: str, footprints, *, ki8_sig: bool = False):
        self._fn = filename
        self._fps = footprints
        self._conn = _SwigConnectivity(ki8_sig=ki8_sig)

    def GetFileName(self):
        return self._fn

    def GetCopperLayerCount(self):
        return 2

    def GetFootprints(self):
        return self._fps

    def GetNetCount(self):
        return 5

    def Zones(self):
        return ["Z1"]

    def GetTracks(self):
        return ["S1", "S2"]

    def BuildConnectivity(self):
        return None

    def GetConnectivity(self):
        return self._conn


class TestPluginIpcKipyDualPath(unittest.TestCase):
    def test_kipy_only_environment_without_pcbnew_extracts_board_metrics(self):
        fake_kipy = types.ModuleType("kipy")
        fake_kipy.util = types.SimpleNamespace(to_mm=lambda v: float(v) / 1_000_000.0)
        mod = _load_fresh_plugin({"pcbnew": None, "wx": None, "kipy": fake_kipy})

        self.assertIsNone(mod.pcbnew)
        self.assertIsNone(mod.CalligraphyRouteActionPlugin)

        # 8-pad 0.5mm pitch QFN + 1 PTH connector pad, plus board-pad parent lookup
        qfn_pads = [_KipyPad(i * 0.5, 0.0, pad_type="PT_SMD") for i in range(8)]
        u1 = _KipyFootprint("fp-u1", qfn_pads)
        j1 = _KipyFootprint("fp-j1", [])
        board_pads = [_KipyPad(10.0, 10.0, pad_type=1, parent_id="fp-j1")]  # 1 = PT_PTH

        board = _MockKipyBoard(
            copper_layers=4,
            footprints=[u1, j1],
            board_pads=board_pads,
            board_filename="sensor.kicad_pcb",
            project_path="/work/sensor_proj",
        )
        stats = mod.analyze_board_locally(board)
        self.assertEqual(stats["api_backend"], "ipc")
        self.assertEqual(stats["copper_layers"], 4)
        self.assertEqual(stats["footprints"], 2)
        self.assertEqual(stats["smd_pads"], 8)
        self.assertEqual(stats["tht_pads"], 1)
        self.assertEqual(stats["total_pads"], 9)
        self.assertEqual(stats["fine_pitch_ics"], 1)
        self.assertEqual(stats["net_count"], 3)
        self.assertEqual(stats["zone_count"], 2)
        self.assertEqual(stats["track_items"], 4)  # 3 tracks + 1 via
        self.assertEqual(stats["unconnected_airwires"], -1)
        self.assertEqual(mod.resolve_open_board_path(board), "/work/sensor_proj/sensor.kicad_pcb")

    def test_legacy_swig_fallback_without_kipy(self):
        fake_pcbnew = types.ModuleType("pcbnew")
        fake_pcbnew.PAD_ATTRIB_SMD = 0
        fake_pcbnew.ToMM = lambda v: float(v) / 1_000_000.0

        class _FakeActionPlugin:
            def register(self):
                return None

        fake_pcbnew.ActionPlugin = _FakeActionPlugin
        mod = _load_fresh_plugin({"pcbnew": fake_pcbnew, "kipy": None, "wx": None})

        self.assertIsNotNone(mod.CalligraphyRouteActionPlugin)
        qfn_pads = [_SwigPad(i * 0.4, 0.0, is_smd=True) for i in range(8)]
        th_pads = [_SwigPad(20.0, 0.0, is_smd=False)]
        board = _MockSwigBoard(
            "/tmp/legacy_sw.kicad_pcb",
            [_SwigFootprint(qfn_pads), _SwigFootprint(th_pads)],
            ki8_sig=True,
        )
        stats = mod.analyze_board_locally(board)
        self.assertEqual(stats["api_backend"], "swig")
        self.assertEqual(stats["copper_layers"], 2)
        self.assertEqual(stats["smd_pads"], 8)
        self.assertEqual(stats["tht_pads"], 1)
        self.assertEqual(stats["fine_pitch_ics"], 1)
        self.assertEqual(stats["unconnected_airwires"], 7)
        self.assertEqual(mod.resolve_open_board_path(board), "/tmp/legacy_sw.kicad_pcb")

    def test_import_routed_file_safely_triggers_ipc_revert(self):
        with tempfile.TemporaryDirectory() as td:
            cur = Path(td) / "board.kicad_pcb"
            routed = Path(td) / "board_routed.kicad_pcb"
            cur.write_text("(kicad_pcb (version 20260206) (unrouted))\n", encoding="utf-8")
            routed.write_text("(kicad_pcb (version 20260206) (routed_45deg))\n", encoding="utf-8")
            ipc_board = _MockKipyBoard(board_filename=str(cur))

            ok, msg = plugin.import_routed_file_safely(str(cur), str(routed), ipc_board=ipc_board)
            self.assertTrue(ok, msg)
            self.assertTrue(ipc_board.reverted)
            self.assertIn("IPC", msg)
            self.assertEqual(cur.read_text(encoding="utf-8"), routed.read_text(encoding="utf-8"))

            # If revert raises, file import and backup must still succeed cleanly
            class _FailRevertBoard(_MockKipyBoard):
                def revert(self):
                    raise RuntimeError("unsaved buffer")

            bad_board = _FailRevertBoard(board_filename=str(cur))
            ok2, msg2 = plugin.import_routed_file_safely(str(cur), str(routed), ipc_board=bad_board)
            self.assertTrue(ok2, msg2)
            self.assertIn("File -> Revert", msg2)

    def test_run_ipc_plugin_end_to_end_mocked_client_and_quote(self):
        with tempfile.TemporaryDirectory() as td:
            pcb = Path(td) / "ipc_board.kicad_pcb"
            pcb.write_text("(kicad_pcb (version 20260206))\n", encoding="utf-8")
            ipc_board = _MockKipyBoard(
                copper_layers=2,
                footprints=[_KipyFootprint("u1", [_KipyPad(i * 0.5, 0.0) for i in range(8)])],
                board_filename="ipc_board.kicad_pcb",
                project_path=td,
            )
            fake_client = types.SimpleNamespace(get_board=lambda: ipc_board)

            class _Resp:
                def __init__(self, payload: dict):
                    self._raw = json.dumps(payload).encode("utf-8")

                def read(self):
                    return self._raw

                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

            quote_payload = {
                "intake_status": "OK",
                "layer_count": 2,
                "p_total": 8,
                "p_unrouted": 8,
                "effective_sku": "route_2l_micro",
                "final_price_usd": 3.0,
                "openhw_eligible": True,
            }
            # Default launch MUST make ZERO network calls (czakon zero-plugin-telemetry rule)
            with mock.patch.object(plugin.urllib.request, "urlopen", side_effect=AssertionError("Unexpected network call on launch!")):
                res_offline = plugin.run_ipc_plugin(kicad_client=fake_client, show_ui=False)
            self.assertTrue(res_offline["ok"])
            self.assertIsNone(res_offline["quote"])
            self.assertEqual(res_offline["offline_audit"]["network_calls"], 0)
            self.assertIn("Zero bytes sent on launch", res_offline["report"])

            # Explicit opt-in fetch_cloud_quote=True triggers cloud quote using Blind-Copper Mode
            with mock.patch.object(plugin.urllib.request, "urlopen", return_value=_Resp(quote_payload)):
                res = plugin.run_ipc_plugin(kicad_client=fake_client, show_ui=False, fetch_cloud_quote=True)

            self.assertTrue(res["ok"])
            self.assertEqual(res["backend"], "ipc")
            self.assertEqual(res["board_path"], str(pcb))
            self.assertEqual(res["local_stats"]["api_backend"], "ipc")
            self.assertIn("OPENHW", res["report"])

            mod_no_kipy = _load_fresh_plugin({"pcbnew": None, "kipy": None, "wx": None})
            with self.assertRaises(RuntimeError):
                mod_no_kipy.run_ipc_plugin(show_ui=False)

    def test_plugins_init_import_safe_without_pcbnew(self):
        init_path = REPO_ROOT / "plugins" / "__init__.py"
        spec = importlib.util.spec_from_file_location("plugins_ipc_only", init_path, submodule_search_locations=[str(REPO_ROOT / "plugins")])
        pkg = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {"pcbnew": None, "wx": None, "kipy": None, "plugins_ipc_only": pkg}):
            spec.loader.exec_module(pkg)
        self.assertIsNone(pkg.CalligraphyRouteActionPlugin)

    def test_ipc_plugin_json_and_pcm_metadata_valid(self):
        pjson = json.loads((REPO_ROOT / "plugins" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(pjson["runtime"]["type"], "python")
        self.assertEqual(pjson["actions"][0]["scopes"], ["pcb"])
        self.assertEqual(pjson["actions"][0]["entrypoint"], "ipc_entry.py")

        req_txt = (REPO_ROOT / "plugins" / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("kicad-python", req_txt)

        meta = json.loads((REPO_ROOT / "metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["versions"][0]["version"], "1.4.1")
        self.assertEqual(meta["versions"][0]["runtime"], "ipc")
        self.assertEqual(meta["versions"][1]["version"], "1.4.1")
        self.assertEqual(meta["versions"][1]["runtime"], "swig")


if __name__ == "__main__":
    unittest.main()
