# Calligraphy EDA - Official KiCad Plugin (`PCM` v1.4.4)

[![Foundry Portal](https://img.shields.io/badge/Foundry_Portal-calligraphyeda.com-00e5ff?style=for-the-badge)](https://calligraphyeda.com/route)
[![KiCad 8/9/10/11 Compatible](https://img.shields.io/badge/KiCad-8%20%7C%209%20%7C%2010%20%7C%2011-314cb0?style=for-the-badge)](https://calligraphyeda.com/route)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

## Drop Your Placed KiCad Board. Get Back Routed Copper That Passes Native KiCad DRC - Or Pay $0.

You finished the schematic and placed every part in KiCad 8, 9, 10, or 11. Stop losing two evenings hand-routing airwires or cleaning up clearance errors after pressing `B`.

This plugin runs a local pre-flight check, saves a timestamped `.kicad_pcb.backup_*` beside your project, and sends your placed board to **[calligraphyeda.com/route](https://calligraphyeda.com/route)**. You get back clean 45-degree copper checked with a fresh KiCad zone refill and native `XDG_DATA_HOME=/tmp kicad-cli pcb drc --severity-all` - without local Java plugins or Specctra export glitches.

### How It Works in 3 Steps

> Before routing, run a free design check: [impedora.com/board-check/](https://impedora.com/board-check/)

1. **Submit from KiCad or the browser.** Install via KiCad PCM below and click **Route This Board Now**, or upload your `.kicad_pcb` / project `.zip` at **[calligraphyeda.com/route](https://calligraphyeda.com/route)**. No account required.
2. **Wait 15 to 60 minutes.** Footprints stay pinned at `0.00000 mm` drift, `.kicad_pro` / `.kicad_dru` rules bind verbatim, zones refill cleanly, and native KiCad DRC checks every connection.
3. **Inspect the proof, then pay only if it is clean.**
   - **`OPENHW` Free Grant:** **`$0`** for 2-layer open-hardware boards (`<= 250` pads, public OSI repo link required).
   - **Self-Serve Copper (`.kicad_pcb` + backup):** **`$19-$49`** (`2L-4L <= 600` pads; optional flat `+$29` 30-day ECO).
   - **4L Turnkey Fab + 30-Day ECO:** **`$149-$295`** (full fab bundle + 30-day ECO; standalone flat `+$59` ECO).
   - **Pre-Flight-Qualified 6L-8L Auto:** **`$495-$1,495`** (`<= 1,300` pads; flat `+$149` ECO).
   - **Out-of-Envelope / High-Layer:** **`$1,495+`** Concierge (dense/fine-pitch) | **`10L-16L`** Scoped Directly.
   - **Zero-risk rule:** If a board does not close to `0` opens and `0` native KiCad copper DRC errors, **`$0` is charged**.

### Honest Scope & Three Common Questions

- **Supported today:** `2L-4L <= 600` pads self-serve copper (`$19-$49`), `4L` turnkey (`$149-$295`), pre-flight-qualified `6L-8L <= 1,300` pads auto (`$495-$1,495`), and `10L-16L` or denser boards scoped directly (`$1,495+` Concierge). Curved-arc traces are not included. Lock pre-routed discrete RF front-ends and high-voltage creepage traces before running.
- **Does it still pass after pressing `B` in KiCad?** Yes - every board is refilled and checked with `kicad-cli pcb drc --severity-all` before you pay.
- **Will it move my parts or break my project?** No - `0.00000 mm` footprint drift on placed boards, verbatim rule binding on `.zip` uploads, and a timestamped `.kicad_pcb.backup_*` ready for `File -> Revert`.
- **What happens to my private files?** Zero network calls on launch, zero plugin telemetry, and **Blind-Copper Mode** is enabled by default. Keep `.kicad_sch` offline: our auditable MIT scrubber (`plugins/calligraphy_scrubber.py`) strips MPNs, BOM values, footprint library IDs, pinfunctions, embedded files, silkscreen, title blocks, and 3D model paths locally, pseudonymizes net names across `.kicad_pcb`/`.kicad_pro`/`.kicad_dru`, lets you inspect the exact outbound bytes before sending, and re-hydrates returned copper locally with name-resolved net IDs. Server-side, jobs have no user accounts, zero AI training, and auto-purge after download or within 24 hours. See [calligraphyeda.com/security](https://calligraphyeda.com/security) and [Terms of Service](https://calligraphyeda.com/legal/tos). Commercial NDA available on request via `support@calligraphyeda.com`.

### Download & Verify Real Routed KiCad Boards Right Now

Open any bundle below in KiCad 8, 9, or 10, press `Ctrl+B` then `B`, and run DRC yourself (`0` opens, `0` copper DRC):

| Proof Bundle | Spec | Download |
| :--- | :--- | :--- |
| **`trouting_2l_poured`** | 2L, 135 pads, 1 zone (`0` opens / `0` Cu DRC) | [Download `.zip`](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark/raw/main/verified_proofs/trouting_2l_poured.zip) |
| **`4l_split_plane_471pad`** | 4L, 471 pads, 5 zones (`0` opens / `0` Cu DRC) | [Download `.zip`](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark/raw/main/verified_proofs/4l_split_plane_471pad.zip) |
| **`openhardware_exg_shield_4l`** | 4L mixed-signal shield, 548 pads (`0` opens / `0` Cu DRC, `CERN OHL v1.2`) | [Download `.zip`](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark/raw/main/verified_proofs/openhardware_exg_shield_4l.zip) |

Browse all **25 verified Proof Wall boards (`14x 4L + 11x 2L`, `9` poured planes, `5/6` public Easyduino)** at [calligraphyeda.com/benchmarks](https://calligraphyeda.com/benchmarks) or run `python3 verify_drc_zero.py --all` in **[open-pcb-routing-benchmark](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark)**.

---

## What's New in `v1.4.4`

- **Full KiCad 10 Name-Only `(net "Name")` Support (`calligraphy_scrubber.py` v1.3.0):** Handles KiCad 10 `(net "Name")` syntax across top-level nets, pads, copper zones, pre-routed tracks/vias/arcs, legacy `net_class`, offline pre-flight net counts, and boards with zero top-level `(net ...)` declarations. Local re-hydration converts returned cloud copper back into your original board's exact native syntax (`(net "REAL_NAME")` for KiCad 10; `(net <id>)` for KiCad 8/9).
- **Fail-Closed Zero-Rename Upload Block:** Adds a mandatory post-scrub self-audit that blocks upload with an explicit error if any original non-`GND` net name survives unrenamed (or if a board has non-`GND` nets and `0` were renamed).

## Previous Release (`v1.4.3`)

- **Vector Logo, Embedded Image & UUID Scrubbing (`calligraphy_scrubber.py` v1.2.0):** Strips silkscreen/fab/user/adhesive vector graphic shapes (`gr_poly`, `gr_line`, `fp_poly`, `fp_line`, etc.) and embedded `(image ...)` bitmaps while preserving `Edge.Cuts`, `Margin`, courtyards, copper, mask, and paste geometry. Replaces every original KiCad `uuid`/`tstamp` with a deterministic zero-information RFC 4122 UUID so uploads cannot be linked back to original schematic/revision fingerprints. *(Plain disclosure: pad XY geometry, board outline, zones, and connectivity graph are sent because a router needs them to route copper.)*

## Previous Release (`v1.4.2`)

- **Automatic Companion `.kicad_pro` Rule Import for Standalone Boards:** When importing a routed delivery `.zip` for a standalone `.kicad_pcb` that has no sibling `.kicad_pro`, the plugin now safely extracts and re-hydrates `routed.kicad_pro` beside your board (`meta.filename` updated, scrubbed net/netclass assignments restored, 4 MiB size cap) so pressing `B` and running KiCad DRC immediately matches the synthesized fab rules instead of bare KiCad defaults. Existing local `.kicad_pro` files are never overwritten.

## Previous Release (`v1.4.1`)

- **Hardened Blind-Copper Scrubber (`v1.1.0`):** Strips footprint library IDs (`FP_0001`), `(property "Footprint")`, pad `pinfunction`/`pintype`, `embedded_files`, `group`, `table`, `dimension`, nested `fp_text_box`, and graphic text on `Dwgs.User`/`F.Cu`/`B.Cu`/`F.Mask`/`B.Mask` while preserving keepout zones and solver-compatible `GND`/`VCC_NNN`/`Default`/`RF_50R` bindings.
- **Name-Resolved Safe Re-Hydration & Cloud Zone Preservation:** Resolves routed net IDs by name (`routed_id -> scrub_name -> orig_name -> orig_id`) to prevent silent net-shorting on net compaction, checks footprint layer + angle modulo 360, and preserves cloud-added `teardrops`/zones.
- **KiCad 9/10/11 Native UI Fallback (`tkinter`):** Adds a complete stdlib `tkinter` interactive dialog when `wxPython` is absent in KiCad's isolated `kipy` IPC venv, with async cloud quote fetching.
- **Hardened Local Storage & Fail-Closed Guards:** Moves `scrub_map` out of your Git tree into atomic `0600` `~/.cache/calligraphy/scrub_maps/` (with per-job copies), caps `.kicad_pcb` decompression at 32 MiB, refuses to overwrite real boards with mismatched anonymized returns, and defaults `showcase_opt_in` strictly to `False`.
- **Standalone CLI:**
  ```bash
  python3 plugins/calligraphy_scrubber.py preflight my_board.kicad_pcb
  python3 plugins/calligraphy_scrubber.py inspect   my_board.kicad_pcb
  python3 plugins/calligraphy_scrubber.py scrub     my_board.kicad_pcb --out-dir ./scrubbed_out
  python3 plugins/calligraphy_scrubber.py rehydrate my_board.kicad_pcb ./routed.kicad_pcb ./scrubbed_out/scrub_map.json --out ./my_board_routed.kicad_pcb
  ```

## Previous Release (`v1.4.0`)

- Introduced the MIT Client-Side Blind-Copper IP Scrubber, Offline Outbound Byte Inspector, and Zero-Network Launch.

## Previous Release (`v1.3.0`)

- **Dual-Path KiCad 11 IPC API (`kipy`) + Legacy SWIG Support:** Runs natively out-of-process over KiCad's modern `kicad-python` (`kipy`) IPC runtime (`plugins/plugin.json` + `plugins/ipc_entry.py` + automatic IPC `revert()` board reload) on KiCad 9/10/11 while keeping the legacy SWIG `ActionPlugin` path intact for KiCad 8/9/10.
- **1-Click In-KiCad Job Submission (`Route This Board Now`):** Submit your saved `.kicad_pcb` directly from the KiCad Plugin dialog with background progress polling and no manual browser re-upload.
- **1-Click `OPENHW` Free OSS Fast Path (`2L <= 250` pads):** Eligible boards auto-prefill `OPENHW`, claim the `$0.00` grant, create a timestamped `.kicad_pcb.backup_*`, and extract the routed board ready for `File -> Revert`.
- **Direct Proof & Checkout Deep-Link:** Paid runs open directly to your completed `350-DPI` proof loupe, `3D` viewer, and Stripe / USDC checkout with zero re-upload.

---

## Visual Proof - Routed to `100.0%` Completion & `0` Native KiCad DRC Errors

### 1. `Easyduino RP2040` - 4-Layer Mixed-Signal Carrier (`CERN-OHL-P-2.0`, `0` DRC)

| 2x Vector Routed Copper Proof | Studio 3D Board Verification (`1920x1080`) |
| :---: | :---: |
| ![Easyduino RP2040 4L 0-DRC Copper Proof](https://raw.githubusercontent.com/calligraphysystems-admin/open-pcb-routing-benchmark/main/verified_proofs/easyduino_rp2040_4l/easyduino_rp2040_4l_copper.png) | ![Easyduino RP2040 4L 3D View](https://raw.githubusercontent.com/calligraphysystems-admin/open-pcb-routing-benchmark/main/verified_proofs/easyduino_rp2040_4l/easyduino_rp2040_4l_3d.png) |

### 2. `DSP-ADAU1452` - 4-Layer SigmaDSP Audio Processor (`TAPR OHL v1.0`, `0` DRC)

| 2x Vector Routed Copper Proof | Studio 3D Board Verification (`1920x1080`) |
| :---: | :---: |
| ![DSP-ADAU1452 4L 0-DRC Copper Proof](https://raw.githubusercontent.com/calligraphysystems-admin/open-pcb-routing-benchmark/main/verified_proofs/dsp_adau1452_audio/dsp_adau1452_audio_copper.png) | ![DSP-ADAU1452 4L 3D View](https://raw.githubusercontent.com/calligraphysystems-admin/open-pcb-routing-benchmark/main/verified_proofs/dsp_adau1452_audio/dsp_adau1452_audio_3d.png) |

### 3. `OpenHardwareExG Shield` - 548 Pads, 4-Layer Mixed-Signal (`CERN OHL v1.2`, `0` DRC)

| 2x Vector Routed Copper Proof | Studio 3D Board Verification (`1920x1080`) |
| :---: | :---: |
| ![OpenHardwareExG Shield 4L 548 Pads 0-DRC Copper Proof](https://raw.githubusercontent.com/calligraphysystems-admin/open-pcb-routing-benchmark/main/verified_proofs/openhardware_exg_shield_4l/openhardware_exg_shield_4l_copper.png) | ![OpenHardwareExG Shield 4L 548 Pads 3D View](https://raw.githubusercontent.com/calligraphysystems-admin/open-pcb-routing-benchmark/main/verified_proofs/openhardware_exg_shield_4l/openhardware_exg_shield_4l_3d.png) |

---

## Installation (KiCad 8, 9, 10 & 11)

### Option A (Recommended): Native KiCad Plugin & Content Manager (Auto-Updates)

1. Open **KiCad** -> **Plugin and Content Manager** -> **Manage Repositories** -> **Add (`+`)**.
2. Paste the official Calligraphy EDA PCM repository URL:

```text
https://raw.githubusercontent.com/calligraphysystems/calligraphy-kicad-plugin/main/repository.json
```

3. Click **Save**, select **Calligraphy EDA Official KiCad PCM Repository**, and click **Install** on **Calligraphy EDA 0-DRC Autorouter**. Future plugin releases update automatically inside KiCad.

*(You can also subscribe to the community [`awesome-kicad`](https://github.com/joanbono/awesome-kicad/releases/latest/download/repository.json) repository, which indexes `calligraphy-kicad-plugin` `v1.2.1`+.)*

### Option B: Direct Scripting Plugin Folder Copy

Copy the `plugins/` folder into your KiCad scripting plugins directory (replace `9.0` with `8.0` or `10.0` to match your KiCad install):

- **Linux**: `~/.local/share/kicad/9.0/scripting/plugins/calligraphy_kicad_plugin/`
- **macOS**: `~/Documents/KiCad/9.0/scripting/plugins/calligraphy_kicad_plugin/`
- **Windows**: `%APPDATA%\KiCad\9.0\scripting\plugins\calligraphy_kicad_plugin\`

```bash
git clone https://github.com/calligraphysystems/calligraphy-kicad-plugin.git
mkdir -p ~/.local/share/kicad/9.0/scripting/plugins/
cp -r calligraphy-kicad-plugin/plugins ~/.local/share/kicad/9.0/scripting/plugins/calligraphy_kicad_plugin
```

Then open **KiCad PCB Editor (`pcbnew`)** -> **Tools** -> **External Plugins** -> **Refresh Plugins**, and click **Calligraphy EDA - 0-DRC KiCad Autorouter & Pre-Flight Audit**.

### Option C: Headless CLI / Claude Code & Cursor MCP Integration

Building hardware with **Claude Code**, **Cursor**, **OpenAI Codex**, or **Antigravity**? See our companion open-source MCP repository:
- **[github.com/calligraphysystems/vibe-hardware-mcp](https://github.com/calligraphysystems/vibe-hardware-mcp)**
- **Agent Discovery (`llms.txt`)**: [https://calligraphyeda.com/llms.txt](https://calligraphyeda.com/llms.txt)
- **MCP Manifest**: [https://calligraphyeda.com/api/v1/mcp/manifest](https://calligraphyeda.com/api/v1/mcp/manifest)

---

## License

MIT License - Copyright (c) 2026 Calligraphy Systems LLC ([https://calligraphyeda.com](https://calligraphyeda.com)).
