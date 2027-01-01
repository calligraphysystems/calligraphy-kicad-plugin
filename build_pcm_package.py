#!/usr/bin/env python3
"""Build crisp 64x64/24x24 icons, validate & package official KiCad PCM archive + GitLab metadata."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import zipfile
from PIL import Image, ImageDraw

REPO = Path("/home/bill/calligraphy_social_browser_profile/github_repos/calligraphy-kicad-plugin")
DIST = REPO / "dist"
PCM_OUT = REPO / "pcm_submission" / "packages" / "com.calligraphyeda.kicad-plugin"


def make_icon(size: int, dst: Path) -> None:
    """Render a crisp, high-contrast dark-slate + gold/cyan 45-degree PCB trace monogram PNG (0 metadata)."""
    s = size * 4  # 4x supersample for razor-sharp antialiasing
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    pad = int(s * 0.06)
    rad = int(s * 0.20)
    # Dark architectural PCB slate tile with subtle border
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=rad, fill=(14, 22, 34, 255), outline=(56, 189, 248, 220), width=max(2, s // 32))

    # Crisp 45-degree routed copper trace path (cyan signal + gold ENIG vias)
    lw = max(4, int(s * 0.095))
    pts1 = [(int(s * 0.24), int(s * 0.72)), (int(s * 0.24), int(s * 0.44)), (int(s * 0.44), int(s * 0.24)), (int(s * 0.74), int(s * 0.24))]
    d.line(pts1, fill=(56, 189, 248, 255), width=lw, joint="curve")

    pts2 = [(int(s * 0.44), int(s * 0.76)), (int(s * 0.56), int(s * 0.76)), (int(s * 0.76), int(s * 0.56)), (int(s * 0.76), int(s * 0.44))]
    d.line(pts2, fill=(245, 197, 66, 255), width=lw, joint="curve")

    # ENIG Gold via pads + dark drill holes
    r_pad = int(s * 0.105)
    r_hole = int(s * 0.048)
    for (vx, vy) in [pts1[0], pts1[-1], pts2[0], pts2[-1]]:
        d.ellipse([vx - r_pad, vy - r_pad, vx + r_pad, vy + r_pad], fill=(245, 197, 66, 255))
        d.ellipse([vx - r_hole, vy - r_hole, vx + r_hole, vy + r_hole], fill=(14, 22, 34, 255))

    resample = getattr(Image, "Resampling", Image).LANCZOS
    out = im.resize((size, size), resample=resample)
    clean = Image.frombytes("RGBA", out.size, out.tobytes())
    dst.parent.mkdir(parents=True, exist_ok=True)
    clean.save(dst, format="PNG", optimize=True)


def main() -> int:
    icon_64 = REPO / "resources" / "icon.png"
    icon_24 = REPO / "plugins" / "icon_24.png"
    make_icon(64, icon_64)
    make_icon(24, icon_24)

    meta = json.loads((REPO / "metadata.json").read_text(encoding="utf-8"))
    ver = meta["versions"][0]["version"]

    # Package ONLY KiCad PCM allowed paths: /metadata.json, /resources/icon.png, /plugins/*
    DIST.mkdir(parents=True, exist_ok=True)
    zip_name = f"calligraphy-kicad-plugin-{ver}.zip"
    zip_path = DIST / zip_name

    members = [
        (REPO / "metadata.json", "metadata.json"),
        (icon_64, "resources/icon.png"),
        (REPO / "plugins" / "__init__.py", "plugins/__init__.py"),
        (REPO / "plugins" / "calligraphy_action_plugin.py", "plugins/calligraphy_action_plugin.py"),
        (REPO / "plugins" / "calligraphy_scrubber.py", "plugins/calligraphy_scrubber.py"),
        (REPO / "plugins" / "ipc_entry.py", "plugins/ipc_entry.py"),
        (REPO / "plugins" / "plugin.json", "plugins/plugin.json"),
        (REPO / "plugins" / "requirements.txt", "plugins/requirements.txt"),
        (icon_24, "plugins/icon_24.png"),
    ]
    install_size = 0
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for src, arc in members:
            assert src.is_file(), f"Missing {src}"
            zf.write(src, arcname=arc)
            install_size += src.stat().st_size

    raw_zip = zip_path.read_bytes()
    sha256 = hashlib.sha256(raw_zip).hexdigest()
    dl_size = len(raw_zip)

    # Emit exact official KiCad GitLab PCM submission directory
    PCM_OUT.mkdir(parents=True, exist_ok=True)
    (PCM_OUT / "resources").mkdir(parents=True, exist_ok=True)
    (PCM_OUT / "resources" / "icon.png").write_bytes(icon_64.read_bytes())

    pcm_meta = json.loads(json.dumps(meta))
    pcm_meta["versions"][0].update({
        "download_url": f"https://github.com/calligraphysystems/calligraphy-kicad-plugin/releases/download/v{ver}/{zip_name}",
        "download_sha256": sha256,
        "download_size": dl_size,
        "install_size": install_size,
    })
    if len(pcm_meta["versions"]) > 1:
        pcm_meta["versions"][1].update({
            "download_url": f"https://github.com/calligraphysystems/calligraphy-kicad-plugin/releases/download/v{ver}/{zip_name}",
            "download_sha256": sha256,
            "download_size": dl_size,
            "install_size": install_size,
        })
    (PCM_OUT / "metadata.json").write_text(json.dumps(pcm_meta, indent=2) + "\n", encoding="utf-8")

    # Keep repository.json and packages.json synchronized with exact release hashes
    packages_path = REPO / "packages.json"
    packages_obj = {"packages": [pcm_meta]}
    packages_path.write_text(json.dumps(packages_obj, indent=2) + "\n", encoding="utf-8")
    pkg_bytes = packages_path.read_bytes()
    pkg_sha = hashlib.sha256(pkg_bytes).hexdigest()

    repo_json_path = REPO / "repository.json"
    if repo_json_path.is_file():
        import datetime as _dt
        now_utc = _dt.datetime.now(_dt.timezone.utc)
        repo_obj = json.loads(repo_json_path.read_text(encoding="utf-8"))
        repo_obj["packages"]["sha256"] = pkg_sha
        repo_obj["packages"]["update_time_utc"] = now_utc.strftime("%Y-%m-%d %H:%M:%S")
        repo_obj["packages"]["update_timestamp"] = int(now_utc.timestamp())
        res_zip = REPO / "resources.zip"
        if res_zip.is_file():
            with zipfile.ZipFile(res_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as rzf:
                rzf.write(icon_64, arcname="com.calligraphyeda.kicad-plugin/icon.png")
            rbytes = res_zip.read_bytes()
            repo_obj["resources"]["sha256"] = hashlib.sha256(rbytes).hexdigest()
            repo_obj["resources"]["update_time_utc"] = now_utc.strftime("%Y-%m-%d %H:%M:%S")
            repo_obj["resources"]["update_timestamp"] = int(now_utc.timestamp())
        repo_json_path.write_text(json.dumps(repo_obj, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "ok": True,
        "zip_path": str(zip_path),
        "download_sha256": sha256,
        "download_size": dl_size,
        "install_size": install_size,
        "icon_64_bytes": icon_64.stat().st_size,
        "icon_24_bytes": icon_24.stat().st_size,
        "pcm_submission_dir": str(PCM_OUT),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
