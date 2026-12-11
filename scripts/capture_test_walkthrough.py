# -*- coding: utf-8 -*-
"""
scripts/capture_test_walkthrough.py
-----------------------------------
Chạy thực tế toàn bộ 10 kịch bản kiểm thử (pytest + đủ 13 lệnh CLI của myfs_cli.py
bao phủ tất cả các mục 4.1 -> 4.7 trong MyFS.md), thu thập nguyên văn stdout/stderr
và vẽ 10 ảnh chụp khung giao diện Windows PowerShell sắc nét bằng Pillow vào
`docs/screenshots/` phục vụ nhúng trực tiếp vào `BAO_CAO_KIEM_THU.md`.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

from PIL import Image, ImageDraw, ImageFont
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from myfs.types import MYFS_ATTR_ARCHIVE, MYFS_ATTR_HIDDEN, MYFS_ATTR_READONLY
from myfs.win32_utils import set_windows_attributes

SHOT_DIR = ROOT_DIR / "docs" / "screenshots"
DEMO_DIR = ROOT_DIR / "demo_work"
console = Console()


@dataclass
class CommandRun:
    display_cmd: str
    stdout: str
    stderr: str
    returncode: int


def run_cmd(args: List[str], display_cmd: str) -> CommandRun:
    """Thực thi lệnh thực tế và thu thập nguyên văn stdout/stderr/returncode."""
    proc = subprocess.run(
        args,
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return CommandRun(
        display_cmd=display_cmd,
        stdout=proc.stdout.rstrip("\r\n"),
        stderr=proc.stderr.rstrip("\r\n"),
        returncode=proc.returncode,
    )


def load_fonts(font_size: int = 15, title_size: int = 14):
    win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    reg = next((p for p in [win_fonts / "consola.ttf", win_fonts / "CascadiaMono.ttf", win_fonts / "cour.ttf"] if p.exists()), None)
    bold = next((p for p in [win_fonts / "consolab.ttf", win_fonts / "CascadiaMono.ttf", win_fonts / "courbd.ttf"] if p.exists()), reg)
    ui = next((p for p in [win_fonts / "segoeui.ttf", win_fonts / "arial.ttf"] if p.exists()), reg)
    if reg is None:
        d = ImageFont.load_default()
        return d, d, d
    return (
        ImageFont.truetype(str(reg), font_size),
        ImageFont.truetype(str(bold), font_size),
        ImageFont.truetype(str(ui), title_size),
    )


def colorize_line(line: str) -> List[Tuple[str, Tuple[int, int, int], bool]]:
    C_TEXT   = (220, 224, 232)
    C_MUTED  = (124, 134, 152)
    C_GREEN  = (78, 217, 133)
    C_RED    = (248, 108, 118)
    C_CYAN   = (86, 204, 242)
    C_YELLOW = (246, 206, 98)
    C_BLUE   = (112, 168, 255)
    C_PURPLE = (196, 148, 255)

    stripped = line.strip()
    if re.fullmatch(r"[+\-=|]+", stripped) and len(stripped) >= 10:
        return [(line, C_MUTED, False)]
    if stripped.startswith("[MyFS]"):
        return [("[MyFS]", C_CYAN, True), (line[len("[MyFS]"):], C_TEXT, False)]
    if "[OK]" in line:
        idx = line.index("[OK]")
        return [(line[:idx], C_MUTED if line[:idx].strip() == "|" else C_TEXT, False), ("[OK]", C_GREEN, True), (line[idx + 4:], C_GREEN, True)]
    if "[FAIL]" in line or "[ERROR]" in line:
        tok = "[FAIL]" if "[FAIL]" in line else "[ERROR]"
        idx = line.index(tok)
        return [(line[:idx], C_TEXT, False), (tok, C_RED, True), (line[idx + len(tok):], C_RED, False)]
    if "PASSED" in line and ("::" in line or "passed" in line):
        parts = re.split(r"(PASSED)", line)
        return [(p, C_GREEN, True) if p == "PASSED" else (p, C_TEXT, False) for p in parts if p]
    if "passed in" in line and "===" in line:
        return [(line, C_GREEN, True)]
    if "ERR_" in line or "UNRECOVERABLE" in line:
        parts = re.split(r"(ERR_[A-Z0-9_]+|UNRECOVERABLE|DELETED)", line)
        out = []
        for p in parts:
            if not p:
                continue
            if p.startswith("ERR_") or p == "UNRECOVERABLE":
                out.append((p, C_RED, True))
            elif p == "DELETED":
                out.append((p, C_YELLOW, True))
            else:
                out.append((p, C_TEXT, False))
        return out
    if "RECOVERABLE" in line:
        parts = re.split(r"(RECOVERABLE|DELETED)", line)
        out = []
        for p in parts:
            if not p:
                continue
            if p == "RECOVERABLE":
                out.append((p, C_GREEN, True))
            elif p == "DELETED":
                out.append((p, C_YELLOW, True))
            else:
                out.append((p, C_TEXT, False))
        return out
    if line.startswith("|") and any(k in line for k in ("ACTIVE", "MasterKey", "CustomPass", "ClearText")):
        parts = re.split(r"(ACTIVE|MasterKey|CustomPass|ClearText)", line)
        cmap = {"ACTIVE": (C_GREEN, True), "MasterKey": (C_CYAN, False), "CustomPass": (C_PURPLE, False), "ClearText": (C_YELLOW, False)}
        return [(p, cmap[p][0], cmap[p][1]) if p in cmap else (p, C_TEXT, False) for p in parts if p]

    m = re.match(r"^(\s+[A-Za-z0-9_ /().-]+?\s*:\s*)(.*)$", line)
    if m:
        label, val = m.group(1), m.group(2)
        vc = C_TEXT
        if any(tok in val for tok in ("VALID", "MATCHED", "VERIFIED", "LOCKED", "True")):
            vc = C_GREEN
        elif "DUAL_DISK" in val or "STANDALONE" in val or "FIFO" in val:
            vc = C_CYAN
        elif "WinFsp" in val:
            vc = C_YELLOW
        return [(label, C_BLUE, False), (val, vc, False)]
    return [(line, C_TEXT, False)]


def render_screenshot(
    title: str,
    runs: List[CommandRun],
    out_path: Path,
    font_size: int = 15,
    max_cols: int = 148,
) -> Path:
    font_reg, font_bold, font_ui = load_fonts(font_size=font_size, title_size=14)
    bbox = font_reg.getbbox("M")
    char_w = font_reg.getlength("M")
    line_h = int((bbox[3] - bbox[1]) * 1.48) + 3
    prompt_prefix = r"PS E:\Study\Assignment 7> "

    C_PROMPT = (98, 182, 255)
    C_CMD    = (246, 224, 130)
    C_ERR    = (248, 108, 118)
    C_OK     = (78, 217, 133)

    lines: List[List[Tuple[str, Tuple[int, int, int], bool]]] = []

    def wrap(s: str, width: int) -> List[str]:
        if len(s) <= width:
            return [s]
        chunks = []
        while len(s) > width:
            chunks.append(s[:width])
            s = s[width:]
        if s:
            chunks.append(s)
        return chunks

    for idx, r in enumerate(runs):
        if idx > 0:
            lines.append([("", (220, 224, 232), False)])
        avail = max(50, max_cols - len(prompt_prefix))
        for wi, chunk in enumerate(wrap(r.display_cmd, avail)):
            pfx = prompt_prefix if wi == 0 else "   "
            lines.append([(pfx, C_PROMPT, True), (chunk, C_CMD, True)])
        if r.stdout:
            for ln in r.stdout.splitlines():
                for wln in wrap(ln.replace("\t", "    "), max_cols):
                    lines.append(colorize_line(wln))
        if r.stderr:
            for ln in r.stderr.splitlines():
                for wln in wrap(ln.replace("\t", "    "), max_cols):
                    if "[FAIL]" in wln or "[ERROR]" in wln or "Chi tiet:" in wln:
                        lines.append(colorize_line(wln))
                    else:
                        lines.append([(wln, C_ERR, False)])
        if r.returncode != 0:
            lines.append([(f"  -> Process exited with code {r.returncode}", C_ERR, True)])

    max_chars = max((sum(len(seg[0]) for seg in ln) for ln in lines), default=86)
    max_chars = max(max_chars, 88)

    pad_x, pad_y = 24, 18
    titlebar_h, statusbar_h, outer = 40, 28, 16
    term_w = int(max_chars * char_w) + pad_x * 2
    term_h = titlebar_h + pad_y * 2 + len(lines) * line_h + statusbar_h
    img = Image.new("RGB", (term_w + outer * 2, term_h + outer * 2), (242, 245, 250))
    draw = ImageDraw.Draw(img)

    x0, y0 = outer, outer
    x1, y1 = x0 + term_w, y0 + term_h
    draw.rounded_rectangle([x0 + 4, y0 + 5, x1 + 4, y1 + 5], radius=12, fill=(210, 216, 228))
    draw.rounded_rectangle([x0, y0, x1, y1], radius=10, fill=(18, 21, 28), outline=(62, 70, 88), width=2)

    draw.rounded_rectangle([x0 + 1, y0 + 1, x1 - 1, y0 + titlebar_h], radius=9, fill=(32, 36, 46))
    draw.rectangle([x0 + 1, y0 + titlebar_h - 10, x1 - 1, y0 + titlebar_h], fill=(32, 36, 46))
    draw.line([x0 + 1, y0 + titlebar_h, x1 - 1, y0 + titlebar_h], fill=(62, 70, 88), width=1)

    dy = y0 + titlebar_h // 2
    draw.ellipse([x0 + 16, dy - 6, x0 + 28, dy + 6], fill=(255, 95, 86))
    draw.ellipse([x0 + 36, dy - 6, x0 + 48, dy + 6], fill=(255, 189, 46))
    draw.ellipse([x0 + 56, dy - 6, x0 + 68, dy + 6], fill=(39, 201, 63))
    draw.text((x0 + 84, y0 + 11), f"Windows PowerShell  |  {title}", font=font_ui, fill=(215, 222, 235))

    rx = x1 - 24
    draw.text((rx - 62, y0 + 10), "_", font=font_ui, fill=(160, 168, 185))
    draw.rectangle([rx - 34, dy - 5, rx - 24, dy + 5], outline=(160, 168, 185), width=1)
    draw.line([rx - 6, dy - 5, rx + 4, dy + 5], fill=(180, 186, 200), width=1)
    draw.line([rx + 4, dy - 5, rx - 6, dy + 5], fill=(180, 186, 200), width=1)

    cy = y0 + titlebar_h + pad_y
    for segs in lines:
        cx = float(x0 + pad_x)
        for txt, col, is_b in segs:
            if not txt:
                continue
            fnt = font_bold if is_b else font_reg
            draw.text((cx, cy), txt, font=fnt, fill=col)
            cx += fnt.getlength(txt)
        cy += line_h

    sb_y0 = y1 - statusbar_h
    draw.line([x0 + 1, sb_y0, x1 - 1, sb_y0], fill=(62, 70, 88), width=1)
    draw.rounded_rectangle([x0 + 2, sb_y0 + 1, x1 - 2, y1 - 2], radius=8, fill=(26, 30, 40))
    last_code = runs[-1].returncode if runs else 0
    badge = f"EXIT CODE: {last_code} (OK)" if last_code == 0 else f"EXIT CODE: {last_code} (EXPECTED ERROR)"
    bcol = C_OK if last_code == 0 else (246, 206, 98)
    draw.text((x0 + 16, sb_y0 + 6), "MyFS Python v1.0 | AES-256-CTR + HMAC-SHA256", font=font_ui, fill=(140, 150, 170))
    draw.text((x1 - font_ui.getlength(badge) - 16, sb_y0 + 6), badge, font=font_ui, fill=bcol)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG")
    return out_path


def main() -> None:
    console.print(Panel.fit(
        "[bold cyan]MyFS Full Test Walkthrough & CLI Screenshot Capturer[/bold cyan]\n"
        "Chay thuc te toan bo 10 kich ban -> Chup 10 anh CLI vao docs/screenshots/",
        border_style="cyan",
    ))

    if DEMO_DIR.exists():
        # Gỡ ReadOnly trên mọi tệp tạm trước khi xóa thư mục demo_work
        for p in DEMO_DIR.rglob("*"):
            if p.is_file():
                set_windows_attributes(p, MYFS_ATTR_ARCHIVE)
        shutil.rmtree(DEMO_DIR)
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    SHOT_DIR.mkdir(parents=True, exist_ok=True)

    py = sys.executable
    cli = "myfs_cli.py"
    shots: List[Tuple[str, Path]] = []

    # 1. Kiểm tra môi trường & chạy pytest -v
    console.print("[yellow]01/10[/yellow] Chay kiem tra moi truong & pytest -v...")
    r_pyver = run_cmd([py, "--version"], "python --version")
    r_pytest = run_cmd([py, "-m", "pytest", "-v"], "python -m pytest -v")
    assert r_pytest.returncode == 0
    shots.append(("01_env_and_pytest", render_screenshot(
        "Kich ban 1 - Kiem tra moi truong & Bo kiem thu tu dong (pytest -v)",
        [r_pyver, r_pytest],
        SHOT_DIR / "01_env_and_pytest.png",
    )))

    # 2. Giao diện --help
    console.print("[yellow]02/10[/yellow] Chay myfs_cli.py --help...")
    r_help = run_cmd([py, cli, "--help"], "python myfs_cli.py --help")
    assert r_help.returncode == 0
    shots.append(("02_cli_help", render_screenshot(
        "Kich ban 2 - Giao dien dong lenh MyFS Manager CLI (--help)",
        [r_help],
        SHOT_DIR / "02_cli_help.png",
    )))

    # 3. CreateVolume (Standalone + Dual-Disk) & Info
    console.print("[yellow]03/10[/yellow] Chay Chuc nang 1: create (Standalone & Dual-Disk) + info...")
    sa_dri = r"demo_work\Standalone.DRI"
    dd_dri = r"demo_work\Cloud_MyFS.DRI"
    dd_key = r"demo_work\USB_MyFS.KEY"
    r_c_sa = run_cmd(
        [py, cli, "create", "--dri", sa_dri, "--mode", "standalone", "--size", "4", "--password", "Master@2026!"],
        r'python myfs_cli.py create --dri demo_work\Standalone.DRI --mode standalone --size 4 --password "Master@2026!"',
    )
    r_c_dd = run_cmd(
        [py, cli, "create", "--dri", dd_dri, "--key", dd_key, "--mode", "dual", "--size", "2", "--password", "Master@2026!"],
        r'python myfs_cli.py create --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --mode dual --size 2 --password "Master@2026!"',
    )
    r_info = run_cmd(
        [py, cli, "info", "--dri", dd_dri, "--key", dd_key],
        r"python myfs_cli.py info --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY",
    )
    assert r_c_sa.returncode == 0 and r_c_dd.returncode == 0 and r_info.returncode == 0
    shots.append(("03_create_and_info", render_screenshot(
        "Kich ban 3 - Tao Volume (Standalone & Dual-Disk, 600k PBKDF2) & Inspect Header",
        [r_c_sa, r_c_dd, r_info],
        SHOT_DIR / "03_create_and_info.png",
    )))

    # 4. MountVolume hợp lệ (Standalone + Dual-Disk)
    console.print("[yellow]04/10[/yellow] Chay Chuc nang 2: mount hop le...")
    r_m_sa = run_cmd(
        [py, cli, "mount", "--dri", sa_dri, "--password", "Master@2026!", "--drive", "M:"],
        r'python myfs_cli.py mount --dri demo_work\Standalone.DRI --password "Master@2026!" --drive M:',
    )
    r_m_dd = run_cmd(
        [py, cli, "mount", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!"],
        r'python myfs_cli.py mount --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!"',
    )
    assert r_m_sa.returncode == 0 and r_m_dd.returncode == 0
    shots.append(("04_mount_valid", render_screenshot(
        "Kich ban 4 - Xac thuc & Mo Volume hop le (CRC32, UUID, PBKDF2, Global HMAC, VirtualLock)",
        [r_m_sa, r_m_dd],
        SHOT_DIR / "04_mount_valid.png",
    )))

    # 5. MountVolume bảo mật (4 kịch bản lỗi/tấn công)
    console.print("[yellow]05/10[/yellow] Chay Chuc nang 2: kiem thu bao mat (4 tinh huong loi)...")
    run_cmd([py, cli, "create", "--dri", r"demo_work\Other.DRI", "--key", r"demo_work\Other.KEY", "--mode", "dual", "--size", "1", "--password", "Master@2026!", "--iterations", "10000"], "other")
    t_key = DEMO_DIR / "Tampered_USB.KEY"
    shutil.copy2(ROOT_DIR / dd_key, t_key)
    raw_k = bytearray(t_key.read_bytes())
    raw_k[256 + 600] ^= 0x01
    t_key.write_bytes(raw_k)

    r_e1 = run_cmd(
        [py, cli, "mount", "--dri", dd_dri, "--key", dd_key, "--password", "SaiMatKhau999"],
        r'python myfs_cli.py mount --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "SaiMatKhau999"',
    )
    r_e2 = run_cmd(
        [py, cli, "mount", "--dri", dd_dri, "--key", r"demo_work\Missing_USB.KEY", "--password", "Master@2026!"],
        r'python myfs_cli.py mount --dri demo_work\Cloud_MyFS.DRI --key demo_work\Missing_USB.KEY --password "Master@2026!"',
    )
    r_e3 = run_cmd(
        [py, cli, "mount", "--dri", dd_dri, "--key", r"demo_work\Other.KEY", "--password", "Master@2026!"],
        r'python myfs_cli.py mount --dri demo_work\Cloud_MyFS.DRI --key demo_work\Other.KEY --password "Master@2026!"',
    )
    r_e4 = run_cmd(
        [py, cli, "mount", "--dri", dd_dri, "--key", r"demo_work\Tampered_USB.KEY", "--password", "Master@2026!"],
        r'python myfs_cli.py mount --dri demo_work\Cloud_MyFS.DRI --key demo_work\Tampered_USB.KEY --password "Master@2026!"',
    )
    assert r_e1.returncode == 8 and r_e2.returncode == 6 and r_e3.returncode == 7 and r_e4.returncode == 9
    shots.append(("05_mount_security_errors", render_screenshot(
        "Kich ban 5 - Kiem thu bao mat MountVolume (4 tinh huong loi & gia mao 1 bit)",
        [r_e1, r_e2, r_e3, r_e4],
        SHOT_DIR / "05_mount_security_errors.png",
    )))

    # 6. ImportFile & ListFiles (MasterKey, CustomPass, chặn >1000 MiB)
    console.print("[yellow]06/10[/yellow] Chay Chuc nang 3 & 4: import (MasterKey, CustomPass, >1000MiB) & list...")
    src_dir = DEMO_DIR / "host_origin"
    src_dir.mkdir(parents=True, exist_ok=True)
    f_report = src_dir / "BaoCao_Mat.pdf"
    f_report.write_bytes(b"%PDF-1.7 MYFS DEMO REPORT " + os.urandom(180_000))
    set_windows_attributes(f_report, MYFS_ATTR_READONLY | MYFS_ATTR_HIDDEN | MYFS_ATTR_ARCHIVE)

    f_secret = src_dir / "private_key.pem"
    f_secret.write_bytes(b"-----BEGIN PRIVATE KEY-----\nMyFS-Custom-Pass-Secret-2026\n-----END PRIVATE KEY-----\n")

    f_huge = src_dir / "over_1000mb.iso"
    with open(f_huge, "wb") as fh:
        fh.seek(1001 * 1024 * 1024 - 1)
        fh.write(b"\x00")

    r_imp1 = run_cmd(
        [py, cli, "import", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--file", str(f_report)],
        r'python myfs_cli.py import --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --file demo_work\host_origin\BaoCao_Mat.pdf',
    )
    r_imp2 = run_cmd(
        [py, cli, "import", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--file", str(f_secret), "--file-password", "FilePass#123"],
        r'python myfs_cli.py import --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --file demo_work\host_origin\private_key.pem --file-password "FilePass#123"',
    )
    r_imp_huge = run_cmd(
        [py, cli, "import", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--file", str(f_huge)],
        r'python myfs_cli.py import --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --file demo_work\host_origin\over_1000mb.iso',
    )
    r_list = run_cmd(
        [py, cli, "list", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!"],
        r'python myfs_cli.py list --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!"',
    )
    assert r_imp1.returncode == 0 and r_imp2.returncode == 0 and r_imp_huge.returncode == 11 and r_list.returncode == 0
    f_huge.unlink()
    shots.append(("06_import_and_list", render_screenshot(
        "Kich ban 6 - Import tap tin (MasterKey, CustomPass, chan >1000 MiB) & ListFiles",
        [r_imp1, r_imp2, r_imp_huge, r_list],
        SHOT_DIR / "06_import_and_list.png",
        font_size=14,
    )))

    # 7. ExportFile (RESTORE_ORIGINAL, CUSTOM_DIR, sai mật khẩu file, giả mạo dữ liệu .DRI)
    console.print("[yellow]07/10[/yellow] Chay Chuc nang 5: export (Restore Original, Custom Dir, WrongPass, Tamper HMAC)...")
    # Xóa file gốc để chứng minh RESTORE_ORIGINAL tự tạo lại đúng đường dẫn + khôi phục thuộc tính
    set_windows_attributes(f_report, MYFS_ATTR_ARCHIVE)
    f_report.unlink()

    r_exp1 = run_cmd(
        [py, cli, "export", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "BaoCao_Mat.pdf", "--restore-original"],
        r'python myfs_cli.py export --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target BaoCao_Mat.pdf --restore-original',
    )
    r_exp_bad = run_cmd(
        [py, cli, "export", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "private_key.pem", "--out-dir", r"demo_work\exported", "--file-password", "WrongFilePass"],
        r'python myfs_cli.py export --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target private_key.pem --out-dir demo_work\exported --file-password "WrongFilePass"',
    )
    r_exp2 = run_cmd(
        [py, cli, "export", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "private_key.pem", "--out-dir", r"demo_work\exported", "--file-password", "FilePass#123"],
        r'python myfs_cli.py export --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target private_key.pem --out-dir demo_work\exported --file-password "FilePass#123"',
    )

    # Tạo bản sao .DRI bị sửa 1 bit trong Data Region để chứng minh Encrypt-then-MAC chặn xuất dữ liệu hỏng
    tampered_dri = DEMO_DIR / "CorruptedData.DRI"
    shutil.copy2(ROOT_DIR / dd_dri, tampered_dri)
    raw_d = bytearray(tampered_dri.read_bytes())
    raw_d[65536 + 16] ^= 0xFF  # Sửa dữ liệu tại Cluster 1 (offset 65536)
    tampered_dri.write_bytes(raw_d)
    r_exp_tamper = run_cmd(
        [py, cli, "export", "--dri", str(tampered_dri), "--key", dd_key, "--password", "Master@2026!", "--target", "BaoCao_Mat.pdf", "--out-dir", r"demo_work\exported"],
        r'python myfs_cli.py export --dri demo_work\CorruptedData.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target BaoCao_Mat.pdf --out-dir demo_work\exported',
    )
    assert r_exp1.returncode == 0 and r_exp_bad.returncode == 16 and r_exp2.returncode == 0 and r_exp_tamper.returncode == 17
    shots.append(("07_export_and_tamper", render_screenshot(
        "Kich ban 7 - Export (Restore Original, Custom Dir, Wrong File Pass & Chan gia mao HMAC)",
        [r_exp1, r_exp_bad, r_exp2, r_exp_tamper],
        SHOT_DIR / "07_export_and_tamper.png",
        font_size=14,
    )))

    # 8. Quản lý mật khẩu O(1), thuộc tính Windows & bật/tắt isCritical tại chỗ
    console.print("[yellow]08/10[/yellow] Chay Chuc nang 6: passwd O(1), attrib, critical disable/enable, master-passwd O(1)...")
    r_pw = run_cmd(
        [py, cli, "passwd", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "BaoCao_Mat.pdf", "--auth-password", "Master@2026!", "--new-password", "ReportPass#99"],
        r'python myfs_cli.py passwd --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target BaoCao_Mat.pdf --auth-password "Master@2026!" --new-password "ReportPass#99"',
    )
    r_attr_fail = run_cmd(
        [py, cli, "attrib", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "BaoCao_Mat.pdf", "--set", "R-SA", "--auth-password", "WrongPass"],
        r'python myfs_cli.py attrib --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target BaoCao_Mat.pdf --set R-SA --auth-password "WrongPass"',
    )
    r_attr_ok = run_cmd(
        [py, cli, "attrib", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "BaoCao_Mat.pdf", "--set", "R-SA", "--auth-password", "ReportPass#99"],
        r'python myfs_cli.py attrib --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target BaoCao_Mat.pdf --set R-SA --auth-password "ReportPass#99"',
    )
    r_crit_off = run_cmd(
        [py, cli, "critical", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "BaoCao_Mat.pdf", "--disable", "--auth-password", "ReportPass#99"],
        r'python myfs_cli.py critical --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target BaoCao_Mat.pdf --disable --auth-password "ReportPass#99"',
    )
    r_crit_on = run_cmd(
        [py, cli, "critical", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--target", "BaoCao_Mat.pdf", "--enable"],
        r'python myfs_cli.py critical --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --target BaoCao_Mat.pdf --enable',
    )
    r_mpw = run_cmd(
        [py, cli, "master-passwd", "--dri", dd_dri, "--key", dd_key, "--password", "Master@2026!", "--new-password", "MasterNew@2026!"],
        r'python myfs_cli.py master-passwd --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "Master@2026!" --new-password "MasterNew@2026!"',
    )
    assert r_pw.returncode == 0 and r_attr_fail.returncode == 16 and r_attr_ok.returncode == 0
    assert r_crit_off.returncode == 0 and r_crit_on.returncode == 0 and r_mpw.returncode == 0
    shots.append(("08_security_and_passwd", render_screenshot(
        "Kich ban 8 - Quan ly mat khau O(1), thuoc tinh Windows & chuyen doi isCritical tai cho",
        [r_pw, r_attr_fail, r_attr_ok, r_crit_off, r_crit_on, r_mpw],
        SHOT_DIR / "08_security_and_passwd.png",
        font_size=14,
    )))

    # 9. Xóa mềm (SoftDelete), List --show-deleted & Phục hồi (RecoverFile)
    console.print("[yellow]09/10[/yellow] Chay Chuc nang 7A & 7C: delete, list --show-deleted, recover...")
    r_del = run_cmd(
        [py, cli, "delete", "--dri", dd_dri, "--key", dd_key, "--password", "MasterNew@2026!", "--target", "BaoCao_Mat.pdf", "--auth-password", "MasterNew@2026!"],
        r'python myfs_cli.py delete --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "MasterNew@2026!" --target BaoCao_Mat.pdf --auth-password "MasterNew@2026!"',
    )
    r_list_del = run_cmd(
        [py, cli, "list", "--dri", dd_dri, "--key", dd_key, "--password", "MasterNew@2026!", "--show-deleted"],
        r'python myfs_cli.py list --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "MasterNew@2026!" --show-deleted',
    )
    r_rec = run_cmd(
        [py, cli, "recover", "--dri", dd_dri, "--key", dd_key, "--password", "MasterNew@2026!", "--target", "BaoCao_Mat.pdf"],
        r'python myfs_cli.py recover --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "MasterNew@2026!" --target BaoCao_Mat.pdf',
    )
    r_list_after = run_cmd(
        [py, cli, "list", "--dri", dd_dri, "--key", dd_key, "--password", "MasterNew@2026!"],
        r'python myfs_cli.py list --dri demo_work\Cloud_MyFS.DRI --key demo_work\USB_MyFS.KEY --password "MasterNew@2026!"',
    )
    assert r_del.returncode == 0 and r_list_del.returncode == 0 and r_rec.returncode == 0 and r_list_after.returncode == 0
    shots.append(("09_soft_delete_and_recover", render_screenshot(
        "Kich ban 9 - Xoa mem (Bit 31 FAT), List --show-deleted & Phuc hoi kiem tra HMAC",
        [r_del, r_list_del, r_rec, r_list_after],
        SHOT_DIR / "09_soft_delete_and_recover.png",
        font_size=14,
        max_cols=155,
    )))

    # 10. Lazy Reclamation FIFO & Xóa vĩnh viễn (PermanentDelete / Wipe)
    console.print("[yellow]10/10[/yellow] Chay Chuc nang 7B & 7D: Lazy Reclamation FIFO & Wipe vinh vien...")
    # Tạo Volume nhỏ 1 MiB (16 clusters) để kích hoạt Lazy Reclamation FIFO ngay trên CLI
    sm_dri = r"demo_work\Small_1MB.DRI"
    sm_key = r"demo_work\Small_1MB.KEY"
    run_cmd([py, cli, "create", "--dri", sm_dri, "--key", sm_key, "--mode", "dual", "--size", "1", "--password", "Pass@1MB", "--iterations", "10000"], "create 1mb")
    f_a = DEMO_DIR / "chunk_A.bin"
    f_b = DEMO_DIR / "chunk_B.bin"
    f_c = DEMO_DIR / "chunk_C.bin"
    f_a.write_bytes(os.urandom(400_000))  # 7 clusters
    f_b.write_bytes(os.urandom(400_000))  # 7 clusters -> còn 2 free
    f_c.write_bytes(os.urandom(400_000))  # 7 clusters -> sẽ thu hồi chunk_A.bin theo FIFO

    run_cmd([py, cli, "import", "--dri", sm_dri, "--key", sm_key, "--password", "Pass@1MB", "--file", str(f_a)], "imp A")
    run_cmd([py, cli, "import", "--dri", sm_dri, "--key", sm_key, "--password", "Pass@1MB", "--file", str(f_b)], "imp B")
    r_del_a = run_cmd(
        [py, cli, "delete", "--dri", sm_dri, "--key", sm_key, "--password", "Pass@1MB", "--target", "chunk_A.bin", "--auth-password", "Pass@1MB"],
        r'python myfs_cli.py delete --dri demo_work\Small_1MB.DRI --key demo_work\Small_1MB.KEY --password "Pass@1MB" --target chunk_A.bin --auth-password "Pass@1MB"',
    )
    r_imp_c = run_cmd(
        [py, cli, "import", "--dri", sm_dri, "--key", sm_key, "--password", "Pass@1MB", "--file", str(f_c)],
        r'python myfs_cli.py import --dri demo_work\Small_1MB.DRI --key demo_work\Small_1MB.KEY --password "Pass@1MB" --file demo_work\chunk_C.bin',
    )
    r_wipe_b = run_cmd(
        [py, cli, "wipe", "--dri", sm_dri, "--key", sm_key, "--password", "Pass@1MB", "--target", "chunk_B.bin", "--auth-password", "Pass@1MB"],
        r'python myfs_cli.py wipe --dri demo_work\Small_1MB.DRI --key demo_work\Small_1MB.KEY --password "Pass@1MB" --target chunk_B.bin --auth-password "Pass@1MB"',
    )
    r_list_fin = run_cmd(
        [py, cli, "list", "--dri", sm_dri, "--key", sm_key, "--password", "Pass@1MB", "--show-deleted"],
        r'python myfs_cli.py list --dri demo_work\Small_1MB.DRI --key demo_work\Small_1MB.KEY --password "Pass@1MB" --show-deleted',
    )
    assert r_del_a.returncode == 0 and r_imp_c.returncode == 0 and r_wipe_b.returncode == 0 and r_list_fin.returncode == 0
    shots.append(("10_lazy_reclaim_and_wipe", render_screenshot(
        "Kich ban 10 - Thu hoi luoi FIFO (Lazy Reclamation) & Xoa vinh vien (2-Pass Wipe)",
        [r_del_a, r_imp_c, r_wipe_b, r_list_fin],
        SHOT_DIR / "10_lazy_reclaim_and_wipe.png",
        font_size=14,
        max_cols=155,
    )))

    # Bảng tổng kết
    tbl = Table(title="10 Anh chup CLI thuc te da tao (docs/screenshots/)", header_style="bold cyan")
    tbl.add_column("STT", justify="center", width=5)
    tbl.add_column("Tep PNG", style="green")
    tbl.add_column("Kich thuoc (px)", justify="right")
    for i, (_, p) in enumerate(shots, 1):
        with Image.open(p) as im:
            tbl.add_row(str(i), p.name, f"{im.width} x {im.height}")
    console.print(tbl)

    # Dọn dẹp thư mục demo_work tạm sau khi chụp xong để giữ workspace sạch
    for p in DEMO_DIR.rglob("*"):
        if p.is_file():
            set_windows_attributes(p, MYFS_ATTR_ARCHIVE)
    shutil.rmtree(DEMO_DIR, ignore_errors=True)
    console.print("[bold green][OK] Hoan tat 10 kich ban kiem thu & da don dep thu muc tam demo_work/![/bold green]")


if __name__ == "__main__":
    main()
