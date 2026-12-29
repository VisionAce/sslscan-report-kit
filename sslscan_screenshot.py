import io
import math
import os
import re
import sys
import glob
import socket
import threading
import time
import subprocess
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, PngImagePlugin

# 載入 Excel 處理套件
try:
    import openpyxl
    from openpyxl.drawing.image import Image as ExcelImage
    from openpyxl.drawing.spreadsheet_drawing import OneCellAnchor, AnchorMarker
    from openpyxl.drawing.xdr import XDRPositiveSize2D
    from openpyxl.styles import PatternFill
    from openpyxl.utils import get_column_letter
    from openpyxl.utils.units import pixels_to_EMU
    EXCEL_SUPPORT = True
except ImportError:
    EXCEL_SUPPORT = False

# 輸出根目錄與三個分類資料夾
OUTPUT_ROOT = Path("output")
CATEGORIES = ["TLS", "Cipher", "Certificate"]

# 掃描等待設定（秒）。可在字典中依網域或「網域:連接埠」指定較長的等待時間。
SCAN_PROGRESS_SEC = 20
SCAN_TIMEOUT_SEC = 120
SCAN_TIMEOUT_BY_DOMAIN: dict[str, int] = {}
TCP_CHECK_TIMEOUT_SEC = 5

# Excel 圖片水平間距設定（額外多留出的空白欄位數，數字越大圖片間隔越寬）
EXCEL_IMAGE_GAP_COLS = 2

# 終端機版面設定
MAX_TERMINAL_COLS = 96
FONT_SIZE = 16
PNG_RENDER_SCALE = 2
PNG_DISPLAY_SIZE_KEY = "sslscan_display_size"
BG_COLOR = (14, 14, 14)
DEFAULT_FG = (204, 204, 204)
SECTION_HEADERS = (
    "SSL/TLS Protocols:",
    "Supported Server Cipher(s):",
    "Server Key Exchange Group(s):",
    "SSL Certificate:",
)

# Windows Terminal 配色表
ANSI_COLORS = {
    "30": BG_COLOR, "31": (231, 72, 86), "32": (0, 205, 0), "33": (249, 241, 165),
    "34": (59, 120, 255), "35": (180, 0, 158), "36": (97, 214, 214), "37": (242, 242, 242),
    "90": (118, 118, 118), "91": (231, 72, 86), "92": (0, 205, 0), "93": (249, 241, 165),
    "94": (59, 120, 255), "95": (180, 0, 158), "96": (97, 214, 214), "97": (255, 255, 255),
}

# 常見 ECC 曲線名稱對應實際金鑰位元長度
ECC_CURVE_BITS = {
    "secp160r1": 160, "secp192r1": 192, "prime192v1": 192, "secp224r1": 224,
    "prime239v1": 239, "secp256r1": 256, "secp256k1": 256, "prime256v1": 256,
    "secp384r1": 384, "secp521r1": 521, "ed25519": 256, "ed448": 448,
}

ANSI_ESCAPE_RE = re.compile(r"\x1b\[([0-9;]*)m")
NON_COLOR_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return NON_COLOR_ESCAPE_RE.sub("", text)


def run_sslscan(domain: str, timeout_sec: int = SCAN_TIMEOUT_SEC) -> str:
    """在等待掃描結果時提示進度，直到掃描完成或達到總逾時。"""
    progress_timer = None
    if timeout_sec > SCAN_PROGRESS_SEC:
        progress_timer = threading.Timer(
            SCAN_PROGRESS_SEC,
            print,
            args=(f"    [...] {domain} 已掃描 {SCAN_PROGRESS_SEC} 秒，繼續等待（上限 {timeout_sec} 秒）。",),
            kwargs={"flush": True},
        )
        progress_timer.daemon = True
        progress_timer.start()
    try:
        raw_output = capture_sslscan_output(domain, timeout_sec)
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"sslscan 在 {timeout_sec} 秒內未完成") from None
    finally:
        if progress_timer is not None:
            progress_timer.cancel()
            progress_timer.join()

    if "\x1b[" not in raw_output:
        raw_output = apply_fallback_colors(raw_output)
    return raw_output


def capture_sslscan_output(domain: str, timeout_sec: int) -> str:
    cmd = ["sslscan", "--iana-names", "--no-compression", "--no-fallback", "--no-heartbleed", "--no-renegotiation", domain]
    if os.name != "nt":
        import pty
        import select

        master_fd, slave_fd = pty.openpty()
        process = subprocess.Popen(cmd, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, close_fds=True)
        os.close(slave_fd)
        chunks = []
        deadline = time.monotonic() + timeout_sec
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout_sec)
                ready, _, _ = select.select([master_fd], [], [], min(1.0, remaining))
                if ready:
                    try:
                        data = os.read(master_fd, 4096)
                        if not data:
                            break
                        chunks.append(data.decode("utf-8", errors="replace"))
                    except OSError:
                        break
                elif process.poll() is not None:
                    break
            process.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            os.close(master_fd)
            if process.poll() is None:
                process.kill()
                process.wait()
        return "".join(chunks).replace("\r\n", "\n")

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
    )
    return result.stdout + result.stderr


def diagnose_tcp_connection(domain: str) -> str:
    host, port = domain, 443
    if domain.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::([0-9]+))?", domain)
        if match is None:
            return "無法辨識掃描目標的位址或連接埠"
        host = match[1]
        port = int(match[2]) if match[2] else port
    elif domain.count(":") == 1:
        host, _, port_text = domain.partition(":")
        if not re.fullmatch(r"[0-9]+", port_text):
            return "無法辨識掃描目標的連接埠"
        port = int(port_text)

    if not host or not 1 <= port <= 65535:
        return "無效的位址或連接埠"

    try:
        with socket.create_connection((host, port), timeout=TCP_CHECK_TIMEOUT_SEC):
            return f"TCP {port} 可連線"
    except socket.gaierror as exc:
        return f"DNS 解析失敗 ({exc})"
    except ConnectionRefusedError:
        return f"TCP {port} 連線被拒絕"
    except TimeoutError:
        return f"TCP {port} 連線逾時"
    except (OSError, UnicodeError) as exc:
        return f"TCP {port} 連線失敗 ({exc})"


def apply_fallback_colors(text: str) -> str:
    colored_lines = []
    for line in text.splitlines():
        if line.strip() in SECTION_HEADERS:
            line = f"  \x1b[36m{line.strip()}\x1b[0m"
        elif line.lstrip().startswith("Not valid before:"):
            label, separator, date = line.partition(": ")
            line = f"{label}{separator}\x1b[32m{date}\x1b[0m"
        else:
            if line.lstrip().startswith(("Accepted ", "Preferred ")):
                line = re.sub(
                    r"\b(Preferred|TLSv1\.3|TLS_(?:AES_(?:128|256)_GCM|ECDHE_\w+_WITH_AES_\w+_GCM)_SHA\d+|25519)\b",
                    "\x1b[32m" r"\1" "\x1b[0m",
                    line,
                )
            line = re.sub(
                r"\b(1[1-9]\d|[2-9]\d{2}|\d{4,})(?= +bits\b)|\b(x25519|disabled)\b|\bTLSv1\.3(?=\s+enabled\b)",
                "\x1b[32m" r"\g<0>" "\x1b[0m",
                line,
            )
            line = re.sub(r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)(\s+)enabled", r"\1\2" "\x1b[31menabled\x1b[0m", line)
        colored_lines.append(line)
    return "\n".join(colored_lines)


def parse_sections(raw_output: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {"TLS": [], "Cipher": [], "Certificate": []}
    current_section = None
    header_lines = []

    for raw_line in raw_output.splitlines():
        clean_line = strip_ansi(raw_line).strip()
        if clean_line.startswith("Testing SSL server"):
            header_lines.append(raw_line)
            continue
        if clean_line.startswith("SSL/TLS Protocols:"):
            current_section = "TLS"
            if header_lines:
                sections["TLS"].extend(header_lines)
                sections["TLS"].append("")
                header_lines.clear()
            sections[current_section].append(raw_line)
            continue
        elif clean_line.startswith("Supported Server Cipher(s):"):
            current_section = "Cipher"
            sections[current_section].append(raw_line)
            continue
        elif clean_line.startswith("Server Key Exchange Group(s):"):
            current_section = None
            continue
        elif clean_line.startswith("SSL Certificate:"):
            current_section = "Certificate"
            sections[current_section].append(raw_line)
            continue

        if current_section in sections:
            sections[current_section].append(raw_line)

    for key in sections:
        while sections[key] and not strip_ansi(sections[key][0]).strip():
            sections[key].pop(0)
        while sections[key] and not strip_ansi(sections[key][-1]).strip():
            sections[key].pop()

    return sections


def detect_connection_error(raw_output: str, sections: dict[str, list[str]]) -> str | None:
    """檢查是否因 DNS 解析失敗、拒絕連線或防火牆阻擋而未取得任何掃描結果"""
    states = re.findall(
        r"^\s*(?:SSL|TLS)v?[\d.]+\s+(enabled|disabled?)\b",
        strip_ansi("\n".join(sections["TLS"])), re.I | re.M,
    )
    if any(state.lower() == "enabled" for state in states):
        return None
    if states:
        return "所有 SSL/TLS 協議均為 disabled，無法建立 TLS 連線"

    clean_lines = [strip_ansi(line).strip() for line in raw_output.splitlines() if strip_ansi(line).strip()]
    error_keywords = (
        "error:",
        "could not open a connection",
        "could not resolve",
        "connection refused",
        "connection timed out",
        "no route to host",
        "network is unreachable",
        "getaddrinfo",
    )
    matched_errors = [
        line for line in clean_lines
        if any(kw in line.lower() for kw in error_keywords)
    ]
    if matched_errors:
        return "; ".join(matched_errors)
    return "無法取得 SSL/TLS 回應（主機可能離線、DNS 無法解析或未開啟 443 埠）"


def get_ecc_key_bits(curve_name: str) -> int | None:
    normalized = curve_name.strip().lower()
    if normalized in ECC_CURVE_BITS:
        return ECC_CURVE_BITS[normalized]
    match = re.search(r"(\d{3})", normalized)
    if match:
        return int(match.group(1))
    return None


def audit_security_criteria(domain: str, sections: dict[str, list[str]]) -> list[str]:
    failed_reasons = []

    bad_tls_lines = []
    for line in sections.get("TLS", []):
        clean_line = strip_ansi(line).strip()
        lower_line = clean_line.lower()
        if any(proto in lower_line for proto in ["sslv2", "sslv3", "tlsv1.0", "tlsv1.1"]):
            if "enabled" in lower_line:
                bad_tls_lines.append(clean_line)
    if bad_tls_lines:
        failed_reasons.append(f"[(1) 協定不符合] 啟用低於 TLS 1.2 的舊版加密協定 ({'; '.join(bad_tls_lines)})")

    bad_key_lines = []
    ecc_curve_bits, ecc_strength_val = None, None
    for line in sections.get("Certificate", []):
        clean_line = strip_ansi(line).strip()
        rsa_match = re.search(r"RSA Key Strength:\s*(\d+)", clean_line, re.IGNORECASE)
        if rsa_match and int(rsa_match.group(1)) < 2048:
            bad_key_lines.append(f"RSA 金鑰長度僅 {rsa_match.group(1)} bits (需 >= 2048 bits)")

        curve_match = re.search(r"ECC Curve Name:\s*(\S+)", clean_line, re.IGNORECASE)
        if curve_match:
            curve_name = curve_match.group(1)
            ecc_curve_bits = get_ecc_key_bits(curve_name)
            if ecc_curve_bits is not None and ecc_curve_bits < 224:
                bad_key_lines.append(f"ECC 曲線 {curve_name} 金鑰長度僅 {ecc_curve_bits} bits (需 >= 224 bits)")

        ecc_match = re.search(r"ECC Key Strength:\s*(\d+)", clean_line, re.IGNORECASE)
        if ecc_match:
            ecc_strength_val = int(ecc_match.group(1))

    if ecc_curve_bits is None and ecc_strength_val is not None and ecc_strength_val < 112:
        bad_key_lines.append(f"ECC Key Strength 僅 {ecc_strength_val} (對應金鑰長度不足 224 bits)")

    if bad_key_lines:
        failed_reasons.append(f"[(2) 金鑰不符合] {'; '.join(bad_key_lines)}")

    bad_cipher_lines = []
    for line in sections.get("Cipher", []):
        clean_line = strip_ansi(line).strip()
        if clean_line.startswith("Accepted") or clean_line.startswith("Preferred"):
            bit_match = re.search(r"(\d+)\s+bits", clean_line, re.IGNORECASE)
            if bit_match and int(bit_match.group(1)) < 128:
                bad_cipher_lines.append(re.sub(r"\s+", " ", clean_line))
    if bad_cipher_lines:
        failed_reasons.append(f"[(3) 演算法不符合] 支援低於 128 位元的加密標準 ({'; '.join(bad_cipher_lines)})")

    return failed_reasons


def get_terminal_font(size: int = FONT_SIZE):
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    font_candidates = [
        "C:/Windows/Fonts/CascadiaMono.ttf", "C:/Windows/Fonts/CascadiaCode.ttf",
        os.path.join(local_appdata, "Microsoft/Windows/Fonts/CascadiaMono.ttf"),
        "C:/Windows/Fonts/consola.ttf", "/System/Library/Fonts/Menlo.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ]
    wt_fonts = glob.glob("C:/Program Files/WindowsApps/Microsoft.WindowsTerminal_*/CascadiaMono.ttf")
    font_candidates = wt_fonts + font_candidates

    for path in font_candidates:
        if path and os.path.exists(path):
            font = ImageFont.truetype(path, size)
            try:
                font.set_variation_by_name("Regular")
            except Exception:
                pass
            return font
    return ImageFont.load_default()


def parse_line_to_colored_chars(line: str) -> list[tuple[str, tuple[int, int, int]]]:
    colored_chars = []
    current_color = DEFAULT_FG
    last_idx = 0

    for match in ANSI_ESCAPE_RE.finditer(line):
        if match.start() > last_idx:
            for ch in NON_COLOR_ESCAPE_RE.sub("", line[last_idx : match.start()]):
                colored_chars.append((ch, current_color))
        for code in match.group(1).split(";"):
            if code in ("", "0"):
                current_color = DEFAULT_FG
            elif code in ANSI_COLORS:
                current_color = ANSI_COLORS[code]
        last_idx = match.end()

    if last_idx < len(line):
        for ch in NON_COLOR_ESCAPE_RE.sub("", line[last_idx:]):
            colored_chars.append((ch, current_color))
    return colored_chars


def save_image_safely(
    img: Image.Image, output_path: Path, display_size: tuple[int, int], retries: int = 3
) -> None:
    resolved_path = output_path.resolve()
    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    metadata = PngImagePlugin.PngInfo()
    metadata.add_text(PNG_DISPLAY_SIZE_KEY, f"{display_size[0]},{display_size[1]}")
    img.save(buf, format="PNG", pnginfo=metadata)
    png_bytes = buf.getvalue()

    for attempt in range(1, retries + 1):
        try:
            with open(resolved_path, "wb") as f:
                f.write(png_bytes)
            return
        except OSError:
            if attempt == retries:
                raise
            time.sleep(0.3 * attempt)


def render_lines_to_image(lines: list[str], output_path: Path, font_size: int = FONT_SIZE):
    if not lines:
        lines = ["(No output captured)"]
    font = get_terminal_font(font_size * PNG_RENDER_SCALE)

    char_width = font.getlength("M")
    display_char_width = get_terminal_font(font_size).getlength("M")

    line_height = round(font_size * 19 / 16) * PNG_RENDER_SCALE
    padding_x, padding_y = 8 * PNG_RENDER_SCALE, 10 * PNG_RENDER_SCALE
    wrapped_lines = []
    for line in lines:
        heading = strip_ansi(line).strip()
        if heading in SECTION_HEADERS:
            line = f"  \x1b[36m{heading}\x1b[0m"
        chars = parse_line_to_colored_chars(line)
        while chars and chars[-1][0].isspace():
            chars.pop()

        start = 0
        while len(chars) - start > MAX_TERMINAL_COLS:
            limit = start + MAX_TERMINAL_COLS
            end = limit
            if not chars[end][0].isspace():
                while end > start and not chars[end][0].isspace():
                    end -= 1
                if not any(not ch.isspace() for ch, _ in chars[start:end]):
                    end = limit
            visible_end = end
            while visible_end > start and chars[visible_end - 1][0].isspace():
                visible_end -= 1
            wrapped_lines.append(chars[start:visible_end])
            start = end
            while start < len(chars) and chars[start][0].isspace():
                start += 1
        wrapped_lines.append(chars[start:])

    longest_row = max(1, max(len(row) for row in wrapped_lines))
    img_width = math.ceil(longest_row * char_width) + padding_x * 2
    img_height = int(len(wrapped_lines) * line_height + padding_y * 2)

    img = Image.new("RGB", (img_width, img_height), color=BG_COLOR)
    draw = ImageDraw.Draw(img)

    y = padding_y
    for row in wrapped_lines:
        x = float(padding_x)
        idx = 0
        while idx < len(row):
            color = row[idx][1]
            run_chars = [row[idx][0]]
            idx += 1
            while idx < len(row) and row[idx][1] == color:
                run_chars.append(row[idx][0])
                idx += 1
            segment = "".join(run_chars)
            draw.text((x, y), segment, font=font, fill=color)
            x += len(segment) * char_width
        y += line_height

    display_width = math.ceil(longest_row * display_char_width) + 2 * padding_x // PNG_RENDER_SCALE
    display_height = img_height // PNG_RENDER_SCALE
    save_image_safely(img, output_path, (display_width, display_height))


def sanitize_filename(domain: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", domain).strip(".")
    return cleaned or "unknown_domain"


EXCEL_LABELS = {"TLS": "TLS", "Cipher": "加密器", "Certificate": "憑證"}


def excel_anchors(sheet):
    anchors = {}
    for row in sheet.iter_rows():
        for cell in row:
            if isinstance(cell.value, str):
                label = cell.value.strip().upper()
                for category, keyword in EXCEL_LABELS.items():
                    if label == keyword:
                        anchors.setdefault(category, (cell.row, cell.column))
                if len(anchors) == len(EXCEL_LABELS):
                    return anchors
    return anchors


def valid_excel_template(path: Path) -> bool:
    try:
        if path.suffix.lower() not in (".xlsx", ".xlsm") or not path.is_file():
            print(f"[!] 找不到檔案或格式不支援: {path}")
            return False
        wb = openpyxl.load_workbook(path, read_only=True)
        try:
            found = {cat for sheet in wb.worksheets for cat in excel_anchors(sheet)}
        finally:
            wb.close()
    except Exception as exc:
        print(f"[!] 無法讀取 {path}: {exc}")
        return False
    if not found:
        print(f"[!] {path.name} 找不到 TLS、加密器或憑證標籤。")
        return False
    missing = [label for cat, label in EXCEL_LABELS.items() if cat not in found]
    if missing:
        print(f"[!] {path.name} 缺少 {'、'.join(missing)}，只會貼入已有標籤的圖片。")
    return True


def browse_reports(*, word=False):
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        try:
            root.withdraw()
            if word:
                return filedialog.askopenfilenames(
                    parent=root, title="選擇 Word 報告（可多選）",
                    filetypes=[("Word", "*.docx")],
                )
            return filedialog.askopenfilename(
                parent=root, title="選擇 Excel 範本",
                filetypes=[("Excel", "*.xlsx *.xlsm")],
            )
        finally:
            root.destroy()
    except Exception as exc:
        print(f"[!] 無法開啟選檔視窗: {exc}")
        return ""


def resolve_excel_template(specified_excel: str | None, *, create_if_missing=False, reports=None) -> Path | None:
    if not EXCEL_SUPPORT:
        return None
    if reports is None:
        reports = []
    candidates = []
    if not specified_excel:
        candidates = sorted(
            p for p in Path.cwd().iterdir()
            if p.is_file() and p.suffix.lower() in (".xlsx", ".xlsm")
            and not p.name.startswith("~$")
        )
        if len(candidates) == 1:
            specified_excel = str(candidates.pop())
        elif not candidates:
            if create_if_missing:
                print("[*] 未找到 Excel 範本，自動建立新報表。")
                return None
            print("[*] 當前資料夾沒有 Excel 範本。")

    raw = specified_excel
    try:
        while True:
            if raw:
                try:
                    target = Path(raw.strip().strip("\"'")).expanduser().resolve()
                    if valid_excel_template(target):
                        print(f"[*] 使用 Excel 範本: {target}")
                        return target
                except (OSError, RuntimeError, ValueError) as exc:
                    print(f"[!] 路徑無效: {exc}")
                raw = None

            print("\n[1] 選擇 Excel 範本\n[2] 手動輸入 Excel 路徑"
                  "\n[3] 建立全新 Excel 報表")
            print("[4] 匯入 Word 報告並直接開始（可多選，略過 Excel）")
            print("[0] 結束程式")
            choices = {str(i): str(p) for i, p in enumerate(candidates, 5)}
            for number, path in choices.items():
                print(f"[{number}] {Path(path).name}")
            choice = input("請輸入選項：").strip()
            if choice == "0":
                raise SystemExit(0)
            if choice == "1":
                raw = browse_reports()
            elif choice == "2":
                raw = input("請輸入 Excel 路徑（直接按 Enter 返回）：")
            elif choice == "3":
                print("[*] 將建立全新 Excel 報表。")
                return None
            elif choice == "4":
                selected = browse_reports(word=True)
                if not selected:
                    continue
                paths = [Path(name).resolve() for name in selected]
                valid = [p for p in paths if p.is_file() and p.suffix.lower() == ".docx"
                         and not p.name.startswith("~$")]
                if not valid:
                    print("[!] 未選取有效的 Word 報告。")
                    continue
                reports[:] = list(dict.fromkeys(valid))
                print("[*] 本次略過 Excel，掃描後將處理以下 Word 報告。")
                for report in reports:
                    print(f"    {report}")
                return None
            elif choice in choices:
                raw = choices[choice]
            else:
                print("[!] 請輸入選單中的編號。")
    except (EOFError, KeyboardInterrupt):
        print("\n已取消選擇，結束程式。")
        raise SystemExit(1) from None


def get_conservative_col_width_px(ws, col_idx: int) -> float:
    col_letter = get_column_letter(col_idx)
    width = ws.column_dimensions[col_letter].width
    if width is None:
        width = ws.sheet_format.defaultColWidth or 8.43
    return float(width) * 7.0 + 5.0


def place_images_on_same_row(
    ws,
    header_row: int,
    start_col: int,
    domain_images: list[tuple[str, Path]],
    category_label: str,
    gap_px: int = 80,
    extra_gap_cols: int = EXCEL_IMAGE_GAP_COLS,
) -> None:
    current_col = start_col

    for domain, img_path in domain_images:
        if not img_path or not os.path.exists(img_path):
            continue

        img = ExcelImage(str(img_path))
        w_px, h_px = img.width, img.height
        with Image.open(img_path) as png:
            display_size = png.info.get(PNG_DISPLAY_SIZE_KEY, "")
        if re.fullmatch(r"[1-9][0-9]*,[1-9][0-9]*", display_size):
            w_px, h_px = map(int, display_size.split(","))

        marker = AnchorMarker(
            col=current_col - 1,
            colOff=0,
            row=header_row - 1,
            rowOff=0,
        )
        size = XDRPositiveSize2D(
            cx=int(pixels_to_EMU(w_px)),
            cy=int(pixels_to_EMU(h_px)),
        )
        img.anchor = OneCellAnchor(_from=marker, ext=size)
        ws.add_image(img)

        placed_col_letter = get_column_letter(current_col)
        print(f"    -> 已貼入 [{category_label}] {domain} 至儲存格 {placed_col_letter}{header_row}")

        # 1. 先跨過圖片本身寬度與基本緩衝
        acc_px = 0.0
        while acc_px < (w_px + gap_px):
            acc_px += get_conservative_col_width_px(ws, current_col)
            current_col += 1

        # 2. 再額外多空出幾個空白欄位，讓圖片之間有明顯的留白空間
        current_col += extra_gap_cols


def insert_all_domains_to_excel(
    all_domain_images: list[tuple[str, dict[str, Path]]],
    template_path: Path | None,
) -> None:
    if not EXCEL_SUPPORT:
        print("\n[!] 尚未安裝 openpyxl 套件，跳過 Excel 報表產出。(請執行 pip install openpyxl)")
        return

    if not all_domain_images:
        print("\n[!] 本次沒有可貼入的截圖，略過 Excel 貼圖步驟。")
        return

    keywords = EXCEL_LABELS
    try:
        if template_path and template_path.exists():
            wb = openpyxl.load_workbook(template_path)
        else:
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "檢測素材清單"
            yellow_fill = PatternFill(start_color="FFFF00", end_color="FFFF00", fill_type="solid")
            for idx, cat in enumerate(CATEGORIES, start=2):
                cell = ws.cell(row=idx * 25, column=1, value=keywords[cat])
                cell.fill = yellow_fill

        inserted_categories = set()

        for sheet in wb.worksheets:
            category_anchors = excel_anchors(sheet)
            for cat, (header_row, header_col) in category_anchors.items():
                domain_img_list = [
                    (domain, img_map[cat])
                    for domain, img_map in all_domain_images
                    if cat in img_map
                ]
                place_images_on_same_row(
                    ws=sheet,
                    header_row=header_row,
                    start_col=header_col + 1,
                    domain_images=domain_img_list,
                    category_label=keywords[cat],
                )
                inserted_categories.add(cat)

        if not inserted_categories:
            print("\n[!] 警告: 在 Excel 中找不到 'TLS'、'加密器' 或 '憑證' 素材名稱儲存格。")
            return

        base_name = template_path.stem if template_path else "SSL_AuditReport"
        output_excel = (OUTPUT_ROOT / f"{base_name}_已完成貼圖.xlsx").resolve()
        wb.save(output_excel)
        print(f"\n[+] 已將本次產生的 {len(all_domain_images)} 個網域截圖無重疊貼入同列，檔案位置:\n    {output_excel}")

    except Exception as e:
        print(f"\n[X] 產出 Excel 時發生錯誤: {e}")


def parse_cli_args(args: list[str]) -> tuple[list[str], str | None, bool]:
    excel_path = None
    domain_args = []
    domain_file = "domains.txt"

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-e", "--excel") and i + 1 < len(args):
            excel_path = args[i + 1]
            i += 2
            continue
        elif arg.lower().endswith((".xlsx", ".xlsm")):
            excel_path = arg
        elif arg.lower().endswith(".txt") and Path(arg).exists():
            domain_file = arg
        else:
            domain_args.append(arg)
        i += 1

    if domain_args:
        domains = [d.strip() for d in domain_args if d.strip()]
    else:
        path = Path(domain_file)
        if path.exists():
            domains = [
                line.strip()
                for line in path.read_text(encoding="utf-8-sig").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
        else:
            domains = []

    use_word = not domain_args and Path(domain_file).resolve() == Path("domains.txt").resolve()
    return domains, excel_path, use_word


def main():
    domains, specified_excel, use_word = parse_cli_args(sys.argv[1:])
    if not domains:
        print("請在命令列輸入 Domain，或建立 domains.txt（每行一個 Domain）。")
        sys.exit(1)

    reports = []
    if use_word and any(Path.cwd().glob("*.docx")):
        try:
            from update_sslscan_report import discover_reports
            reports = discover_reports()
        except ImportError as exc:
            print(f"[!] 無法載入 Word 貼圖功能，{exc}")
    imported_reports = []
    template_path = resolve_excel_template(
        specified_excel, create_if_missing=bool(reports), reports=imported_reports
    )
    if imported_reports:
        reports = imported_reports

    for category in CATEGORIES:
        (OUTPUT_ROOT / category).mkdir(parents=True, exist_ok=True)

    audit_failures = {}
    all_domain_images: list[tuple[str, dict[str, Path]]] = []

    manifest = OUTPUT_ROOT / "scan_images.txt"
    manifest.write_text("", encoding="utf-8")
    for index, domain in enumerate(domains, 1):
        print(f"\n[*] 正在掃描並檢測: {domain} ...")
        try:
            timeout_sec = SCAN_TIMEOUT_BY_DOMAIN.get(domain, SCAN_TIMEOUT_SEC)
            raw_output = run_sslscan(domain, timeout_sec=timeout_sec)
            parsed_sections = parse_sections(raw_output)

            conn_err = detect_connection_error(raw_output, parsed_sections)
            if conn_err:
                print(f"    [X] 無法連線: {conn_err}")
                audit_failures[domain] = [f"[(0) 無法連線] {conn_err}"]
                parsed_sections = {
                    category: [f"{domain} - TLS connection failed", *raw_output.splitlines()]
                    for category in CATEGORIES
                }
                failed_reasons = []
            else:
                failed_reasons = audit_security_criteria(domain, parsed_sections)
            if failed_reasons:
                audit_failures[domain] = failed_reasons
                print(f"    [!] 警告: 發現 {len(failed_reasons)} 項未通過稽核標準")

            safe_name = sanitize_filename(domain)
            domain_img_paths = {}

            for category in CATEGORIES:
                img_path = OUTPUT_ROOT / category / f"{index:02d}-{safe_name}_{category}.png"
                render_lines_to_image(parsed_sections[category], img_path)
                domain_img_paths[category] = img_path

            with manifest.open("a", encoding="utf-8") as listing:
                listing.write(f"{index:02d}-{safe_name}" + "\n")
            all_domain_images.append((domain, domain_img_paths))

        except TimeoutError as te:
            print(f"    [X] 掃描逾時，略過截圖與 Excel 貼圖: {te}")
            tcp_status = diagnose_tcp_connection(domain)
            print(f"    [*] TCP 診斷: {tcp_status}")
            audit_failures[domain] = [f"[(0) 無法確認連線，掃描逾時] {te}", f"[TCP 診斷] {tcp_status}"]
        except Exception as e:
            print(f"    [X] 處理 {domain} 時發生異常: {e}")
            audit_failures[domain] = [f"[(0) 執行異常] {e}"]

    if not imported_reports:
        print("\n[*] 正在將本次掃描的網域截圖貼入 Excel 素材同列...")
        insert_all_domains_to_excel(all_domain_images, template_path)

    report_path = (OUTPUT_ROOT / "failed_audit_report.txt").resolve()
    if audit_failures:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write("=== SSL 資安基準未通過與異常檢測報告 ===\n\n")
            for domain, reasons in audit_failures.items():
                f.write(f"網域: {domain}\n")
                for reason in reasons:
                    f.write(f"  - {reason}\n")
                f.write("\n")
        print(f"\n[!] 檢測結束，部分網域未通過或無法連線，報告已輸出至: {report_path}")
    else:
        if report_path.exists():
            report_path.unlink()
        print("\n[+] 全部掃描結束，所有網域皆成功連線且通過資安稽核基準！")


    if reports and all_domain_images:
        print("\n[*] 正在更新 Word 報告...")
        try:
            from update_sslscan_report import auto_update_reports
        except ImportError as exc:
            print(f"[!] 無法載入 Word 貼圖功能，{exc}")
            return
        auto_update_reports(reports, OUTPUT_ROOT, [domain for domain, _ in all_domain_images])


if __name__ == "__main__":
    main()
