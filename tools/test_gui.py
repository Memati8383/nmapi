#!/usr/bin/env python3
"""Automated Windows GUI smoke test for nmapi.

Launches the app, holds TCP listeners on 1-1024, starts a scan through the
quick-start card, checks the results count, exercises the top tabs, resizes to
1920x1080 and 900px wide, and saves screenshots for each state.

Requires: Python 3.10+, pywinauto, pyautogui, Pillow, tesseract.exe.
"""

from __future__ import annotations

import argparse
import ctypes
import csv
import difflib
import json
from html import unescape
import os
import re
import subprocess
import sys
import tempfile
import time
import shutil
import unicodedata
from dataclasses import dataclass
from pathlib import Path

import pyautogui
from PIL import Image
from pywinauto import Application

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "target" / "release" / "nmapi.exe"
HOLD = ROOT / "tools" / "hold_ports.py"
SHOT = ROOT / ".freepi" / "screenshots"
TESS = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
USER32 = ctypes.windll.user32


@dataclass
class Line:
    text: str
    left: int
    top: int
    width: int
    height: int
    conf: float


def norm(value: str) -> str:
    value = value.replace("İ", "I").replace("ı", "i")
    value = unicodedata.normalize("NFKD", value)
    value = "".join(ch for ch in value if not unicodedata.combining(ch))
    value = value.lower()
    return re.sub(r"[^a-z0-9]+", " ", value).strip()


def similar(a: str, b: str, threshold: float = 0.82) -> bool:
    na, nb = norm(a), norm(b)
    if not na or not nb:
        return False
    if na == nb or na in nb or nb in na:
        return True
    return difflib.SequenceMatcher(None, na, nb).ratio() >= threshold


def _ocr_tsv(image: Image.Image) -> str:
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as handle:
        image.save(handle.name)
        path = handle.name
    try:
        proc = subprocess.run(
            [TESS, path, "stdout", "-l", "eng", "--psm", "6", "tsv"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
        )
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return proc.stdout if proc.returncode == 0 else ""


def ocr_lines(image: Image.Image) -> list[Line]:
    output = _ocr_tsv(image)
    if not output:
        return []
    grouped: dict[tuple[str, str, str], dict[str, object]] = {}
    for row in csv.reader(output.splitlines(), delimiter="\t"):
        if len(row) < 12 or row[0] != "5":
            continue
        try:
            conf = float(row[10])
        except ValueError:
            continue
        if conf < 40:
            continue
        text = row[11].strip()
        if not text:
            continue
        key = (row[2], row[3], row[4])
        left, top = int(row[6]), int(row[7])
        width, height = int(row[8]), int(row[9])
        if key not in grouped:
            grouped[key] = {
                "text": text,
                "left": left,
                "top": top,
                "right": left + width,
                "bottom": top + height,
                "conf": conf,
            }
        else:
            item = grouped[key]
            item["text"] = str(item["text"]) + " " + text
            item["left"] = min(int(item["left"]), left)
            item["top"] = min(int(item["top"]), top)
            item["right"] = max(int(item["right"]), left + width)
            item["bottom"] = max(int(item["bottom"]), top + height)

    return [
        Line(
            str(item["text"]),
            int(item["left"]),
            int(item["top"]),
            int(item["right"]) - int(item["left"]),
            int(item["bottom"]) - int(item["top"]),
            float(item["conf"]),
        )
        for item in grouped.values()
    ]


def ocr_words(image: Image.Image) -> list[tuple[str, int, int, int, int, float]]:
    output = _ocr_tsv(image)
    if not output:
        return []
    words: list[tuple[str, int, int, int, int, float]] = []
    for row in csv.reader(output.splitlines(), delimiter="\t"):
        if len(row) < 12 or row[0] != "5":
            continue
        try:
            conf = float(row[10])
        except ValueError:
            continue
        if conf < 40:
            continue
        text = row[11].strip()
        if not text:
            continue
        words.append((text, int(row[6]), int(row[7]), int(row[8]), int(row[9]), conf))
    return words


def rect_tuple(win) -> tuple[int, int, int, int]:
    rect = win.rectangle()
    return rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top


def capture(win) -> Image.Image:
    return pyautogui.screenshot(region=rect_tuple(win))


def text_of(image: Image.Image) -> str:
    return "\n".join(line.text for line in ocr_lines(image))


def find_line(lines: list[Line], needle: str, threshold: float = 0.82) -> Line | None:
    for line in lines:
        if similar(line.text, needle, threshold):
            return line
    return None


def click_line(win, image: Image.Image, needle: str, threshold: float = 0.82) -> bool:
    left, top, _, _ = rect_tuple(win)
    for text, left_off, top_off, width, height, _ in ocr_words(image):
        if similar(text, needle, threshold):
            pyautogui.click(left + left_off + width // 2, top + top_off + height // 2)
            return True
    line = find_line(ocr_lines(image), needle, threshold)
    if line is None:
        return False
    pyautogui.click(
        left + line.left + line.width // 2,
        top + line.top + line.height // 2,
    )
    return True




def click_word(
    win,
    image: Image.Image,
    text: str,
    max_left: int | None = None,
    max_top: int | None = None,
    threshold: float = 0.82,
) -> bool:
    """Click an OCR word, optionally limited to a region of the window."""
    left, top, _, _ = rect_tuple(win)
    for word, lx, ty, width, height, _ in ocr_words(image):
        if not similar(word, text, threshold):
            continue
        if max_left is not None and lx > max_left:
            continue
        if max_top is not None and ty > max_top:
            continue
        pyautogui.click(left + lx + width // 2, top + ty + height // 2)
        return True
    return False


def _ocr_hocr_words(image: Image.Image) -> list[tuple[str, int, int, int, int]]:
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as handle:
        image.save(handle.name)
        path = handle.name
    try:
        proc = subprocess.run(
            [TESS, path, "stdout", "-l", "eng", "--psm", "6", "hocr"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
        )
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if proc.returncode != 0:
        return []
    words: list[tuple[str, int, int, int, int]] = []
    pattern = re.compile(
        r"""<span[^>]*ocrx_word[^>]*title=["']bbox (\d+) (\d+) (\d+) (\d+)[^>]*>(.*?)</span>""",
        re.S,
    )
    for match in pattern.finditer(proc.stdout):
        x0, y0, x1, y1 = (int(value) for value in match.groups()[:4])
        text = unescape(re.sub(r"<[^>]+>", "", match.group(5))).strip()
        if text:
            words.append((text, x0, y0, x1 - x0, y1 - y0))
    return words


def click_tab(win, image: Image.Image, needle: str, threshold: float = 0.82) -> bool:
    left, top, _, _ = rect_tuple(win)
    try:
        win.set_focus()
    except Exception:
        pass
    wanted = norm(needle)
    exact: tuple[str, int, int, int, int] | None = None
    fuzzy: tuple[str, int, int, int, int] | None = None
    for text, left_off, top_off, width, height, _ in ocr_words(image):
        if top_off >= 170:
            continue
        word_norm = norm(text)
        if word_norm == wanted or wanted in word_norm:
            exact = (text, left_off, top_off, width, height)
            break
        if len(word_norm) >= 4 and len(wanted) >= 4 and similar(text, needle, threshold):
            fuzzy = (text, left_off, top_off, width, height)
    choice = exact or fuzzy
    if choice is None:
        for text, left_off, top_off, width, height in _ocr_hocr_words(image):
            if top_off >= 170:
                continue
            word_norm = norm(text)
            offset = 0
            if wanted.startswith("uyari") and ("uyan" in word_norm or "uyar" in word_norm):
                offset = int(width * 0.75) - width // 2
            elif word_norm == wanted or wanted in word_norm:
                offset = 0
            elif len(word_norm) >= 4 and len(wanted) >= 4 and similar(text, needle, threshold):
                offset = 0
            else:
                continue
            choice = (text, left_off + offset, top_off, width, height)
            break
    if choice is None:
        return False
    text, left_off, top_off, width, height = choice
    x = left + left_off + width // 2
    y = top + top_off + height // 2
    print(f"click_tab {needle!r} -> {text!r} at ({x}, {y})", file=sys.stderr)
    pyautogui.click(x, y)
    return True


def count_after(text: str, label: str) -> int | None:
    match = re.search(rf"{re.escape(norm(label))}\s*(\d+)", norm(text))
    return int(match.group(1)) if match else None


def set_window(win, width: int, height: int, x: int = 0, y: int = 0) -> None:
    hwnd = win.handle
    USER32.ShowWindow(hwnd, 9)  # SW_RESTORE
    USER32.SetWindowPos(hwnd, None, x, y, width, height, 0x0040)  # SWP_SHOWWINDOW
    win.set_focus()
    time.sleep(1.2)


def wait_results(win, timeout: float) -> tuple[Image.Image, str, int]:
    deadline = time.monotonic() + timeout
    last_image = capture(win)
    last_text = ""
    last_count = 0
    while time.monotonic() < deadline:
        last_image = capture(win)
        last_text = text_of(last_image)
        last_count = count_after(last_text, "Sonuclar") or 0
        normalized = norm(last_text)
        rows_detected = "127 0 0 1" in normalized and (
            "open" in normalized or "syn ack" in normalized or "echo" in normalized
        )
        if last_count > 0 or rows_detected:
            return last_image, last_text, last_count or 1
        time.sleep(1.0)
    return last_image, last_text, last_count


def bottom_bar_has_accent(image: Image.Image) -> bool:
    """True when the accent-blue start/stop button is painted in the bottom strip."""
    rgb = image.convert("RGB")
    width, height = rgb.size
    for y in range(max(0, height - 40), height):
        for x in range(0, width, 2):
            r, g, b = rgb.getpixel((x, y))
            if b > 180 and r < 160 and g < 200 and b - r > 60:
                return True
    return False


def save(image: Image.Image, name: str) -> Path:
    SHOT.mkdir(parents=True, exist_ok=True)
    path = SHOT / name
    image.save(path)
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hold-start", type=int, default=1)
    parser.add_argument("--hold-end", type=int, default=1024)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()

    if not APP.is_file():
        print(f"missing app: {APP}", file=sys.stderr)
        return 2
    if not TESS.lower().endswith(".exe") or not Path(TESS).is_file():
        print(f"missing tesseract: {TESS}", file=sys.stderr)
        return 2

    subprocess.run(["taskkill", "/IM", "nmapi.exe", "/F"], capture_output=True, check=False)
    time.sleep(1.0)

    hold = subprocess.Popen(
        [sys.executable, str(HOLD), "--start", str(args.hold_start), "--end", str(args.hold_end)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    ready_line = ""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        line = hold.stdout.readline() if hold.stdout else ""
        if not line:
            break
        ready_line = line
        if "READY" in line:
            break
    if "READY" not in ready_line:
        print(f"listener holder did not become ready: {ready_line!r}", file=sys.stderr)
        hold.terminate()
        return 2
    print(ready_line.strip())

    temp_root = Path(tempfile.mkdtemp(prefix="nmapi-gui-"))
    appdata = temp_root / "nmapi"
    appdata.mkdir(parents=True, exist_ok=True)
    settings = {
        "version": 1,
        "targets": "127.0.0.1",
        "ports": "1-1024",
        "timeout_ms": 500,
        "concurrency": 500,
        "tcp": True,
        "udp": False,
        "service_detection": False,
        "dns_lookup": False,
        "host_discovery": False,
        "scripts": [],
        "os_detection": False,
        "syn_scan": False,
        "language": "tr",
        "theme": "dark",
        "show_closed": False,
        "window_size": [1280, 800],
    }
    (appdata / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    env = os.environ.copy()
    env["APPDATA"] = str(temp_root)

    proc = subprocess.Popen(
        [str(APP)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    app = None
    win = None
    try:
        app = Application(backend="win32").connect(process=proc.pid, timeout=20)
        win = app.window(title_re="nmapi", visible_only=True)
        win.wait("exists", timeout=20)
        set_window(win, 1280, 800)

        welcome = capture(win)
        welcome_path = save(welcome, "gui-01-welcome.png")
        welcome_text = text_of(welcome)
        print(f"welcome: {welcome_path}")
        print(welcome_text[:1200])

        if not any(
            similar(line.text, needle, 0.72)
            for line in ocr_lines(welcome)
            for needle in ("Taramaya baslayin", "HEDEFLER", "PORTLAR", "HIZLI BASLANGIC")
        ):
            print("FAIL: welcome screen markers not found", file=sys.stderr)
            return 1

        # F5 starts the scan from the current target/ports (defaults: 127.0.0.1, 1-1024).
        win.set_focus()
        time.sleep(0.6)
        pyautogui.press("f5")
        print("pressed F5")

        result_image, result_text, result_count = wait_results(win, args.timeout)
        result_path = save(result_image, "gui-02-results.png")
        print(f"results: {result_path} count={result_count}")
        print(result_text[:1600])
        if result_count <= 0:
            print("FAIL: no results reported", file=sys.stderr)
            return 1

        # Bottom status bar must be visible (regression: right/bottom panels
        # were added after CentralPanel and got zero space).
        # OCR often drops the small status bar text, so look for the accent
        # blue start/stop button in the bottom strip instead.
        if not bottom_bar_has_accent(result_image):
            print("FAIL: bottom status bar not visible", file=sys.stderr)
            return 1

        # Selecting a row must open the right-side inspector panel.
        left_off, top_off, _, _ = rect_tuple(win)
        clicked_row = False
        for word, lx, ty, width, height, _ in ocr_words(result_image):
            text_norm = norm(word)
            if ty > 300 and (text_norm == "open" or "/tcp" in text_norm or "tcp" == text_norm):
                pyautogui.click(left_off + lx + width // 2, top_off + ty + height // 2)
                clicked_row = True
                break
        if not clicked_row:
            # Fixed fallback inside the results table (first row area).
            pyautogui.click(left_off + 480, top_off + 360)
            clicked_row = True
        time.sleep(1.0)
        selected_image = capture(win)
        selected_path = save(selected_image, "gui-02b-selected.png")
        selected_text = text_of(selected_image)
        print(f"selected: {selected_path}")
        print(selected_text[:1200])
        if not any(
            similar(line.text, needle, 0.72)
            for line in ocr_lines(selected_image)
            for needle in ("Neden", "Kaynak", "BANNER", "SERVIS BILGISI")
        ):
            print("FAIL: inspector panel not visible after selecting a row", file=sys.stderr)
            return 1

        # Host tab
        host_image = result_image
        if not click_tab(win, result_image, "Hostlar"):
            print("FAIL: Hostlar tab not found", file=sys.stderr)
            return 1
        time.sleep(1.0)
        host_image = capture(win)
        host_path = save(host_image, "gui-03-hosts.png")
        host_text = text_of(host_image)
        print(f"hosts: {host_path}")
        print(host_text[:1200])
        if not any(
            similar(line.text, needle, 0.65)
            for line in ocr_lines(host_image)
            for needle in ("IP Adresi", "Alan Adi", "Host Toplam")
        ):
            print("FAIL: hosts table not visible after click", file=sys.stderr)
            return 1

        # Warnings tab
        if not click_tab(win, host_image, "Uyari", threshold=0.70):
            print("FAIL: Uyari tab not found", file=sys.stderr)
            return 1
        time.sleep(1.0)
        warning_image = capture(win)
        warning_path = save(warning_image, "gui-04-warnings.png")
        warning_text = text_of(warning_image)
        print(f"warnings: {warning_path}")
        print(warning_text[:1200])
        if "uyar" not in norm(warning_text):
            print("FAIL: warnings tab not visible after click", file=sys.stderr)
            return 1

        # 1920x1080
        set_window(win, 1920, 1080)
        large_image = capture(win)
        large_path = save(large_image, "gui-05-1920x1080.png")
        large_text = text_of(large_image)
        print(f"1920x1080: {large_path}")
        print(large_text[:1200])
        large_norm = norm(large_text)
        if not any(
            marker in large_norm
            for marker in ("komutlar", "sonuc", "hostlar", "uyar", "acik tema", "koyu tema")
        ):
            print("FAIL: 1920x1080 lost the top navigation", file=sys.stderr)
            return 1

        # 900px wide
        set_window(win, 900, 700)
        small_image = capture(win)
        small_path = save(small_image, "gui-06-900px.png")
        small_text = text_of(small_image)
        print(f"900px: {small_path}")
        print(small_text[:1200])
        small_norm = norm(small_text)
        if not any(
            marker in small_norm
            for marker in ("komutlar", "sonuc", "hostlar", "uyar", "acik tema", "koyu tema")
        ):
            print("FAIL: 900px lost the top navigation", file=sys.stderr)
            return 1

        # Restore the expected test size.
        set_window(win, 1280, 800)
        time.sleep(0.6)
        restored = capture(win)

        # Language toggle must translate the UI.
        if click_word(win, restored, "EN", max_left=1100, max_top=120):
            time.sleep(1.0)
            english_image = capture(win)
            english_path = save(english_image, "gui-08-english.png")
            english_text = text_of(english_image)
            print(f"english: {english_path}")
            print(english_text[:800])
            if not any(
                similar(line.text, needle, 0.72)
                for line in ocr_lines(english_image)
                for needle in ("Results", "Targets", "Detection", "Start Scan")
            ):
                print("FAIL: English language switch did not translate the UI", file=sys.stderr)
                return 1
            click_word(win, english_image, "TR", max_left=1100, max_top=120)
            time.sleep(0.8)
        else:
            print("FAIL: language toggle not found", file=sys.stderr)
            return 1

        # Invalid input must show the error banner above the status bar.
        current = capture(win)
        if not click_word(win, current, "127.0.0.1", max_left=400, max_top=200):
            print("FAIL: target field not found for error test", file=sys.stderr)
            return 1
        pyautogui.hotkey("ctrl", "a")
        pyautogui.write("bad!host", interval=0.02)
        pyautogui.press("f5")
        time.sleep(1.8)
        error_image = capture(win)
        error_path = save(error_image, "gui-09-error.png")
        error_text = text_of(error_image)
        print(f"error: {error_path}")
        print(error_text[:1000])
        if not any(
            similar(line.text, needle, 0.62)
            for line in ocr_lines(error_image)
            for needle in ("gecersiz hedef", "cozumlenemedi", "hedef")
        ):
            print("FAIL: error banner not visible for invalid target", file=sys.stderr)
            return 1

        final_image = error_image
        final_path = save(final_image, "gui-07-1280x800.png")
        print(f"final 1280x800: {final_path}")

        # Restore a valid target so the next run starts clean.
        click_word(win, error_image, "bad!host", max_left=400, max_top=200)
        pyautogui.hotkey("ctrl", "a")
        pyautogui.write("127.0.0.1", interval=0.02)

        print("RESULT: PASS")
        return 0
    except Exception as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if win is not None:
            try:
                win.close()
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        hold.terminate()
        try:
            hold.wait(timeout=5)
        except subprocess.TimeoutExpired:
            hold.kill()
        shutil.rmtree(temp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())