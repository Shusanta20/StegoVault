"""StegoVault 2.1 — local, password-protected image steganography.

Run without arguments for the desktop application. Run with --help for CLI.
"""
from __future__ import annotations

import argparse
import getpass
import math
import os
from pathlib import Path
import queue
import struct
import sys
import tempfile
import threading
from dataclasses import dataclass
from typing import Callable

import numpy as np
from PIL import Image, UnidentifiedImageError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = "2.1.0"
MAGIC = b"STGV"
FORMAT_VERSION = 1
HEADER = struct.Struct(">4sB16s12sI")  # magic, version, salt, nonce, ciphertext bytes
INNER = struct.Struct(">BH")          # kind (text/file), UTF-8 filename bytes
TAG_SIZE = 16
OVERHEAD = HEADER.size + INNER.size + TAG_SIZE
MAX_IMAGE_PIXELS = 25_000_000
MAX_DATA_BYTES = 8 * 1024 * 1024
MAX_NAME_BYTES = 255
MAX_PASSWORD_BYTES = 1024
MAX_CIPHERTEXT = MAX_DATA_BYTES + INNER.size + MAX_NAME_BYTES + TAG_SIZE
TEXT, FILE = 1, 2


class StegoError(Exception):
    """Expected, user-readable application error."""


class NoPayloadError(StegoError):
    """No recognizable StegoVault payload."""


class AuthenticationError(StegoError):
    """Authentication failed; password or data may be incorrect."""


@dataclass(frozen=True)
class ImageInfo:
    width: int
    height: int
    mode: str
    raw_bytes: int
    text_capacity: int

    def file_capacity(self, filename: str) -> int:
        return max(0, min(MAX_DATA_BYTES, self.raw_bytes - OVERHEAD - len(_name_bytes(filename))))


@dataclass(frozen=True)
class Quality:
    mse: float
    psnr: float
    changed_channels: int
    total_channels: int
    max_difference: int

    @property
    def changed_percent(self) -> float:
        return 100 * self.changed_channels / self.total_channels

    def describe(self) -> str:
        psnr = "∞ (identical RGB)" if math.isinf(self.psnr) else f"{self.psnr:.2f} dB"
        return (f"MSE: {self.mse:.6f} | PSNR: {psnr}\n"
                f"Changed RGB channels: {self.changed_channels:,} / "
                f"{self.total_channels:,} ({self.changed_percent:.3f}%)\n"
                f"Maximum channel difference: {self.max_difference}")


@dataclass(frozen=True)
class EmbedResult:
    output: Path
    data_bytes: int
    embedded_bytes: int
    raw_capacity: int
    quality: Quality


@dataclass(frozen=True)
class Payload:
    kind: str
    data: bytes
    filename: str | None = None

    @property
    def text(self) -> str:
        if self.kind != "text":
            raise StegoError("This payload is a file, not a text message.")
        return self.data.decode("utf-8")


def _load_image(path: str | Path) -> tuple[np.ndarray, np.ndarray | None]:
    """Load one frame, normalize color channels, preserve existing alpha."""
    try:
        with Image.open(path) as image:
            w, h = image.size
            if w <= 0 or h <= 0 or w * h > MAX_IMAGE_PIXELS:
                raise StegoError(f"Image exceeds the {MAX_IMAGE_PIXELS:,}-pixel safety limit.")
            if getattr(image, "n_frames", 1) != 1:
                raise StegoError("Animated or multi-page images are not supported.")
            has_alpha = "A" in image.getbands() or "transparency" in image.info
            if has_alpha:
                rgba = np.array(image.convert("RGBA"), dtype=np.uint8)
                return np.ascontiguousarray(rgba[:, :, :3]), rgba[:, :, 3].copy()
            return np.array(image.convert("RGB"), dtype=np.uint8), None
    except (OSError, ValueError, UnidentifiedImageError, Image.DecompressionBombError) as exc:
        raise StegoError(f"Cannot read the image: {exc}") from exc


def _info(rgb: np.ndarray, alpha: np.ndarray | None) -> ImageInfo:
    h, w, _ = rgb.shape
    raw = rgb.size // 8
    return ImageInfo(w, h, "RGBA" if alpha is not None else "RGB", raw,
                     max(0, min(MAX_DATA_BYTES, raw - OVERHEAD)))


def inspect_image(path: str | Path) -> ImageInfo:
    return _info(*_load_image(path))


def _name_bytes(name: str) -> bytes:
    try:
        data = name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise StegoError("Filename must be valid UTF-8.") from exc
    # Only a leaf filename is stored, never a path. Reject platform-unsafe names.
    stem = name.split(".")[0].rstrip(" ").upper()
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10))}
    if (not data or len(data) > MAX_NAME_BYTES or name in {".", ".."}
            or name.endswith((" ", ".")) or stem in reserved
            or any(c in name for c in '/\\:*?"<>|') or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise StegoError("Unsafe or unsupported filename. Use a simple filename of up to 255 UTF-8 bytes.")
    return data


def _password_bytes(password: str) -> bytes:
    try:
        data = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise StegoError("Password must be valid UTF-8.") from exc
    if not data or len(data) > MAX_PASSWORD_BYTES:
        raise StegoError("Enter a nonempty password of at most 1024 UTF-8 bytes.")
    return data


def _derive_key(password: str, salt: bytes) -> bytes:
    # Fixed parameters for format version 1; about 64 MiB working memory.
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(_password_bytes(password))


def _pack(kind: int, data: bytes, filename: str | None, password: str) -> bytes:
    name = _name_bytes(filename) if filename is not None else b""
    plain = INNER.pack(kind, len(name)) + name + data
    salt, nonce = os.urandom(16), os.urandom(12)
    header = HEADER.pack(MAGIC, FORMAT_VERSION, salt, nonce, len(plain) + TAG_SIZE)
    encrypted = AESGCM(_derive_key(password, salt)).encrypt(nonce, plain, header)
    return header + encrypted


def _unpack(header: bytes, ciphertext: bytes, password: str) -> Payload:
    _, _, salt, nonce, _ = HEADER.unpack(header)
    try:
        plain = AESGCM(_derive_key(password, salt)).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise AuthenticationError("Authentication failed: incorrect password or modified image data.") from exc
    if len(plain) < INNER.size:
        raise StegoError("Invalid authenticated payload.")
    kind, name_len = INNER.unpack_from(plain)
    offset = INNER.size + name_len
    if name_len > MAX_NAME_BYTES or offset > len(plain):
        raise StegoError("Invalid filename field.")
    data = plain[offset:]
    if len(data) > MAX_DATA_BYTES:
        raise StegoError("Payload exceeds the supported size.")
    try:
        if kind == TEXT and name_len == 0:
            data.decode("utf-8")  # validate before returning
            return Payload("text", data)
        if kind == FILE and name_len:
            filename = plain[INNER.size:offset].decode("utf-8")
            _name_bytes(filename)
            return Payload("file", data, filename)
    except UnicodeDecodeError as exc:
        raise StegoError("Invalid UTF-8 in authenticated payload.") from exc
    raise StegoError("Unsupported authenticated payload type.")


def _read_lsb(flat: np.ndarray, start_byte: int, count: int) -> bytes:
    start, end = start_byte * 8, (start_byte + count) * 8
    if start < 0 or count < 0 or end > flat.size:
        raise StegoError("Truncated or invalid image payload.")
    return np.packbits(flat[start:end] & np.uint8(1), bitorder="big").tobytes()


def _quality(original: np.ndarray, modified: np.ndarray) -> Quality:
    if original.shape != modified.shape:
        raise StegoError("Image dimensions must match for comparison.")
    a, b = original.reshape(-1), modified.reshape(-1)
    squared, changed, largest = 0, 0, 0
    # Chunking avoids a full-image floating-point allocation.
    for i in range(0, a.size, 1_000_000):
        delta = a[i:i + 1_000_000].astype(np.int16) - b[i:i + 1_000_000].astype(np.int16)
        changed += int(np.count_nonzero(delta))
        largest = max(largest, int(np.max(np.abs(delta))))
        wide = delta.astype(np.int32)
        squared += int(np.sum(wide * wide, dtype=np.int64))
    mse = squared / a.size
    psnr = math.inf if mse == 0 else 10 * math.log10(255**2 / mse)
    return Quality(mse, psnr, changed, a.size, largest)


def compare_images(original: str | Path, modified: str | Path) -> Quality:
    a, _ = _load_image(original)
    b, _ = _load_image(modified)
    return _quality(a, b)


def _protect_source(output: Path, *sources: str | Path) -> None:
    for source in sources:
        path = Path(source)
        if output.resolve() == path.resolve():
            raise StegoError("Output must not overwrite an input file.")
        if output.exists() and path.exists():
            try:
                if os.path.samefile(output, path):
                    raise StegoError("Output must not overwrite an input file.")
            except OSError:
                pass


def _write_output(path: Path, writer: Callable, *, overwrite: bool = False) -> None:
    """Exclusive creation by default; atomic replacement when explicitly requested."""
    created = False
    temp: Path | None = None
    try:
        if overwrite:
            with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, prefix=".stegovault-",
                                             suffix=".tmp", delete=False) as handle:
                temp = Path(handle.name)
                writer(handle)
            os.replace(temp, path)
            temp = None
        else:
            with path.open("xb") as handle:
                created = True
                writer(handle)
    except FileExistsError as exc:
        raise StegoError("Output already exists. Choose another filename or explicitly replace it.") from exc
    except Exception as exc:
        if created:
            path.unlink(missing_ok=True)
        if isinstance(exc, StegoError):
            raise
        raise StegoError(f"Cannot save output: {exc}") from exc
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def _embed(cover: str | Path, output: str | Path, kind: int, data: bytes,
           filename: str | None, password: str, *, overwrite: bool = False,
           source_file: str | Path | None = None) -> EmbedResult:
    path = Path(output)
    if path.suffix.lower() != ".png":
        raise StegoError("Choose a .png output; lossy compression can destroy hidden data.")
    _protect_source(path, cover, *([source_file] if source_file is not None else []))
    if len(data) > MAX_DATA_BYTES:
        raise StegoError("Payload exceeds the 8 MiB application limit.")
    _password_bytes(password)
    rgb, alpha = _load_image(cover)
    info = _info(rgb, alpha)
    name_size = len(_name_bytes(filename)) if filename is not None else 0
    required = OVERHEAD + name_size + len(data)
    if required > info.raw_bytes:
        raise StegoError(f"Not enough capacity: need {required:,} embedded bytes; "
                         f"image holds {info.raw_bytes:,}.")
    packet = _pack(kind, data, filename, password)
    encoded = rgb.copy()
    flat = encoded.reshape(-1)
    bits = np.unpackbits(np.frombuffer(packet, dtype=np.uint8), bitorder="big")
    flat[:bits.size] = (flat[:bits.size] & np.uint8(254)) | bits
    quality = _quality(rgb, encoded)
    pixels = encoded if alpha is None else np.dstack((encoded, alpha))
    # Fresh image intentionally does not copy EXIF or other source metadata.
    image = Image.fromarray(pixels)
    _write_output(path, lambda handle: image.save(handle, format="PNG"), overwrite=overwrite)
    return EmbedResult(path, len(data), len(packet), info.raw_bytes, quality)


def encode_text(cover: str | Path, message: str, output: str | Path, password: str,
                *, overwrite: bool = False) -> EmbedResult:
    try:
        data = message.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise StegoError("Message must be valid UTF-8.") from exc
    return _embed(cover, output, TEXT, data, None, password, overwrite=overwrite)


def encode_file(cover: str | Path, source: str | Path, output: str | Path, password: str,
                *, overwrite: bool = False) -> EmbedResult:
    source_path = Path(source)
    name = source_path.name
    _name_bytes(name)
    try:
        with source_path.open("rb") as handle:
            data = handle.read(MAX_DATA_BYTES + 1)
    except OSError as exc:
        raise StegoError(f"Cannot read secret file: {exc}") from exc
    return _embed(cover, output, FILE, data, name, password,
                  overwrite=overwrite, source_file=source_path)


def extract_payload(image_path: str | Path, password: str) -> Payload:
    rgb, _ = _load_image(image_path)
    flat = rgb.reshape(-1)
    if flat.size < HEADER.size * 8:
        raise NoPayloadError("Image is too small for a StegoVault header.")
    header = _read_lsb(flat, 0, HEADER.size)
    magic, version, _, _, length = HEADER.unpack(header)
    if magic != MAGIC:
        raise NoPayloadError("No StegoVault payload found.")
    if version != FORMAT_VERSION:
        raise StegoError(f"Unsupported payload format version: {version}.")
    if not INNER.size + TAG_SIZE <= length <= MAX_CIPHERTEXT:
        raise StegoError("Invalid encrypted payload length.")
    if (HEADER.size + length) * 8 > flat.size:
        raise StegoError("Image payload is truncated or corrupted.")
    return _unpack(header, _read_lsb(flat, HEADER.size, length), password)


def save_payload(payload: Payload, output: str | Path, *, overwrite: bool = False,
                 source_image: str | Path | None = None) -> Path:
    path = Path(output)
    if source_image is not None:
        _protect_source(path, source_image)
    _write_output(path, lambda handle: handle.write(payload.data), overwrite=overwrite)
    return path



def _confirm_password() -> str:
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Confirm password: "):
        raise StegoError("Passwords do not match.")
    _password_bytes(password)
    return password


def cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, prog="stegovault")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("gui", help="Launch the desktop app")
    info = sub.add_parser("info", help="Calculate payload capacity")
    info.add_argument("image")
    for command, help_text in (("encode-text", "Hide interactive text"),
                               ("encode-file", "Hide a local file")):
        p = sub.add_parser(command, help=help_text)
        p.add_argument("cover")
        if command == "encode-file":
            p.add_argument("file")
        p.add_argument("output")
        p.add_argument("--overwrite", action="store_true")
    p = sub.add_parser("extract", help="Recover an encrypted payload")
    p.add_argument("image")
    p.add_argument("--output", help="Save recovered bytes; required for file payloads")
    p.add_argument("--overwrite", action="store_true")
    p = sub.add_parser("compare", help="Compare two images' RGB channels")
    p.add_argument("original")
    p.add_argument("modified")
    args = parser.parse_args(argv)
    try:
        if args.command == "gui":
            launch_gui()
        elif args.command == "info":
            i = inspect_image(args.image)
            print(f"{i.width} × {i.height} | {i.mode}\nRaw capacity: {i.raw_bytes:,} bytes\n"
                  f"Maximum text: {i.text_capacity:,} UTF-8 bytes\n"
                  f"File capacity subtracts UTF-8 filename bytes.")
        elif args.command.startswith("encode-"):
            pw = _confirm_password()
            if args.command == "encode-text":
                message = input("Secret text (single line): ")
                result = encode_text(args.cover, message, args.output, pw, overwrite=args.overwrite)
            else:
                result = encode_file(args.cover, args.file, args.output, pw, overwrite=args.overwrite)
            print(f"Saved {result.output}\nEmbedded: {result.embedded_bytes:,} bytes\n{result.quality.describe()}")
        elif args.command == "extract":
            payload = extract_payload(args.image, getpass.getpass("Password: "))
            if args.output:
                save_payload(payload, args.output, overwrite=args.overwrite, source_image=args.image)
                print(f"Recovered {len(payload.data):,} bytes to {args.output}")
            elif payload.kind == "text":
                print(payload.text)
            else:
                raise StegoError(f"Recovered file {payload.filename!r}; specify --output to save it.")
        elif args.command == "compare":
            print(compare_images(args.original, args.modified).describe())
        return 0
    except (StegoError, OSError, EOFError, ImportError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


def launch_gui() -> None:
    """Build a responsive Tk desktop interface (Tk is only required for GUI use)."""
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    class App:
        BG, PANEL, FG, MUTED, ACCENT, BORDER = "#111827", "#1e293b", "#f1f5f9", "#a7b7cc", "#5eead4", "#334155"

        def __init__(self, root: tk.Tk):
            self.root = root
            root.title(f"StegoVault  |  {VERSION}")
            root.geometry("900x735")
            root.minsize(720, 650)
            root.configure(bg=self.BG)
            self.events: queue.Queue = queue.Queue()
            self.busy = False
            self.buttons: list[ttk.Button] = []
            self.recovered: Payload | None = None
            self.recovered_image: str | None = None
            style = ttk.Style(root)
            style.theme_use("clam")
            style.configure(".", font=("Segoe UI", 10), background=self.BG, foreground=self.FG)
            style.configure("TFrame", background=self.BG)
            style.configure("TLabel", background=self.BG, foreground=self.FG)
            style.configure("Muted.TLabel", foreground=self.MUTED)
            style.configure("Title.TLabel", font=("Segoe UI", 25, "bold"), foreground=self.ACCENT)
            style.configure("Section.TLabel", font=("Segoe UI", 12, "bold"))
            style.configure("TEntry", fieldbackground=self.PANEL, foreground=self.FG,
                            insertcolor=self.FG, bordercolor=self.BORDER, padding=7)
            style.configure("TButton", background=self.PANEL, foreground=self.FG,
                            bordercolor=self.BORDER, padding=(12, 7))
            style.map("TButton", background=[("active", "#334155"), ("disabled", self.BG)],
                      foreground=[("disabled", "#64748b")])
            style.configure("Accent.TButton", background=self.ACCENT, foreground="#0f172a",
                            font=("Segoe UI", 10, "bold"))
            style.map("Accent.TButton", background=[("active", "#99f6e4"), ("disabled", self.PANEL)],
                      foreground=[("disabled", self.MUTED)])
            style.configure("TNotebook", background=self.BG, borderwidth=0)
            style.configure("TNotebook.Tab", background=self.PANEL, foreground=self.MUTED, padding=(18, 11))
            style.map("TNotebook.Tab", background=[("selected", self.BG)],
                      foreground=[("selected", self.ACCENT)])
            style.configure("TRadiobutton", background=self.BG, foreground=self.FG)
            style.configure("TCheckbutton", background=self.BG, foreground=self.FG)
            style.map("TRadiobutton", background=[("active", self.BG)])
            style.map("TCheckbutton", background=[("active", self.BG)])

            top = ttk.Frame(root, padding=(24, 18, 24, 12))
            top.pack(fill="x")
            ttk.Label(top, text="StegoVault", style="Title.TLabel").pack(anchor="w")
            ttk.Label(top, text="Encrypted image steganography  •  AES-256-GCM  /  LSB",
                      style="Muted.TLabel").pack(anchor="w", pady=(3, 0))
            self.tabs = ttk.Notebook(root)
            self.tabs.pack(fill="both", expand=True, padx=24)
            self.embed_tab = self.page("Embed")
            self.extract_tab = self.page("Extract")
            self.analysis_tab = self.page("Image analysis")
            self.build_embed()
            self.build_extract()
            self.build_analysis()
            bottom = ttk.Frame(root, padding=(24, 12))
            bottom.pack(fill="x")
            self.status = tk.StringVar(value="Ready · All processing is local.")
            ttk.Label(bottom, textvariable=self.status, style="Muted.TLabel").pack(side="left", fill="x", expand=True)
            self.progress = ttk.Progressbar(bottom, mode="indeterminate", length=110)
            self.progress.pack(side="right")
            root.after(80, self.poll)
            root.protocol("WM_DELETE_WINDOW", self.close)

        def page(self, name):
            page = ttk.Frame(self.tabs, padding=18)
            self.tabs.add(page, text=name)
            page.columnconfigure(1, weight=1)
            return page

        def button(self, parent, label, command, accent=False, *, tracked=True):
            button = ttk.Button(parent, text=label, command=command,
                                style="Accent.TButton" if accent else "TButton")
            if tracked:
                self.buttons.append(button)
            return button

        def path_row(self, parent, row, label, var, purpose="image"):
            ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=6)
            ttk.Entry(parent, textvariable=var).grid(row=row, column=1, sticky="ew", pady=6)
            def browse():
                if purpose == "output":
                    path = filedialog.asksaveasfilename(defaultextension=".png",
                                                        confirmoverwrite=False,
                                                        filetypes=[("PNG image", "*.png")], parent=self.root)
                else:
                    types = [("All files", "*")] if purpose == "file" else [
                        ("Image files", "*.png *.jpg *.jpeg *.bmp *.tif *.tiff *.webp *.gif"), ("All files", "*")]
                    path = filedialog.askopenfilename(filetypes=types, parent=self.root)
                if path:
                    var.set(path)
            self.button(parent, "Browse", browse).grid(row=row, column=2, padx=(10, 0), pady=6)

        def password_row(self, parent, row, label, var):
            ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=6)
            entry = ttk.Entry(parent, textvariable=var, show="•")
            entry.grid(row=row, column=1, sticky="ew", pady=6)
            show = tk.BooleanVar(value=False)
            ttk.Checkbutton(parent, text="Show", variable=show,
                            command=lambda: entry.configure(show="" if show.get() else "•")).grid(
                                row=row, column=2, sticky="w", padx=(10, 0))

        def text_area(self, parent, row, *, height=5, readonly=False):
            frame = ttk.Frame(parent)
            frame.grid(row=row, column=0, columnspan=3, sticky="nsew", pady=(4, 8))
            area = tk.Text(frame, height=height, wrap="word", font=("Segoe UI", 10),
                           bg=self.PANEL, fg=self.FG, insertbackground=self.FG,
                           selectbackground="#0f766e", borderwidth=0, padx=10, pady=8,
                           highlightthickness=1, highlightbackground=self.BORDER, highlightcolor=self.ACCENT)
            scroll = ttk.Scrollbar(frame, orient="vertical", command=area.yview)
            area.configure(yscrollcommand=scroll.set)
            area.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")
            if readonly:
                area.configure(state="disabled")
            return area

        @staticmethod
        def fill(area, content):
            area.configure(state="normal")
            area.delete("1.0", "end")
            area.insert("1.0", content)
            area.configure(state="disabled")

        def result_label(self, parent, row, variable):
            ttk.Label(parent, textvariable=variable, justify="left", wraplength=650,
                      style="Muted.TLabel").grid(row=row, column=0, columnspan=3, sticky="w", pady=(8, 0))

        def build_embed(self):
            p = self.embed_tab
            self.cover, self.output, self.secret_file = (tk.StringVar() for _ in range(3))
            self.password, self.confirm = tk.StringVar(), tk.StringVar()
            self.mode = tk.StringVar(value="text")
            self.embed_result = tk.StringVar(value="Choose a cover image to calculate its payload capacity.")
            self.path_row(p, 0, "Cover image", self.cover)
            self.path_row(p, 1, "Output PNG", self.output, "output")
            modes = ttk.Frame(p)
            modes.grid(row=2, column=0, columnspan=3, sticky="w", pady=(10, 0))
            ttk.Label(modes, text="Payload", style="Section.TLabel").pack(side="left", padx=(0, 14))
            ttk.Radiobutton(modes, text="Text message", variable=self.mode, value="text",
                            command=self.toggle_mode).pack(side="left", padx=(0, 12))
            ttk.Radiobutton(modes, text="Local file", variable=self.mode, value="file",
                            command=self.toggle_mode).pack(side="left")
            self.message = self.text_area(p, 3, height=6)
            self.file_frame = ttk.Frame(p)
            self.file_frame.grid(row=3, column=0, columnspan=3, sticky="ew", pady=8)
            self.file_frame.columnconfigure(1, weight=1)
            self.path_row(self.file_frame, 0, "Secret file", self.secret_file, "file")
            self.file_frame.grid_remove()
            self.password_row(p, 4, "Password", self.password)
            self.password_row(p, 5, "Confirm password", self.confirm)
            actions = ttk.Frame(p)
            actions.grid(row=6, column=0, columnspan=3, sticky="ew", pady=(12, 0))
            self.button(actions, "Check capacity", self.capacity).pack(side="left")
            self.button(actions, "Encrypt & embed", self.embed, True).pack(side="right")
            self.result_label(p, 7, self.embed_result)
            p.rowconfigure(3, weight=1)

        def toggle_mode(self):
            # The text widget's frame is its parent.
            if self.mode.get() == "file":
                self.message.master.grid_remove()
                self.file_frame.grid()
            else:
                self.file_frame.grid_remove()
                self.message.master.grid()

        def build_extract(self):
            p = self.extract_tab
            self.carrier, self.extract_password = tk.StringVar(), tk.StringVar()
            self.extract_result = tk.StringVar(value="Recovered text is displayed below. Recovered files are never opened automatically.")
            self.path_row(p, 0, "Encoded image", self.carrier)
            self.password_row(p, 1, "Password", self.extract_password)
            action = ttk.Frame(p)
            action.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(12, 6))
            self.button(action, "Decrypt & extract", self.extract, True).pack(side="left")
            self.save_button = self.button(action, "Save recovered data", self.save)
            self.save_button.pack(side="right")
            self.save_button.state(["disabled"])
            self.result_label(p, 3, self.extract_result)
            self.extracted_text = self.text_area(p, 4, height=12, readonly=True)
            p.rowconfigure(4, weight=1)

        def build_analysis(self):
            p = self.analysis_tab
            self.original, self.modified = tk.StringVar(), tk.StringVar()
            self.analysis_result = tk.StringVar(value="Compare same-sized images to measure RGB differences.")
            self.path_row(p, 0, "Original image", self.original)
            self.path_row(p, 1, "Modified image", self.modified)
            self.button(p, "Compare images", self.compare, True).grid(row=2, column=2, sticky="e", pady=12)
            self.result_label(p, 3, self.analysis_result)
            ttk.Label(p, text="Metrics use normalized RGB channels; alpha and metadata are not compared.",
                      style="Muted.TLabel", wraplength=650).grid(row=4, column=0, columnspan=3, sticky="w", pady=16)

        def submit(self, description, work, done):
            if self.busy:
                return
            self.busy = True
            for b in self.buttons:
                b.state(["disabled"])
            self.status.set(description + "…")
            self.progress.start(12)
            def worker():
                try:
                    self.events.put((done, work(), None))
                except Exception as exc:
                    self.events.put((done, None, exc))
            threading.Thread(target=worker, daemon=True).start()

        def poll(self):
            try:
                done, result, error = self.events.get_nowait()
            except queue.Empty:
                self.root.after(80, self.poll)
                return
            self.busy = False
            for b in self.buttons:
                b.state(["!disabled"])
            if self.recovered is None:
                self.save_button.state(["disabled"])
            self.progress.stop()
            if error is not None:
                self.status.set("Operation failed.")
                if self.embed_result.get() == "Encrypting and writing PNG…":
                    self.embed_result.set("Embedding failed. No successful output was reported.")
                if self.extract_result.get() == "Authenticating payload…":
                    self.extract_result.set("Extraction failed. No authenticated data was recovered.")
                messagebox.showerror("StegoVault", str(error), parent=self.root)
            else:
                self.status.set("Operation completed.")
                done(result)
            self.root.after(80, self.poll)

        def ask_overwrite(self, path):
            return Path(path).exists() and messagebox.askyesno(
                "Replace file?", f"Replace this existing file?\n{path}", parent=self.root)

        def capacity(self):
            cover, mode, source = self.cover.get().strip(), self.mode.get(), self.secret_file.get().strip()
            def work():
                i = inspect_image(cover)
                capacity = i.file_capacity(Path(source).name) if mode == "file" and source else i.text_capacity
                label = "Selected filename data" if mode == "file" and source else "Text"
                detail = (f"{i.width:,} × {i.height:,} • {i.mode} • Raw: {i.raw_bytes:,} bytes\n"
                          f"{label} capacity: {capacity:,} bytes (after encryption overhead)")
                if i.raw_bytes < OVERHEAD:
                    detail += "\nImage is too small even for an empty text payload."
                return detail
            self.submit("Calculating capacity", work, self.embed_result.set)

        def embed(self):
            cover, output = self.cover.get().strip(), self.output.get().strip()
            mode, source = self.mode.get(), self.secret_file.get().strip()
            pw = self.password.get()
            message = self.message.get("1.0", "end-1c")
            if not cover or not output or (mode == "file" and not source):
                messagebox.showerror("StegoVault", "Choose a cover, output and payload.", parent=self.root)
                return
            if not pw or pw != self.confirm.get():
                messagebox.showerror("StegoVault", "Enter matching, nonempty passwords.", parent=self.root)
                return
            if len(pw) < 12 and not messagebox.askyesno(
                    "Short password", "A longer, unique passphrase is recommended. Continue?",
                    parent=self.root):
                return
            exists = Path(output).exists()
            overwrite = self.ask_overwrite(output) if exists else False
            if exists and not overwrite:
                return
            self.embed_result.set("Encrypting and writing PNG…")
            self.password.set("")
            self.confirm.set("")
            def work():
                if mode == "file":
                    return encode_file(cover, source, output, pw, overwrite=overwrite)
                return encode_text(cover, message, output, pw, overwrite=overwrite)
            def done(r):
                self.embed_result.set(f"Saved: {r.output}\nPayload: {r.data_bytes:,} bytes • "
                                      f"Used: {r.embedded_bytes:,} / {r.raw_capacity:,} bytes\n"
                                      + r.quality.describe())
            self.submit("Embedding encrypted payload", work, done)

        def extract(self):
            path, pw = self.carrier.get().strip(), self.extract_password.get()
            if not path or not pw:
                messagebox.showerror("StegoVault", "Choose an image and enter its password.", parent=self.root)
                return
            self.recovered = None
            self.recovered_image = None
            self.save_button.state(["disabled"])
            self.fill(self.extracted_text, "")
            self.extract_result.set("Authenticating payload…")
            self.extract_password.set("")
            def done(payload):
                self.recovered, self.recovered_image = payload, path
                self.save_button.state(["!disabled"])
                if payload.kind == "text":
                    self.extract_result.set(f"Authenticated text • {len(payload.data):,} bytes")
                    text = payload.text
                    self.fill(self.extracted_text, text[:100_000] +
                              ("\n\n[Preview truncated — use Save recovered data for the complete message.]"
                               if len(text) > 100_000 else ""))
                else:
                    self.extract_result.set(f"Authenticated file: {payload.filename} • {len(payload.data):,} bytes")
                    self.fill(self.extracted_text, "Use Save recovered data to choose the output location.")
            self.submit("Authenticating and extracting", lambda: extract_payload(path, pw), done)

        def save(self):
            payload = self.recovered
            if payload is None:
                return
            path = filedialog.asksaveasfilename(parent=self.root, confirmoverwrite=False,
                    initialfile=payload.filename or "recovered.txt",
                    defaultextension=".txt" if payload.kind == "text" else "")
            if not path:
                return
            exists = Path(path).exists()
            overwrite = self.ask_overwrite(path) if exists else False
            if exists and not overwrite:
                return
            image = self.recovered_image
            self.submit("Saving recovered data",
                        lambda: save_payload(payload, path, overwrite=overwrite, source_image=image),
                        lambda result: self.extract_result.set(f"Saved authenticated data to {result}"))

        def compare(self):
            a, b = self.original.get().strip(), self.modified.get().strip()
            self.submit("Comparing RGB channels", lambda: compare_images(a, b),
                        lambda result: self.analysis_result.set(result.describe()))

        def close(self):
            if self.busy:
                messagebox.showinfo("StegoVault", "Please wait for the current operation to finish.", parent=self.root)
            else:
                self.root.destroy()

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise StegoError("A graphical display is required. Use --help for command-line options.") from exc
    App(root)
    root.mainloop()


def main() -> int:
    if len(sys.argv) > 1:
        return cli(sys.argv[1:])
    try:
        launch_gui()
    except (StegoError, ImportError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        print("Use python stegovault.py --help for command-line options.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
