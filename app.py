import hashlib
import hmac
import io
import json
import os
import secrets
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from datetime import datetime

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
except ImportError:
    DND_FILES = None
    TkinterDnD = None

from PIL import Image, ImageOps, ImageTk
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_NAME = "PixelVault"
MAGIC = b"PIXENC1"       # 7-byte file identifier/version
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32            # 32 bytes = AES-256
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
MIN_PASSWORD_LENGTH = 12
# Safety limit: reject unusually large images before fully decoding them.
MAX_IMAGE_PIXELS = 50_000_000
def check_password_strength(password: str):
    """Estimate password strength for user feedback."""

    if not password:
        return "Not entered", "#AAB7C8", "Enter a password."

    if len(password) < MIN_PASSWORD_LENGTH:
        return "Weak", "#FF7777", "Use at least 12 characters."

    character_types = 0

    if any(c.islower() for c in password):
        character_types += 1

    if any(c.isupper() for c in password):
        character_types += 1

    if any(c.isdigit() for c in password):
        character_types += 1

    if any(not c.isalnum() for c in password):
        character_types += 1

    if len(password) >= 16 and character_types >= 3:
        return "Strong", "#36C995", "Good password strength."

    if character_types == 4:
        return "Strong", "#36C995", "Good password strength."

    if character_types >= 2:
        return "Medium", "#F5BD4F", "Try adding more character variety."

    return "Weak", "#FF7777", "Mix uppercase, lowercase, numbers and symbols."


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from the user's password using scrypt."""
    kdf = Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )
    return kdf.derive(password.encode("utf-8"))


def validate_image_dimensions(image: Image.Image) -> None:
    """Reject oversized images before fully decoding them into memory."""
    width, height = image.size
    if width <= 0 or height <= 0:
        raise ValueError("The image has invalid dimensions.")
    if width * height > MAX_IMAGE_PIXELS:
        raise ValueError(
            f"This image is too large ({width:,} × {height:,} pixels). "
            f"PixelVault currently supports up to {MAX_IMAGE_PIXELS:,} pixels."
        )


def pixel_transform(image: Image.Image) -> Image.Image:
    """Invert RGB channels while preserving alpha, using Pillow's optimized operations."""
    rgba = image.convert("RGBA")
    red_green_blue = ImageOps.invert(rgba.convert("RGB"))
    red_green_blue.putalpha(rgba.getchannel("A"))
    return red_green_blue


def image_to_payload(image_path: str) -> bytes:
    """Load a size-checked image, transform it, and encode it as PNG."""
    with Image.open(image_path) as source:
        validate_image_dimensions(source)
        source.load()
        oriented = ImageOps.exif_transpose(source)
        validate_image_dimensions(oriented)
        transformed = pixel_transform(oriented)
    output = io.BytesIO()
    transformed.save(output, format="PNG")
    return output.getvalue()


def atomic_write(output_path: str, data: bytes) -> None:
    """Write to a temporary file first so failures do not leave partial outputs."""
    output_path = os.path.abspath(output_path)
    output_dir = os.path.dirname(output_path) or os.getcwd()
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=".pixelvault_", suffix=".tmp",
            dir=output_dir, delete=False
        ) as temporary_file:
            temporary_path = temporary_file.name
            temporary_file.write(data)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_path, output_path)
    except Exception:
        if temporary_path and os.path.exists(temporary_path):
            try:
                os.remove(temporary_path)
            except OSError:
                pass
        raise


def encrypt_image(image_path: str, output_path: str, password: str) -> None:
    payload = image_to_payload(image_path)
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = derive_key(password, salt)

    # The magic/version bytes are authenticated as additional data.
    ciphertext = AESGCM(key).encrypt(nonce, payload, MAGIC)
    atomic_write(output_path, MAGIC + salt + nonce + ciphertext)


def calculate_sha256(file_path: str) -> str:
    """Return the SHA-256 fingerprint of a file without loading it all into memory."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def decrypt_image(encrypted_path: str, output_path: str, password: str) -> None:
    with open(encrypted_path, "rb") as encrypted_file:
        data = encrypted_file.read()

    header_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if len(data) <= header_size or not data.startswith(MAGIC):
        raise ValueError("This is not a valid PixelVault file.")

    offset = len(MAGIC)
    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE
    ciphertext = data[offset:]

    key = derive_key(password, salt)
    # Invalid password or modified data raises InvalidTag.
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, MAGIC)

    # Reverse the pixel transformation and write a PNG image.
    with Image.open(io.BytesIO(plaintext)) as encrypted_image:
        validate_image_dimensions(encrypted_image)
        encrypted_image.load()
        restored = pixel_transform(encrypted_image)
        output = io.BytesIO()
        restored.save(output, format="PNG")
    atomic_write(output_path, output.getvalue())


class PixelVaultApp:
    BG = "#101827"
    PANEL = "#192438"
    PANEL_2 = "#223149"
    TEXT = "#F4F7FB"
    MUTED = "#AAB7C8"
    ACCENT = "#55B6F5"
    GREEN = "#36C995"
    RED = "#FF7777"

    def __init__(self, root):
        self.root = root
        self.root.title("PixelVault | Secure Image Encryption")
        self.root.geometry("1120x760")
        self.root.minsize(1000, 700)
        self.root.configure(bg=self.BG)

        self.selected_image = None
        self.preview_photo = None
        self.result_preview_photo = None
        self.mode = tk.StringVar(value="encrypt")
        self.password_visible = tk.BooleanVar(value=False)
        self.history_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pixelvault_history.json")
        self.history_records = self.load_history()
        self.batch_state = None
        self.batch_cancel_requested = False

        self._configure_styles()
        self._build_ui()
        self._configure_drag_and_drop()

    def _configure_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Vault.Horizontal.TProgressbar",
            troughcolor=self.PANEL_2,
            background=self.ACCENT,
            bordercolor=self.PANEL_2,
            lightcolor=self.ACCENT,
            darkcolor=self.ACCENT,
        )

    def _build_ui(self):
        header = tk.Frame(self.root, bg=self.BG)
        header.pack(fill="x", padx=34, pady=(24, 10))

        tk.Label(
            header, text="PIXELVAULT", bg=self.BG, fg=self.TEXT,
            font=("Segoe UI", 23, "bold")
        ).pack(anchor="w")
        tk.Label(
            header,
            text="PRIVATE IMAGE ENCRYPTION  •  AES-256-GCM",
            bg=self.BG, fg=self.ACCENT, font=("Segoe UI", 9, "bold")
        ).pack(anchor="w", pady=(2, 0))

        main = tk.Frame(self.root, bg=self.BG)
        main.pack(fill="both", expand=True, padx=34, pady=12)

        left = tk.Frame(main, bg=self.PANEL, padx=22, pady=20)
        left.pack(side="left", fill="both", expand=True, padx=(0, 12))

        right = tk.Frame(main, bg=self.PANEL, padx=18, pady=20, width=285)
        right.pack(side="right", fill="y")
        right.pack_propagate(False)

        tk.Label(left, text="Image workspace", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI", 15, "bold")).pack(anchor="w")
        tk.Label(left, text="Choose an image to encrypt or a .pixenc file to decrypt.",
                 bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 9),
                 wraplength=480, justify="left").pack(anchor="w", pady=(5, 6))
        self.drop_hint = tk.Label(
            left,
            text="DRAG AND DROP an image or .pixenc file anywhere in this workspace",
            bg=self.PANEL_2, fg=self.ACCENT, font=("Segoe UI", 9, "bold"),
            padx=10, pady=9, cursor="hand2"
        )
        self.drop_hint.pack(fill="x", pady=(0, 12))

        # Side-by-side preview area: selected/original image and decrypted result.
        preview_frame = tk.Frame(left, bg=self.PANEL)
        preview_frame.pack(fill="both", expand=True)

        original_panel = tk.Frame(preview_frame, bg="#111C2C", padx=8, pady=8)
        original_panel.pack(side="left", fill="both", expand=True, padx=(0, 6))

        result_panel = tk.Frame(preview_frame, bg="#111C2C", padx=8, pady=8)
        result_panel.pack(side="left", fill="both", expand=True, padx=(6, 0))

        tk.Label(
            original_panel, text="SELECTED / ORIGINAL IMAGE",
            bg="#111C2C", fg=self.ACCENT, font=("Segoe UI", 8, "bold")
        ).pack(anchor="w", pady=(0, 6))

        tk.Label(
            result_panel, text="DECRYPTED RESULT",
            bg="#111C2C", fg=self.GREEN, font=("Segoe UI", 8, "bold")
        ).pack(anchor="w", pady=(0, 6))

        self.preview = tk.Label(
            original_panel, text="No file selected",
            bg="#111C2C", fg=self.MUTED, font=("Segoe UI", 10),
            width=27, height=16, relief="flat"
        )
        self.preview.pack(fill="both", expand=True)

        self.result_preview = tk.Label(
            result_panel, text="Decrypted image will appear here",
            bg="#111C2C", fg=self.MUTED, font=("Segoe UI", 10),
            width=27, height=16, relief="flat"
        )
        self.result_preview.pack(fill="both", expand=True)

        self.file_label = tk.Label(
            left, text="No file selected", bg=self.PANEL, fg=self.MUTED,
            font=("Segoe UI", 9), anchor="w"
        )
        self.file_label.pack(fill="x", pady=(12, 4))

        self.file_info_label = tk.Label(
            left,
            text="File information will appear here after you select a file.",
            bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 8),
            anchor="w", justify="left", wraplength=480
        )
        self.file_info_label.pack(fill="x", pady=(0, 8))

        tk.Button(
            left, text="  Choose image / encrypted file  ",
            command=self.choose_file, bg=self.PANEL_2, fg=self.TEXT,
            activebackground="#30445F", activeforeground=self.TEXT,
            relief="flat", cursor="hand2", font=("Segoe UI", 10, "bold"),
            padx=12, pady=10
        ).pack(anchor="w")

        hash_buttons = tk.Frame(left, bg=self.PANEL)
        hash_buttons.pack(anchor="w", pady=(12, 0))

        tk.Button(
            hash_buttons, text="Calculate & Copy SHA-256",
            command=self.calculate_selected_file_hash,
            bg=self.PANEL_2, fg=self.TEXT, activebackground="#30445F",
            activeforeground=self.TEXT, relief="flat", cursor="hand2",
            font=("Segoe UI", 9, "bold"), padx=10, pady=8
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            hash_buttons, text="Verify SHA-256",
            command=self.verify_selected_file_hash,
            bg=self.PANEL_2, fg=self.TEXT, activebackground="#30445F",
            activeforeground=self.TEXT, relief="flat", cursor="hand2",
            font=("Segoe UI", 9, "bold"), padx=10, pady=8
        ).pack(side="left")

        tk.Label(right, text="Operation", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI", 14, "bold")).pack(anchor="w")

        self._mode_button(right, "Encrypt image", "encrypt")
        self._mode_button(right, "Decrypt image", "decrypt")

        tk.Frame(right, bg="#34445A", height=1).pack(fill="x", pady=17)

        tk.Label(right, text="Encryption password", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.password_entry = tk.Entry(
            right, show="•", bg="#111C2C", fg=self.TEXT,
            insertbackground=self.TEXT, relief="flat",
            font=("Segoe UI", 11), highlightthickness=1,
            highlightbackground="#34445A", highlightcolor=self.ACCENT
        )
        self.password_entry.pack(fill="x", pady=(8, 7), ipady=9)

        self.strength_label = tk.Label(
            right,
            text="Password strength: Not entered",
            bg=self.PANEL,
            fg=self.MUTED,
            font=("Segoe UI", 9, "bold")
        )
        self.strength_label.pack(anchor="w", pady=(2, 8))

        self.password_entry.bind(
            "<KeyRelease>",
            self.update_password_strength
        )

        tk.Checkbutton(
            right, text="Show password", variable=self.password_visible,
            command=self.toggle_password, bg=self.PANEL, fg=self.MUTED,
            activebackground=self.PANEL, activeforeground=self.TEXT,
            selectcolor=self.PANEL_2, font=("Segoe UI", 9)
        ).pack(anchor="w")

        tk.Label(
            right, text="Use at least 12 characters. Keep your password safe; "
                        "it cannot be recovered.",
            bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 8),
            wraplength=235, justify="left"
        ).pack(anchor="w", pady=(8, 16))

        self.action_button = tk.Button(
            right, text="ENCRYPT IMAGE", command=self.process,
            bg=self.ACCENT, fg="#081321", activebackground="#7CCBFA",
            activeforeground="#081321", relief="flat", cursor="hand2",
            font=("Segoe UI", 10, "bold"), pady=12
        )
        self.action_button.pack(fill="x")

        self.batch_button = tk.Button(
            right, text="BATCH ENCRYPT / DECRYPT", command=self.process_batch,
            bg=self.PANEL_2, fg=self.TEXT, activebackground="#30445F",
            activeforeground=self.TEXT, relief="flat", cursor="hand2",
            font=("Segoe UI", 9, "bold"), pady=10
        )
        self.batch_button.pack(fill="x", pady=(9, 0))

        self.batch_progress_label = tk.Label(
            right, text="Batch progress: idle", bg=self.PANEL,
            fg=self.MUTED, font=("Segoe UI", 8), anchor="w"
        )
        self.batch_progress_label.pack(fill="x", pady=(10, 3))
        self.batch_progress = ttk.Progressbar(
            right, style="Vault.Horizontal.TProgressbar", mode="determinate", maximum=100
        )
        self.batch_progress.pack(fill="x")
        self.cancel_batch_button = tk.Button(
            right, text="CANCEL BATCH", command=self.cancel_batch,
            bg="#58313B", fg=self.TEXT, activebackground="#75404D",
            activeforeground=self.TEXT, relief="flat", cursor="hand2",
            font=("Segoe UI", 8, "bold"), pady=7, state="disabled"
        )
        self.cancel_batch_button.pack(fill="x", pady=(7, 0))

        self.history_button = tk.Button(
            right, text="VIEW PROCESSING HISTORY", command=self.show_history,
            bg=self.PANEL_2, fg=self.TEXT, activebackground="#30445F",
            activeforeground=self.TEXT, relief="flat", cursor="hand2",
            font=("Segoe UI", 9, "bold"), pady=9
        )
        self.history_button.pack(fill="x", pady=(9, 0))

        self.status = tk.Label(
            right, text="Ready. Select a file to begin.",
            bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 9),
            wraplength=235, justify="left"
        )
        self.status.pack(anchor="w", pady=(16, 8))

        tk.Label(
            right, text="SECURITY", bg=self.PANEL, fg=self.GREEN,
            font=("Segoe UI", 9, "bold")
        ).pack(anchor="w", pady=(12, 5))
        for line in (
            "• AES-256-GCM authenticated encryption",
            "• Scrypt password-based key derivation",
            "• Random salt and nonce per encryption",
            "• Tamper detection during decryption",
        ):
            tk.Label(right, text=line, bg=self.PANEL, fg=self.MUTED,
                     font=("Segoe UI", 8), wraplength=240,
                     justify="left").pack(anchor="w", pady=2)

        footer = tk.Label(
            self.root,
            text="PIXELVAULT  |  Your files are processed locally on this computer",
            bg=self.BG, fg="#73849A", font=("Segoe UI", 8)
        )
        footer.pack(pady=(0, 14))

    def _mode_button(self, parent, label, value):
        tk.Radiobutton(
            parent, text=label, variable=self.mode, value=value,
            command=self.update_mode, bg=self.PANEL, fg=self.TEXT,
            activebackground=self.PANEL, activeforeground=self.TEXT,
            selectcolor=self.PANEL_2, font=("Segoe UI", 10),
            pady=5
        ).pack(anchor="w")

    def update_mode(self):
        if self.mode.get() == "encrypt":
            self.action_button.config(text="ENCRYPT IMAGE")
        else:
            self.action_button.config(text="DECRYPT IMAGE")
        self.status.config(text="Mode changed. Select the appropriate file.")

    def toggle_password(self):
        self.password_entry.config(
            show="" if self.password_visible.get() else "•"
        )

    def update_password_strength(self, event=None):
        password = self.password_entry.get()

        strength, color, suggestion = check_password_strength(password)

        self.strength_label.config(
            text=f"Password strength: {strength} | {suggestion}",
            fg=color
        )

    def _configure_drag_and_drop(self):
        """Enable Windows file drag-and-drop when tkinterdnd2 is installed."""
        if DND_FILES is None:
            self.drop_hint.config(
                text="Drag-and-drop unavailable. Install tkinterdnd2 to enable it.",
                fg=self.RED
            )
            return

        # Register the main window and workspace so files can be dropped
        # over the application rather than only on a small target.
        for widget in (self.root, self.drop_hint, self.preview,
                       self.result_preview, self.file_label):
            try:
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", self.handle_file_drop)
            except (AttributeError, tk.TclError):
                pass

    def handle_file_drop(self, event):
        """Accept one dropped image or PixelVault encrypted file."""
        try:
            dropped_paths = self.root.tk.splitlist(event.data)
        except (tk.TclError, AttributeError):
            messagebox.showwarning("Invalid drop", "Could not read the dropped file path.")
            return "break"

        if not dropped_paths:
            return "break"

        if len(dropped_paths) > 1:
            messagebox.showwarning(
                "One file at a time",
                "Please drop one file at a time. Batch processing will be added separately."
            )
            return "break"

        path = dropped_paths[0]
        if not os.path.isfile(path):
            messagebox.showwarning("Invalid file", "Please drop an existing file.")
            return "break"

        extension = os.path.splitext(path)[1].lower()
        image_extensions = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}

        if extension == ".pixenc":
            self.mode.set("decrypt")
            self.update_mode()
        elif extension in image_extensions:
            self.mode.set("encrypt")
            self.update_mode()
        else:
            messagebox.showwarning(
                "Unsupported file",
                "Drop a supported image (PNG, JPG, JPEG, BMP, TIF, TIFF) "
                "or a PixelVault .pixenc file."
            )
            return "break"

        self.selected_image = path
        self.file_label.config(text=os.path.basename(path))
        self.update_file_information(path)
        self.show_preview(path)
        self.clear_result_preview()
        self.status.config(text=f"File added by drag-and-drop: {os.path.basename(path)}", fg=self.GREEN)
        return "break"

    def choose_file(self):
        if self.mode.get() == "encrypt":
            path = filedialog.askopenfilename(
                title="Choose an image",
                filetypes=[("Image files", "*.png *.jpg *.jpeg *.bmp *.tif *.tiff"),
                           ("All files", "*.*")]
            )
        else:
            path = filedialog.askopenfilename(
                title="Choose a PixelVault encrypted file",
                filetypes=[("PixelVault files", "*.pixenc"), ("All files", "*.*")]
            )

        if not path:
            return

        self.selected_image = path
        self.file_label.config(text=os.path.basename(path))
        self.update_file_information(path)
        self.show_preview(path)
        self.clear_result_preview()

    def update_file_information(self, path):
        """Display basic file metadata without changing the selected file."""
        try:
            file_size = os.path.getsize(path)
            size_kb = file_size / 1024
            extension = os.path.splitext(path)[1].lower() or "No extension"

            details = [
                f"Type: {extension}    |    Size: {size_kb:,.2f} KB"
            ]

            if not extension == ".pixenc":
                try:
                    with Image.open(path) as image:
                        width, height = image.size
                        details.append(
                            f"Dimensions: {width:,} × {height:,} pixels    |    Format: {image.format or 'Unknown'}"
                        )
                except (OSError, ValueError):
                    details.append("Dimensions: Not available")

            self.file_info_label.config(text="\n".join(details))
        except OSError as error:
            self.file_info_label.config(text=f"File information unavailable: {error}")

    def calculate_selected_file_hash(self):
        if not self.selected_image:
            messagebox.showwarning("No file selected", "Please choose a file first.")
            return

        try:
            digest = calculate_sha256(self.selected_image)
            self.root.clipboard_clear()
            self.root.clipboard_append(digest)
            self.status.config(text="SHA-256 calculated and copied to clipboard.", fg=self.GREEN)
            messagebox.showinfo(
                "SHA-256 fingerprint",
                f"File:\n{os.path.basename(self.selected_image)}\n\n"
                f"SHA-256:\n{digest}\n\n"
                "The hash has been copied to your clipboard. Save it somewhere safe "
                "if you want to verify this file later."
            )
        except OSError as error:
            messagebox.showerror("Hash calculation failed", f"Could not read the file:\n{error}")

    def verify_selected_file_hash(self):
        if not self.selected_image:
            messagebox.showwarning("No file selected", "Please choose a file first.")
            return

        expected = simpledialog.askstring(
            "Verify SHA-256",
            "Paste the original 64-character SHA-256 hash:"
        )
        if expected is None:
            return

        expected = expected.strip().lower()
        if len(expected) != 64:
            messagebox.showwarning(
                "Invalid SHA-256 hash",
                "A SHA-256 hash must contain exactly 64 hexadecimal characters."
            )
            return
        try:
            int(expected, 16)
        except ValueError:
            messagebox.showwarning(
                "Invalid SHA-256 hash",
                "The hash must contain only hexadecimal characters (0-9 and a-f)."
            )
            return

        try:
            actual = calculate_sha256(self.selected_image)
        except OSError as error:
            messagebox.showerror("Verification failed", f"Could not read the file:\n{error}")
            return

        if hmac.compare_digest(actual, expected):
            self.status.config(text="SHA-256 verified: file matches the saved hash.", fg=self.GREEN)
            messagebox.showinfo(
                "Integrity verified",
                "MATCH: The file's SHA-256 hash is identical to the hash you provided.\n\n"
                "No change was detected by this comparison."
            )
        else:
            self.status.config(text="SHA-256 mismatch: file may have changed.", fg=self.RED)
            messagebox.showwarning(
                "Integrity check failed",
                "MISMATCH: The file's SHA-256 hash is different.\n\n"
                "The file may have been modified, damaged, or may not be the same file."
            )

    def show_preview(self, path):
        """Show the selected source image when it is a viewable image file."""
        try:
            if path.lower().endswith(".pixenc"):
                self.preview.config(
                    image="", text="Encrypted file\\n\\nImage preview is protected"
                )
                self.preview_photo = None
                return

            with Image.open(path) as img:
                img = ImageOps.exif_transpose(img)
                img.thumbnail((320, 300))
                display = img.convert("RGB")
                self.preview_photo = ImageTk.PhotoImage(display)

            self.preview.config(image=self.preview_photo, text="")
        except (OSError, ValueError):
            self.preview.config(image="", text="Preview unavailable")
            self.preview_photo = None

    def show_result_preview(self, path):
        """Display the successfully decrypted image in the result panel."""
        try:
            with Image.open(path) as img:
                img = ImageOps.exif_transpose(img)
                img.thumbnail((320, 300))
                display = img.convert("RGB")
                self.result_preview_photo = ImageTk.PhotoImage(display)

            self.result_preview.config(image=self.result_preview_photo, text="")
        except (OSError, ValueError):
            self.result_preview.config(image="", text="Could not load result preview")
            self.result_preview_photo = None

    def clear_result_preview(self):
        """Clear the previous decrypted result when a new file is selected."""
        self.result_preview.config(
            image="", text="Decrypted image will appear here"
        )
        self.result_preview_photo = None

    def load_history(self):
        """Load local processing history. Passwords are never stored."""
        try:
            with open(self.history_file, "r", encoding="utf-8") as history_file:
                records = json.load(history_file)
            return records if isinstance(records, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def save_history(self):
        """Persist history locally; keep the most recent 500 records."""
        self.history_records = self.history_records[-500:]
        temporary_path = self.history_file + ".tmp"
        try:
            with open(temporary_path, "w", encoding="utf-8") as history_file:
                json.dump(self.history_records, history_file, indent=2, ensure_ascii=False)
            os.replace(temporary_path, self.history_file)
        except OSError as error:
            messagebox.showwarning(
                "History could not be saved",
                f"The operation completed, but its history could not be saved:\n{error}"
            )

    def add_history_record(self, operation, source_path, output_path, status):
        """Record operation metadata only; never record passwords or file contents."""
        self.history_records.append({
            "time": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
            "operation": operation.title(),
            "source": os.path.basename(source_path),
            "output": os.path.basename(output_path) if output_path else "-",
            "status": status,
            "output_folder": os.path.dirname(output_path) if output_path else "-"
        })
        self.save_history()

    def show_history(self):
        """Display recent encryption/decryption activity in a separate window."""
        window = tk.Toplevel(self.root)
        window.title("PixelVault | Processing History")
        window.geometry("850x430")
        window.configure(bg=self.BG)
        window.transient(self.root)

        tk.Label(
            window, text="PROCESSING HISTORY", bg=self.BG, fg=self.TEXT,
            font=("Segoe UI", 16, "bold")
        ).pack(anchor="w", padx=18, pady=(16, 4))
        tk.Label(
            window, text="Stored locally. Passwords and image contents are never recorded.",
            bg=self.BG, fg=self.MUTED, font=("Segoe UI", 9)
        ).pack(anchor="w", padx=18, pady=(0, 12))

        table_frame = tk.Frame(window, bg=self.BG)
        table_frame.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        columns = ("time", "operation", "source", "output", "status")
        tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
        headings = {
            "time": ("Date / Time", 155), "operation": ("Operation", 90),
            "source": ("Source File", 180), "output": ("Output File", 180),
            "status": ("Status", 90)
        }
        for column, (heading, width) in headings.items():
            tree.heading(column, text=heading)
            tree.column(column, width=width, minwidth=70, anchor="w")

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        for record in reversed(self.history_records):
            tree.insert("", "end", values=(
                record.get("time", ""), record.get("operation", ""),
                record.get("source", ""), record.get("output", ""),
                record.get("status", "")
            ))

        button_row = tk.Frame(window, bg=self.BG)
        button_row.pack(fill="x", padx=18, pady=(0, 16))

        def clear_history():
            if not self.history_records:
                messagebox.showinfo("History", "There is no history to clear.", parent=window)
                return
            if messagebox.askyesno(
                "Clear history", "Permanently clear all PixelVault processing history?", parent=window
            ):
                self.history_records.clear()
                self.save_history()
                for item in tree.get_children():
                    tree.delete(item)

        tk.Button(
            button_row, text="CLEAR HISTORY", command=clear_history,
            bg=self.PANEL_2, fg=self.TEXT, relief="flat", padx=12, pady=8
        ).pack(side="left")
        tk.Button(
            button_row, text="CLOSE", command=window.destroy,
            bg=self.ACCENT, fg="#081321", relief="flat", padx=18, pady=8
        ).pack(side="right")

    def process_batch(self):
        """Start a batch job with per-file progress and safe cancellation between files."""
        if self.batch_state is not None:
            return

        password = self.password_entry.get()
        if len(password) < MIN_PASSWORD_LENGTH:
            messagebox.showwarning(
                "Password too short",
                "Please use a password with at least 12 characters."
            )
            return

        if self.mode.get() == "encrypt":
            selected = filedialog.askopenfilenames(
                title="Select images to encrypt",
                filetypes=[("Image files", "*.png *.jpg *.jpeg *.bmp *.tif *.tiff"), ("All files", "*.*")]
            )
            operation = "encrypt"
        else:
            selected = filedialog.askopenfilenames(
                title="Select PixelVault files to decrypt",
                filetypes=[("PixelVault files", "*.pixenc"), ("All files", "*.*")]
            )
            operation = "decrypt"

        if not selected:
            return

        image_extensions = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}
        invalid = []
        for file_path in selected:
            extension = os.path.splitext(file_path)[1].lower()
            if (operation == "encrypt" and extension not in image_extensions) or (operation == "decrypt" and extension != ".pixenc"):
                invalid.append(os.path.basename(file_path))
        if invalid:
            messagebox.showwarning(
                "Unsupported files",
                "These files do not match the selected operation:\n\n" + "\n".join(invalid[:10])
            )
            return

        output_dir = filedialog.askdirectory(title="Choose output folder")
        if not output_dir:
            return

        self.batch_state = {
            "files": list(selected), "index": 0, "total": len(selected),
            "operation": operation, "password": password, "output_dir": output_dir,
            "succeeded": [], "failed": [], "cancelled": False
        }
        self.batch_cancel_requested = False
        self.action_button.config(state="disabled")
        self.batch_button.config(state="disabled")
        self.cancel_batch_button.config(state="normal")
        self.batch_progress.config(value=0, maximum=len(selected))
        self.batch_progress_label.config(text=f"Batch progress: 0 / {len(selected)}")
        self.status.config(text="Batch started...", fg=self.ACCENT)
        self.root.after(50, self._process_next_batch_item)

    def cancel_batch(self):
        """Request cancellation after the currently running file finishes."""
        if self.batch_state is not None:
            self.batch_cancel_requested = True
            self.cancel_batch_button.config(state="disabled", text="CANCELLING...")
            self.status.config(
                text="Cancellation requested. The current file will finish first.", fg="#F5BD4F"
            )

    def _process_next_batch_item(self):
        state = self.batch_state
        if state is None:
            return

        if self.batch_cancel_requested or state["index"] >= state["total"]:
            self._finish_batch()
            return

        source_path = state["files"][state["index"]]
        index = state["index"] + 1
        base = os.path.splitext(os.path.basename(source_path))[0]
        output_name = base + (".pixenc" if state["operation"] == "encrypt" else "_decrypted.png")
        output_path = os.path.join(state["output_dir"], output_name)

        if os.path.exists(output_path):
            stem, extension = os.path.splitext(output_name)
            suffix = 1
            while os.path.exists(os.path.join(state["output_dir"], f"{stem}_{suffix}{extension}")):
                suffix += 1
            output_path = os.path.join(state["output_dir"], f"{stem}_{suffix}{extension}")

        self.status.config(
            text=f"Batch {index}/{state['total']}: {os.path.basename(source_path)}", fg=self.ACCENT
        )
        self.batch_progress_label.config(text=f"Batch progress: {index - 1} / {state['total']}")
        self.root.update_idletasks()

        try:
            if state["operation"] == "encrypt":
                encrypt_image(source_path, output_path, state["password"])
            else:
                decrypt_image(source_path, output_path, state["password"])
            state["succeeded"].append(os.path.basename(source_path))
            self.add_history_record(state["operation"], source_path, output_path, "Success")
        except Exception:
            state["failed"].append(os.path.basename(source_path))
            self.add_history_record(state["operation"], source_path, output_path, "Failed")

        state["index"] += 1
        self.batch_progress.config(value=state["index"])
        self.batch_progress_label.config(
            text=f"Batch progress: {state['index']} / {state['total']}"
        )
        # Schedule the next file so Tkinter can process repaint and cancel events.
        self.root.after(50, self._process_next_batch_item)

    def _finish_batch(self):
        state = self.batch_state
        if state is None:
            return

        cancelled = self.batch_cancel_requested and state["index"] < state["total"]
        succeeded = state["succeeded"]
        failed = state["failed"]
        remaining = state["total"] - state["index"]

        self.batch_state = None
        self.batch_cancel_requested = False
        self.action_button.config(state="normal")
        self.batch_button.config(state="normal")
        self.cancel_batch_button.config(state="disabled", text="CANCEL BATCH")

        if cancelled:
            self.status.config(
                text=f"Batch cancelled. {len(succeeded)} succeeded, {len(failed)} failed, {remaining} not processed.",
                fg="#F5BD4F"
            )
        elif failed:
            self.status.config(
                text=f"Batch finished: {len(succeeded)} succeeded, {len(failed)} failed.",
                fg="#F5BD4F" if succeeded else self.RED
            )
        else:
            self.status.config(
                text=f"Batch completed: {len(succeeded)} file(s) processed successfully.", fg=self.GREEN
            )

        summary = (
            f"Operation: {state['operation'].title()}\n"
            f"Successful: {len(succeeded)}\nFailed: {len(failed)}\n"
            f"Not processed: {remaining if cancelled else 0}\n\n"
            f"Output folder:\n{state['output_dir']}"
        )
        if failed:
            summary += "\n\nFailed files:\n" + "\n".join(failed[:15])
        if cancelled:
            summary += "\n\nThe batch was cancelled between files."
        if failed or cancelled:
            messagebox.showwarning("Batch processing finished", summary)
        else:
            messagebox.showinfo("Batch processing complete", summary)

    def process(self):
        path = self.selected_image
        password = self.password_entry.get()

        if not path:
            messagebox.showwarning("No file selected", "Please choose a file first.")
            return
        if len(password) < MIN_PASSWORD_LENGTH:
            messagebox.showwarning(
                "Password too short",
                "Please use a password with at least 12 characters."
            )
            return

        if self.mode.get() == "encrypt":
            default_name = os.path.splitext(os.path.basename(path))[0] + ".pixenc"
            output = filedialog.asksaveasfilename(
                title="Save encrypted image",
                defaultextension=".pixenc",
                initialfile=default_name,
                filetypes=[("PixelVault encrypted file", "*.pixenc")]
            )
        else:
            default_name = os.path.splitext(os.path.basename(path))[0] + "_decrypted.png"
            output = filedialog.asksaveasfilename(
                title="Save decrypted image",
                defaultextension=".png",
                initialfile=default_name,
                filetypes=[("PNG image", "*.png")]
            )

        if not output:
            return
        if os.path.abspath(path) == os.path.abspath(output):
            messagebox.showerror("Invalid output", "Choose a different output file.")
            return

        self.action_button.config(state="disabled")
        self.status.config(text="Processing securely... Please wait.", fg=self.ACCENT)
        self.root.update_idletasks()

        try:
            if self.mode.get() == "encrypt":
                encrypt_image(path, output, password)
                messagebox.showinfo(
                    "Encryption successful",
                    f"Your image has been encrypted.\n\nSaved to:\n{output}"
                )
                self.status.config(text="Encryption completed successfully.", fg=self.GREEN)
                self.add_history_record("encrypt", path, output, "Success")
            else:
                decrypt_image(path, output, password)
                self.show_result_preview(output)
                messagebox.showinfo(
                    "Decryption successful",
                    f"Your image has been restored.\n\nSaved to:\n{output}"
                )
                self.status.config(text="Decryption completed successfully.", fg=self.GREEN)
                self.add_history_record("decrypt", path, output, "Success")
        except Exception as error:
            # Do not expose low-level cryptographic details to the user.
            messagebox.showerror(
                "Operation failed",
                "The operation could not be completed. Check that the password "
                "is correct and the file has not been damaged or modified."
            )
            self.status.config(text="Failed: wrong password or invalid file.", fg=self.RED)
            self.add_history_record(self.mode.get(), path, output, "Failed")
        finally:
            self.action_button.config(state="normal")


def main():
    # Drag-and-drop is optional; the regular file picker remains available without it.
    root = TkinterDnD.Tk() if TkinterDnD is not None else tk.Tk()
    PixelVaultApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
