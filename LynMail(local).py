import os
import re
import json
import hmac
import hashlib
import shutil
import tempfile
import time
import uuid
import unicodedata
import ctypes
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from PIL import Image, ImageTk

# 防像素炸弹
Image.MAX_IMAGE_PIXELS = 100_000_000

from argon2.low_level import hash_secret_raw, Type
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256

try:
    import piexif
    _piexif_available = True
except ImportError:
    _piexif_available = False

try:
    import py7zr
    _py7zr_available = True
except ImportError:
    _py7zr_available = False

# ===================== 加密常量 =====================
SALT_LEN = 16
VERIFY_TAG_LEN = 8
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 256 * 1024
ARGON2_PARALLELISM = 4
ARGON2_HASH_LEN = 32

PROTOCOL_VERSION = b'\x03'
WRONG_PASSWORD_DELAY = 0.5

# ===================== 国际化字典 =====================
LANG = 'zh'  # 默认中文

TRANSLATIONS = {
    'zh': {
        'title': "LynMail",
        'insert_image_btn': "📷 插入图片",
        'add_attach_btn': "📎 添加附件",
        'clear_btn': "🗑️ 清空内容",
        'encrypt_btn': "🔒 加密保存",
        'decrypt_btn': "🔓 解密打开",
        'subject': "主题:",
        'attachments_label': "附件:",
        'remove_attach_btn': "移除选中",
        'status_ready': "开源地址:https://github.com/lynvortex/LynMail",
        'status_image_inserted': "已插入图片 (已清除EXIF): {}",
        'status_attach_added': "已添加附件: {}",
        'status_attach_removed': "已移除附件: {}",
        'status_cleared': "已清空",
        'status_encrypted': "已加密保存: {}",
        'status_decrypted': "已解密: {}",
        'encrypt_success': "文件加密保存成功（Argon2id / AES‑GCM / DEK 封装）！",
        'decrypt_success': "文件解密成功（Argon2id / AES‑GCM）！",
        'warning_empty': "内容为空，无需保存。",
        'warning_no_py7zr': "缺少 py7zr 库，请安装：pip install py7zr",
        'dialog_password_title': "设置加密密码",
        'dialog_password_decrypt': "输入解密密码",
        'dialog_password_label': "密码:",
        'dialog_confirm_label': "确认密码:",
        'dialog_strength': "强度: {}",
        'dialog_warning_pwd': "⚠️ 请勿在微信、邮件等不安全渠道发送密码",
        'dialog_btn_ok': "确定",
        'dialog_btn_cancel': "取消",
        'dialog_confirm_no_match': "两次输入的密码不一致",
        'dialog_compression_title': "7z 压缩级别",
        'dialog_compression_label': "请选择 7z 压缩级别（0=存储 9=最大）",
        'dialog_compression_current': "当前: {}",
        'dialog_image_title': "插入图片",
        'dialog_image_warning': "⚠️ 如果需要传输源文件，请勿压缩",
        'dialog_image_info': "为保证信息安全，已经自动清除Exif信息",
        'dialog_image_preview': "(无法预览)",
        'dialog_image_compress': "压缩图片",
        'dialog_image_original': "保留原图品质",
        'dialog_image_cancel': "取消",
        'error_unsafe_filename': "不安全的文件名",
        'error_image_format': "不支持的图片格式",
        'error_image_size': "图片尺寸过大",
        'error_attach_illegal': "附件文件名非法: {}",
        'error_attach_fail': "添加附件失败，请重试。",
        'error_encrypt': "加密过程中发生错误，请重试。",
        'error_decrypt': "解密过程发生意外错误，请检查文件并重试。",
        'error_decrypt_value': "密码错误或文件已损坏",
        'confirm_clear_title': "确认",
        'confirm_clear_msg': "确定清空所有内容吗？",
        'file_filter_lyn': "Lyn 加密文件",
        'file_filter_all': "所有文件",
        'file_filter_image': "图片文件",
        'file_filter_image_types': "*.png *.jpg *.jpeg *.gif *.bmp",
        'lang_label': "语言 / Language:",
        'lang_zh': "中文",
        'lang_en': "English",
        'lang_ru': "Русский",
    },
    'en': {
        'title': "LynMail",
        'insert_image_btn': "📷 Insert Image",
        'add_attach_btn': "📎 Add Attachment",
        'clear_btn': "🗑️ Clear All",
        'encrypt_btn': "🔒 Encrypt & Save",
        'decrypt_btn': "🔓 Decrypt & Open",
        'subject': "Subject:",
        'attachments_label': "Attachments:",
        'remove_attach_btn': "Remove Selected",
        'status_ready': "Ready",
        'status_image_inserted': "Image inserted (EXIF removed): {}",
        'status_attach_added': "Attachment added: {}",
        'status_attach_removed': "Attachment removed: {}",
        'status_cleared': "All cleared",
        'status_encrypted': "Encrypted & saved: {}",
        'status_decrypted': "Decrypted: {}",
        'encrypt_success': "File encrypted successfully (Argon2id / AES‑GCM / DEK)!",
        'decrypt_success': "File decrypted successfully (Argon2id / AES‑GCM)!",
        'warning_empty': "Content is empty, nothing to save.",
        'warning_no_py7zr': "py7zr library missing. Install: pip install py7zr",
        'dialog_password_title': "Set Encryption Password",
        'dialog_password_decrypt': "Enter Decryption Password",
        'dialog_password_label': "Password:",
        'dialog_confirm_label': "Confirm Password:",
        'dialog_strength': "Strength: {}",
        'dialog_warning_pwd': "⚠️ Do not send password via insecure channels (WeChat, email, etc.)",
        'dialog_btn_ok': "OK",
        'dialog_btn_cancel': "Cancel",
        'dialog_confirm_no_match': "Passwords do not match",
        'dialog_compression_title': "7z Compression Level",
        'dialog_compression_label': "Select 7z compression level (0=Store 9=Max)",
        'dialog_compression_current': "Current: {}",
        'dialog_image_title': "Insert Image",
        'dialog_image_warning': "⚠️ If you need the original file, do not compress",
        'dialog_image_info': "Exif data has been removed for security",
        'dialog_image_preview': "(No preview)",
        'dialog_image_compress': "Compress",
        'dialog_image_original': "Keep Original",
        'dialog_image_cancel': "Cancel",
        'error_unsafe_filename': "Unsafe filename",
        'error_image_format': "Unsupported image format",
        'error_image_size': "Image size too large",
        'error_attach_illegal': "Illegal attachment filename: {}",
        'error_attach_fail': "Failed to add attachment, please retry.",
        'error_encrypt': "Encryption error, please retry.",
        'error_decrypt': "Decryption error, please check the file and retry.",
        'error_decrypt_value': "Incorrect password or file corrupted",
        'confirm_clear_title': "Confirm",
        'confirm_clear_msg': "Clear all content?",
        'file_filter_lyn': "Lyn Encrypted File",
        'file_filter_all': "All Files",
        'file_filter_image': "Image Files",
        'file_filter_image_types': "*.png *.jpg *.jpeg *.gif *.bmp",
        'lang_label': "Language:",
        'lang_zh': "Chinese",
        'lang_en': "English",
        'lang_ru': "Russian",
    },
    'ru': {
        'title': "LynMail",
        'insert_image_btn': "📷 Вставить изображение",
        'add_attach_btn': "📎 Добавить вложение",
        'clear_btn': "🗑️ Очистить всё",
        'encrypt_btn': "🔒 Зашифровать и сохранить",
        'decrypt_btn': "🔓 Расшифровать и открыть",
        'subject': "Тема:",
        'attachments_label': "Вложения:",
        'remove_attach_btn': "Удалить выбранное",
        'status_ready': "Готов",
        'status_image_inserted': "Изображение вставлено (EXIF удалён): {}",
        'status_attach_added': "Вложение добавлено: {}",
        'status_attach_removed': "Вложение удалено: {}",
        'status_cleared': "Всё очищено",
        'status_encrypted': "Зашифровано и сохранено: {}",
        'status_decrypted': "Расшифровано: {}",
        'encrypt_success': "Файл успешно зашифрован (Argon2id / AES‑GCM / DEK)!",
        'decrypt_success': "Файл успешно расшифрован (Argon2id / AES‑GCM)!",
        'warning_empty': "Нет содержимого для сохранения.",
        'warning_no_py7zr': "Библиотека py7zr отсутствует. Установите: pip install py7zr",
        'dialog_password_title': "Установить пароль шифрования",
        'dialog_password_decrypt': "Введите пароль для расшифровки",
        'dialog_password_label': "Пароль:",
        'dialog_confirm_label': "Подтвердите пароль:",
        'dialog_strength': "Надёжность: {}",
        'dialog_warning_pwd': "⚠️ Не отправляйте пароль по небезопасным каналам (WeChat, email и т.д.)",
        'dialog_btn_ok': "ОК",
        'dialog_btn_cancel': "Отмена",
        'dialog_confirm_no_match': "Пароли не совпадают",
        'dialog_compression_title': "Уровень сжатия 7z",
        'dialog_compression_label': "Выберите уровень сжатия (0=Без сжатия 9=Макс.)",
        'dialog_compression_current': "Текущий: {}",
        'dialog_image_title': "Вставить изображение",
        'dialog_image_warning': "⚠️ Если нужен оригинал, не сжимайте",
        'dialog_image_info': "Exif-данные удалены для безопасности",
        'dialog_image_preview': "(Нет предпросмотра)",
        'dialog_image_compress': "Сжать",
        'dialog_image_original': "Оставить оригинал",
        'dialog_image_cancel': "Отмена",
        'error_unsafe_filename': "Недопустимое имя файла",
        'error_image_format': "Неподдерживаемый формат изображения",
        'error_image_size': "Слишком большой размер изображения",
        'error_attach_illegal': "Недопустимое имя вложения: {}",
        'error_attach_fail': "Не удалось добавить вложение, попробуйте снова.",
        'error_encrypt': "Ошибка шифрования, попробуйте снова.",
        'error_decrypt': "Ошибка расшифровки, проверьте файл и попробуйте снова.",
        'error_decrypt_value': "Неверный пароль или файл повреждён",
        'confirm_clear_title': "Подтверждение",
        'confirm_clear_msg': "Очистить всё содержимое?",
        'file_filter_lyn': "Зашифрованный файл Lyn",
        'file_filter_all': "Все файлы",
        'file_filter_image': "Изображения",
        'file_filter_image_types': "*.png *.jpg *.jpeg *.gif *.bmp",
        'lang_label': "Язык:",
        'lang_zh': "Китайский",
        'lang_en': "Английский",
        'lang_ru': "Русский",
    }
}

def t(key, *args):
    """获取当前语言的翻译字符串"""
    text = TRANSLATIONS[LANG].get(key, key)
    if args:
        return text.format(*args)
    return text

# ===================== 密钥派生与分层 =====================
def derive_master_key(password_bytes: bytes, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password_bytes,
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=Type.ID
    )

def derive_keys(master: bytes) -> tuple:
    enc_key = HKDF(master, KEY_LEN, salt=b"lyn-enc-key", context=b"enc",
                   num_keys=1, hashmod=SHA256)
    verify_key = HKDF(master, KEY_LEN, salt=b"lyn-verify-key", context=b"verify",
                      num_keys=1, hashmod=SHA256)
    return enc_key, verify_key

def _create_verify_tag(verify_key: bytes) -> bytes:
    return hmac.new(verify_key, b'lyn-verify', hashlib.sha256).digest()[:VERIFY_TAG_LEN]

def encrypt_dek(dek: bytes, enc_key: bytes) -> bytes:
    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(enc_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(dek)
    return nonce + tag + ciphertext

def decrypt_dek(packet: bytes, enc_key: bytes) -> bytes:
    nonce = packet[:NONCE_LEN]
    tag = packet[NONCE_LEN:NONCE_LEN + TAG_LEN]
    ciphertext = packet[NONCE_LEN + TAG_LEN:]
    cipher = AES.new(enc_key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError(t('error_decrypt_value'))

def aes_gcm_encrypt_payload(data: bytes, key: bytes) -> bytes:
    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return nonce + tag + ciphertext

def aes_gcm_decrypt_payload(packet: bytes, key: bytes) -> bytes:
    nonce = packet[:NONCE_LEN]
    tag = packet[NONCE_LEN:NONCE_LEN + TAG_LEN]
    ciphertext = packet[NONCE_LEN + TAG_LEN:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError(t('error_decrypt_value'))

# ===================== 文件读写 =====================
def save_lyn(filename: str, salt: bytes, verify_tag: bytes,
             encrypted_dek_packet: bytes, encrypted_data_packet: bytes):
    with open(filename, 'wb') as f:
        f.write(PROTOCOL_VERSION)
        f.write(salt)
        f.write(verify_tag)
        f.write(encrypted_dek_packet)
        f.write(encrypted_data_packet)

def load_lyn(filename: str):
    with open(filename, 'rb') as f:
        ver = f.read(1)
        if ver != PROTOCOL_VERSION:
            raise ValueError("不支持的 .lyn 文件版本，请使用新版程序重新加密")
        salt = f.read(SALT_LEN)
        verify_tag = f.read(VERIFY_TAG_LEN)
        encrypted_dek_packet = f.read(NONCE_LEN + TAG_LEN + KEY_LEN)
        encrypted_data_packet = f.read()
    return salt, verify_tag, encrypted_dek_packet, encrypted_data_packet

# ===================== 文件/路径安全检查 =====================
_FORBIDDEN_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')
_MAX_FILENAME_LEN = 200

def _contains_dangerous_unicode(name: str) -> bool:
    for ch in name:
        cat = unicodedata.category(ch)
        if cat in ('Cc', 'Cf', 'Co', 'Cn') and ch not in ('\n', '\r', '\t'):
            return True
    return False

def _is_safe_filename(fname: str) -> bool:
    fname = os.path.basename(fname)
    if not fname or fname.startswith('.'):
        return False
    if os.path.isabs(fname):
        return False
    if _FORBIDDEN_CHARS.search(fname) or _contains_dangerous_unicode(fname):
        return False
    if len(fname) > _MAX_FILENAME_LEN:
        return False
    return True

def _is_safe_member_name(member: str) -> bool:
    if not member or member.startswith('/') or os.path.isabs(member):
        return False
    if re.match(r'^[a-zA-Z]:|^\\\\\?\\', member):
        return False
    parts = member.replace('\\', '/').split('/')
    for part in parts:
        if part == '..' or part.startswith('.'):
            return False
        if _FORBIDDEN_CHARS.search(part) or _contains_dangerous_unicode(part):
            return False
    return True

def _is_plain_name(name: str) -> bool:
    if not name or name in ('.', '..'):
        return False
    if os.sep in name or '/' in name or '\\' in name:
        return False
    return _is_safe_filename(name)

def _safe_copy(src: str, dst: str):
    dst_name = os.path.basename(dst)
    if not _is_safe_filename(dst_name):
        raise ValueError(t('error_unsafe_filename'))
    shutil.copy2(src, dst)

# ===================== 图片格式验证 =====================
_IMAGE_MAGIC = {
    b'\xff\xd8\xff': '.jpg',
    b'\x89PNG\r\n\x1a\n': '.png',
    b'GIF87a': '.gif',
    b'GIF89a': '.gif',
    b'BM': '.bmp',
}
_ALLOWED_EXT = {'.jpg', '.jpeg', '.png', '.gif', '.bmp'}

def _validate_image_format(filepath: str) -> bool:
    ext = os.path.splitext(filepath)[1].lower()
    if ext not in _ALLOWED_EXT:
        return False
    try:
        with open(filepath, 'rb') as f:
            head = f.read(16)
        for magic, m_ext in _IMAGE_MAGIC.items():
            if head.startswith(magic):
                return ext in (m_ext, '.jpeg') if m_ext == '.jpg' else ext == m_ext
    except Exception:
        return False
    return False

# ===================== 临时文件权限与安全擦除 =====================
def _set_secure_perms(path: str):
    if os.path.isdir(path):
        os.chmod(path, 0o700)
    else:
        os.chmod(path, 0o600)

def _secure_delete_file(filepath: str):
    try:
        size = os.path.getsize(filepath)
        if size > 0:
            with open(filepath, 'r+b') as f:
                f.seek(0)
                f.write(os.urandom(size))
                f.flush()
                os.fsync(f.fileno())
                f.seek(0)
                f.write(b'\x00' * size)
                f.flush()
                os.fsync(f.fileno())
    except (IOError, PermissionError):
        pass
    finally:
        try:
            os.remove(filepath)
        except OSError:
            pass

def _verify_extracted_safety(extract_dir: str):
    real_extract = os.path.realpath(extract_dir)
    for root, dirs, files in os.walk(extract_dir):
        for name in dirs + files:
            full = os.path.join(root, name)
            if os.path.islink(full):
                raise ValueError("解压目录包含符号链接")
            real_full = os.path.realpath(full)
            if not real_full.startswith(real_extract + os.sep) and real_full != real_extract:
                raise ValueError("解压文件路径穿越")

# ===================== 密码强度评估 =====================
def password_strength(password: str) -> tuple:
    if not password:
        return "无", "#cccccc"
    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)
    variety = sum([has_lower, has_upper, has_digit, has_special])

    if length < 6:
        return "弱", "#e74c3c"
    elif length >= 12 and variety >= 3:
        return "强", "#2ecc71"
    elif length >= 8 and variety >= 2:
        return "中", "#f1c40f"
    else:
        return "弱", "#e74c3c"

# ===================== UI 对话框 =====================
class PasswordDialog(tk.Toplevel):
    def __init__(self, parent, title_key, confirm=False):
        super().__init__(parent)
        self.parent = parent
        self.title(t(title_key))
        self.confirm = confirm
        self.result = None

        self.geometry("350x220")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        tk.Label(self, text=t('dialog_password_label'), font=("Arial", 10)).pack(pady=(15, 0))
        self.pwd_entry = tk.Entry(self, show="*", width=30)
        self.pwd_entry.pack(pady=5)
        self.pwd_entry.bind("<KeyRelease>", self.update_strength)
        self.pwd_entry.focus()

        self.strength_label = tk.Label(self, text=t('dialog_strength', '无'), font=("Arial", 9))
        self.strength_label.pack()
        self.strength_bar = ttk.Progressbar(self, length=200, mode='determinate')
        self.strength_bar.pack(pady=2)

        tk.Label(self, text=t('dialog_warning_pwd'),
                 fg="#e67e22", font=("Arial", 9)).pack(pady=5)

        if confirm:
            tk.Label(self, text=t('dialog_confirm_label'), font=("Arial", 10)).pack(pady=(5, 0))
            self.confirm_entry = tk.Entry(self, show="*", width=30)
            self.confirm_entry.pack(pady=5)

        btn_frame = tk.Frame(self)
        btn_frame.pack(pady=15)
        tk.Button(btn_frame, text=t('dialog_btn_ok'), width=10, command=self.ok).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text=t('dialog_btn_cancel'), width=10, command=self.cancel).pack(side=tk.LEFT, padx=5)

    def update_strength(self, event=None):
        pwd = self.pwd_entry.get()
        strength, color = password_strength(pwd)
        self.strength_label.config(text=t('dialog_strength', strength), fg=color)
        if strength == "强":
            self.strength_bar['value'] = 100
        elif strength == "中":
            self.strength_bar['value'] = 60
        elif strength == "弱":
            self.strength_bar['value'] = 20
        else:
            self.strength_bar['value'] = 0

    def ok(self):
        pwd_str = self.pwd_entry.get()
        if not pwd_str:
            messagebox.showwarning(t('dialog_btn_cancel'), t('warning_empty'))
            return
        if self.confirm:
            if pwd_str != self.confirm_entry.get():
                messagebox.showwarning(t('dialog_btn_cancel'), t('dialog_confirm_no_match'))
                return

        self.result = bytearray(pwd_str, 'utf-8')
        try:
            ctypes.memset(id(pwd_str) + sys.getsizeof(pwd_str) - len(pwd_str),
                          0, len(pwd_str))
        except Exception:
            pass
        self.destroy()

    def cancel(self):
        self.destroy()

class ImageInsertDialog(tk.Toplevel):
    def __init__(self, parent, image_path):
        super().__init__(parent)
        self.parent = parent
        self.title(t('dialog_image_title'))
        self.result = None

        self.geometry("450x250")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        tk.Label(self, text=t('dialog_image_warning'),
                 fg="red", font=("Arial", 10, "bold")).pack(pady=(15, 10))
        tk.Label(self, text=t('dialog_image_info'),
                 fg="red", font=("Arial", 10)).pack(pady=(0, 15))

        try:
            img = Image.open(image_path)
            img.thumbnail((150, 150))
            photo = ImageTk.PhotoImage(img)
            img_label = tk.Label(self, image=photo)
            img_label.image = photo
            img_label.pack(pady=5)
        except Exception:
            tk.Label(self, text=t('dialog_image_preview')).pack(pady=5)

        btn_frame = tk.Frame(self)
        btn_frame.pack(pady=20)
        tk.Button(btn_frame, text=t('dialog_image_compress'), width=12,
                  command=lambda: self.choose('compress')).pack(side=tk.LEFT, padx=10)
        tk.Button(btn_frame, text=t('dialog_image_original'), width=14,
                  command=lambda: self.choose('original')).pack(side=tk.LEFT, padx=10)
        tk.Button(btn_frame, text=t('dialog_image_cancel'), width=8,
                  command=self.cancel).pack(side=tk.LEFT, padx=10)

    def choose(self, option):
        self.result = option
        self.destroy()

    def cancel(self):
        self.destroy()

class CompressionDialog(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        self.title(t('dialog_compression_title'))
        self.result = 5

        self.geometry("300x150")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        tk.Label(self, text=t('dialog_compression_label'),
                 font=("Arial", 10)).pack(pady=(15, 10))

        self.scale = tk.Scale(self, from_=0, to=9, orient=tk.HORIZONTAL,
                              length=200, tickinterval=1, command=self.update_label)
        self.scale.set(5)
        self.scale.pack()

        self.level_label = tk.Label(self, text=t('dialog_compression_current', 5), font=("Arial", 9))
        self.level_label.pack(pady=5)

        btn_frame = tk.Frame(self)
        btn_frame.pack(pady=10)
        tk.Button(btn_frame, text=t('dialog_btn_ok'), width=10, command=self.ok).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text=t('dialog_btn_cancel'), width=10, command=self.cancel).pack(side=tk.LEFT, padx=5)

    def update_label(self, value):
        self.level_label.config(text=t('dialog_compression_current', value))

    def ok(self):
        self.result = int(self.scale.get())
        self.destroy()

    def cancel(self):
        self.result = None
        self.destroy()

# ===================== 主程序 =====================
class LynEditor:
    def __init__(self, root):
        self.root = root
        self.root.title(t('title'))
        self.root.geometry("900x700")
        self.root.configure(bg='#f0f0f0')

        # 设置程序图标
        icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.ico")
        if os.path.exists(icon_path):
            try:
                self.root.iconbitmap(icon_path)
            except Exception:
                pass

        self.images = []
        self.image_tmp_paths = {}
        self.attachments = {}
        self.attachments_list = []

        self.master_tmp = tempfile.TemporaryDirectory()
        self.work_dir = os.path.join(self.master_tmp.name, "work")
        os.makedirs(self.work_dir, exist_ok=True)
        self._clean_work_dir()

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_exit)
        self.current_file = None

    def switch_lang(self, lang_code):
        global LANG
        if lang_code not in TRANSLATIONS:
            return
        LANG = lang_code
        self._rebuild_ui()

    def _rebuild_ui(self):
        for widget in self.root.winfo_children():
            widget.destroy()
        self._build_ui()
        self.status.config(text=t('status_ready'))

    def _clean_work_dir(self):
        if os.path.exists(self.work_dir):
            for dirpath, dirnames, filenames in os.walk(self.work_dir, topdown=False):
                for fname in filenames:
                    _secure_delete_file(os.path.join(dirpath, fname))
                for dname in dirnames:
                    try:
                        os.rmdir(os.path.join(dirpath, dname))
                    except OSError:
                        pass
            try:
                os.rmdir(self.work_dir)
            except OSError:
                pass
        os.makedirs(self.work_dir)
        _set_secure_perms(self.work_dir)

    def _uuid_file(self, prefix="file", ext=""):
        name = f"{prefix}_{uuid.uuid4().hex}{ext}"
        path = os.path.join(self.work_dir, name)
        open(path, 'a').close()
        _set_secure_perms(path)
        return path

    def _on_exit(self):
        self._clean_work_dir()
        try:
            self.master_tmp.cleanup()
        except Exception:
            pass
        self.root.destroy()

    def _build_ui(self):
        top_frame = tk.Frame(self.root, bg='#f0f0f0')
        top_frame.pack(fill=tk.X, padx=10, pady=(10, 5))

        toolbar = tk.Frame(top_frame, bg='#f0f0f0')
        toolbar.pack(fill=tk.X, pady=(0, 10))

        # 左侧按钮
        self.btn_insert = tk.Button(toolbar, text=t('insert_image_btn'), command=self.insert_image,
                                    bg='#ffffff', padx=10, pady=3)
        self.btn_insert.pack(side=tk.LEFT, padx=5)

        self.btn_attach = tk.Button(toolbar, text=t('add_attach_btn'), command=self.insert_attachment,
                                    bg='#ffffff', padx=10, pady=3)
        self.btn_attach.pack(side=tk.LEFT, padx=5)

        self.btn_clear = tk.Button(toolbar, text=t('clear_btn'), command=self.clear_all,
                                   bg='#ffffff', padx=10, pady=3)
        self.btn_clear.pack(side=tk.LEFT, padx=5)

        # 语言下拉框 (放在左侧，避免遮挡右侧操作按钮)
        lang_frame = tk.Frame(toolbar, bg='#f0f0f0')
        lang_frame.pack(side=tk.LEFT, padx=15)
        tk.Label(lang_frame, text=t('lang_label'), bg='#f0f0f0',
                 font=("Arial", 9)).pack(side=tk.LEFT)
        self.lang_var = tk.StringVar(value=LANG)
        lang_menu = ttk.OptionMenu(lang_frame, self.lang_var, LANG,
                                   'zh', 'en', 'ru',
                                   command=self.switch_lang)
        lang_menu.config(width=4)
        lang_menu.pack(side=tk.LEFT, padx=2)

        # 右侧操作按钮（加密/解密）
        action_frame = tk.Frame(toolbar, bg='#f0f0f0')
        action_frame.pack(side=tk.RIGHT, padx=5)

        self.btn_encrypt = tk.Button(action_frame, text=t('encrypt_btn'), command=self.encrypt_save,
                                     bg='#2c3e50', fg='white', padx=15, pady=3,
                                     font=("Arial", 10, "bold"))
        self.btn_encrypt.pack(side=tk.LEFT, padx=5)

        self.btn_decrypt = tk.Button(action_frame, text=t('decrypt_btn'), command=self.decrypt_open,
                                     bg='#16a085', fg='white', padx=15, pady=3,
                                     font=("Arial", 10, "bold"))
        self.btn_decrypt.pack(side=tk.LEFT, padx=5)

        # 主题输入
        subject_frame = tk.Frame(top_frame, bg='#ffffff', bd=1, relief=tk.SOLID)
        subject_frame.pack(fill=tk.X, pady=(5, 5))
        tk.Label(subject_frame, text=t('subject'), bg='#ffffff',
                 font=("Arial", 9, "bold")).pack(side=tk.LEFT, padx=10, pady=8)
        self.subject_var = tk.StringVar()
        tk.Entry(subject_frame, textvariable=self.subject_var, bg='#ffffff', bd=0,
                 font=("Arial", 10)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)

        # 文本编辑区
        text_frame = tk.Frame(self.root, bg='#ffffff', bd=1, relief=tk.SUNKEN)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 5))

        self.text_area = tk.Text(text_frame, wrap=tk.WORD, undo=True,
                                 font=("Arial", 11), padx=15, pady=15,
                                 bd=0, highlightthickness=0)
        scroll_y = tk.Scrollbar(text_frame, command=self.text_area.yview)
        self.text_area.configure(yscrollcommand=scroll_y.set)
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        self.text_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # 附件列表
        attach_frame = tk.Frame(self.root, bg='#f0f0f0')
        attach_frame.pack(fill=tk.X, padx=10, pady=(0, 5))
        tk.Label(attach_frame, text=t('attachments_label'), bg='#f0f0f0',
                 font=("Arial", 9, "bold")).pack(side=tk.LEFT, padx=(5, 0))
        self.attach_listbox = tk.Listbox(attach_frame, height=3, width=60)
        self.attach_listbox.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        del_btn = tk.Button(attach_frame, text=t('remove_attach_btn'), command=self.remove_attachment,
                            bg='#ffffff', padx=5)
        del_btn.pack(side=tk.RIGHT, padx=5)

        self.status = tk.Label(self.root, text=t('status_ready'), bd=1, relief=tk.SUNKEN,
                               anchor=tk.W, bg='#e0e0e0', font=("Arial", 9))
        self.status.pack(side=tk.BOTTOM, fill=tk.X)

    # ---------- 图片处理 ----------
    def _check_image_size(self, img: Image.Image):
        w, h = img.size
        if w * h > 16000 * 16000:
            raise ValueError(t('error_image_size'))

    def _process_image(self, source_path, compress):
        if not _validate_image_format(source_path):
            raise ValueError(t('error_image_format'))
        img = Image.open(source_path)
        self._check_image_size(img)

        out_path = self._uuid_file("img", ".png")
        if compress:
            img.thumbnail((800, 800))
            if img.mode in ('RGBA', 'LA', 'P'):
                img = img.convert('RGB')
            out_path = self._uuid_file("img", ".jpg")
            img.save(out_path, 'JPEG', quality=85)
            return out_path

        ext = os.path.splitext(source_path)[1].lower()
        if ext in ('.jpg', '.jpeg') and _piexif_available:
            try:
                exif_data = piexif.load(img.info.get('exif', b''))
                exif_data = {'0th': {}, 'Exif': {}, 'GPS': {}, '1st': {}, 'thumbnail': None}
                exif_bytes = piexif.dump(exif_data)
                out_path = self._uuid_file("img", ext)
                img.save(out_path, format='JPEG', exif=exif_bytes)
                return out_path
            except Exception:
                pass

        if ext in ('.png', '.gif', '.bmp'):
            out_path = self._uuid_file("img", ext)
            img.save(out_path, format=img.format)
            return out_path

        out_path = self._uuid_file("img", ".png")
        img.save(out_path, 'PNG')
        return out_path

    def insert_image(self):
        file_path = filedialog.askopenfilename(
            title=t('dialog_image_title'),
            filetypes=[(t('file_filter_image'), t('file_filter_image_types')), (t('file_filter_all'), "*.*")]
        )
        if not file_path:
            return
        if not _is_safe_filename(os.path.basename(file_path)):
            messagebox.showerror(t('error_unsafe_filename'), t('error_unsafe_filename'))
            return

        dialog = ImageInsertDialog(self.root, file_path)
        self.root.wait_window(dialog)
        choice = dialog.result
        if choice is None:
            return

        try:
            tmp_path = self._process_image(file_path, choice == 'compress')
            img = Image.open(tmp_path)
            self._check_image_size(img)
            img.thumbnail((400, 400))
            photo = ImageTk.PhotoImage(img)

            img_id = f"img_{len(self.images)}"
            self.images.append(photo)
            self.image_tmp_paths[img_id] = tmp_path

            self.text_area.image_create(tk.INSERT, image=photo)
            self.text_area.insert(tk.INSERT, "\n")
            self.status.config(text=t('status_image_inserted', os.path.basename(file_path)))
        except Exception as e:
            print(f"[ERROR] 插入图片失败: {e}", file=sys.stderr)
            messagebox.showerror(t('error_attach_fail'), t('error_attach_fail'))

    # ---------- 附件功能 ----------
    def insert_attachment(self):
        file_path = filedialog.askopenfilename(title=t('add_attach_btn'))
        if not file_path:
            return
        fname = os.path.basename(file_path)
        if not _is_safe_filename(fname):
            messagebox.showerror(t('error_unsafe_filename'), t('error_attach_illegal', fname))
            return
        try:
            dst = self._uuid_file("att")
            shutil.copy2(file_path, dst)
            _set_secure_perms(dst)
            if fname in self.attachments:
                old = self.attachments[fname]
                if os.path.exists(old):
                    _secure_delete_file(old)
            else:
                self.attachments_list.append(fname)
                self.attach_listbox.insert(tk.END, fname)
            self.attachments[fname] = dst
            self.status.config(text=t('status_attach_added', fname))
        except Exception as e:
            print(f"[ERROR] 添加附件失败: {e}", file=sys.stderr)
            messagebox.showerror(t('error_attach_fail'), t('error_attach_fail'))

    def remove_attachment(self):
        selection = self.attach_listbox.curselection()
        if not selection:
            return
        index = selection[0]
        fname = self.attach_listbox.get(index)
        self.attach_listbox.delete(index)
        self.attachments_list.remove(fname)
        tmp_path = self.attachments.pop(fname, None)
        if tmp_path and os.path.exists(tmp_path):
            _secure_delete_file(tmp_path)
        self.status.config(text=t('status_attach_removed', fname))

    def clear_all(self):
        if messagebox.askyesno(t('confirm_clear_title'), t('confirm_clear_msg')):
            self.text_area.delete(1.0, tk.END)
            self.images.clear()
            for p in self.image_tmp_paths.values():
                if os.path.exists(p):
                    _secure_delete_file(p)
            self.image_tmp_paths.clear()
            for p in self.attachments.values():
                if os.path.exists(p):
                    _secure_delete_file(p)
            self.attachments.clear()
            self.attachments_list.clear()
            self.attach_listbox.delete(0, tk.END)
            self.subject_var.set("")
            self.current_file = None
            self._clean_work_dir()
            self.status.config(text=t('status_cleared'))

    # ---------- 内容收集 ----------
    def _collect_content(self):
        text_content = self.text_area.get(1.0, tk.END)
        data = {
            "subject": self.subject_var.get(),
            "text": text_content,
            "images": [],
            "attachments": self.attachments_list[:]
        }
        image_files = {}
        for img_id, tmp_path in self.image_tmp_paths.items():
            if os.path.exists(tmp_path):
                new_name = os.path.basename(tmp_path)
                data["images"].append(new_name)
                image_files[new_name] = tmp_path

        attach_files = {}
        for fname in self.attachments_list:
            tmp_path = self.attachments.get(fname)
            if tmp_path and os.path.exists(tmp_path):
                if not _is_safe_filename(fname):
                    raise ValueError(t('error_attach_illegal', fname))
                attach_files[fname] = tmp_path
        return data, image_files, attach_files

    # ---------- 加密保存 ----------
    def encrypt_save(self):
        if not self.text_area.get(1.0, tk.END).strip() and not self.image_tmp_paths and not self.attachments:
            messagebox.showwarning(t('warning_empty'), t('warning_empty'))
            return
        if not _py7zr_available:
            messagebox.showerror(t('error_attach_fail'), t('warning_no_py7zr'))
            return

        pwd_dialog = PasswordDialog(self.root, 'dialog_password_title', confirm=True)
        self.root.wait_window(pwd_dialog)
        password = pwd_dialog.result
        if not password:
            return

        comp_dialog = CompressionDialog(self.root)
        self.root.wait_window(comp_dialog)
        compression_level = comp_dialog.result
        if compression_level is None:
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".lyn",
            filetypes=[(t('file_filter_lyn'), "*.lyn"), (t('file_filter_all'), "*.*")]
        )
        if not file_path:
            return

        try:
            self._clean_work_dir()
            content_data, image_files, attach_files = self._collect_content()

            pack_dir = os.path.join(self.work_dir, "pack")
            os.makedirs(pack_dir, exist_ok=True)
            _set_secure_perms(pack_dir)

            json_path = os.path.join(pack_dir, "content.json")
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(content_data, f, ensure_ascii=False)
            _set_secure_perms(json_path)

            img_dir = os.path.join(pack_dir, "images")
            os.makedirs(img_dir, exist_ok=True)
            _set_secure_perms(img_dir)
            for new_name, src in image_files.items():
                _safe_copy(src, os.path.join(img_dir, new_name))

            if attach_files:
                attach_dir = os.path.join(pack_dir, "attachments")
                os.makedirs(attach_dir, exist_ok=True)
                _set_secure_perms(attach_dir)
                for fname, src in attach_files.items():
                    _safe_copy(src, os.path.join(attach_dir, fname))

            archive_path = os.path.join(self.work_dir, "data.7z")
            if compression_level == 0:
                filters = [{'id': py7zr.FILTER_COPY}]
            else:
                filters = [{'id': py7zr.FILTER_LZMA2, 'preset': compression_level}]
            with py7zr.SevenZipFile(archive_path, 'w', filters=filters) as archive:
                archive.writeall(pack_dir, arcname='.')

            with open(archive_path, 'rb') as f:
                archive_data = f.read()

            salt = get_random_bytes(SALT_LEN)
            pwd_bytes = bytes(password)
            try:
                master = derive_master_key(pwd_bytes, salt)
            finally:
                if isinstance(password, bytearray):
                    for i in range(len(password)):
                        password[i] = 0

            enc_key, verify_key = derive_keys(master)
            verify_tag = _create_verify_tag(verify_key)
            dek = get_random_bytes(KEY_LEN)
            encrypted_dek_packet = encrypt_dek(dek, enc_key)
            encrypted_data_packet = aes_gcm_encrypt_payload(archive_data, dek)

            save_lyn(file_path, salt, verify_tag, encrypted_dek_packet, encrypted_data_packet)

            self.current_file = file_path
            self.status.config(text=t('status_encrypted', os.path.basename(file_path)))
            messagebox.showinfo(t('encrypt_btn'), t('encrypt_success'))
        except Exception as e:
            print(f"[ERROR] 加密保存失败: {e}", file=sys.stderr)
            messagebox.showerror(t('encrypt_btn'), t('error_encrypt'))
        finally:
            self._clean_work_dir()

    # ---------- 解密打开 ----------
    def decrypt_open(self):
        if not _py7zr_available:
            messagebox.showerror(t('error_attach_fail'), t('warning_no_py7zr'))
            return

        file_path = filedialog.askopenfilename(
            title=t('decrypt_btn'),
            filetypes=[(t('file_filter_lyn'), "*.lyn"), (t('file_filter_all'), "*.*")]
        )
        if not file_path:
            return

        pwd_dialog = PasswordDialog(self.root, 'dialog_password_decrypt')
        self.root.wait_window(pwd_dialog)
        password = pwd_dialog.result
        if not password:
            return

        try:
            self._clean_work_dir()

            salt, verify_tag, encrypted_dek_packet, encrypted_data_packet = load_lyn(file_path)

            pwd_bytes = bytes(password)
            try:
                master = derive_master_key(pwd_bytes, salt)
            finally:
                if isinstance(password, bytearray):
                    for i in range(len(password)):
                        password[i] = 0

            enc_key, verify_key = derive_keys(master)

            if not hmac.compare_digest(_create_verify_tag(verify_key), verify_tag):
                raise ValueError(t('error_decrypt_value'))

            dek = decrypt_dek(encrypted_dek_packet, enc_key)
            archive_data = aes_gcm_decrypt_payload(encrypted_data_packet, dek)

            archive_path = os.path.join(self.work_dir, "data.7z")
            with open(archive_path, 'wb') as f:
                f.write(archive_data)
            _set_secure_perms(archive_path)

            MAX_FILES = 200
            MAX_TOTAL_SIZE = 200 * 1024 * 1024
            MAX_SINGLE_SIZE = 50 * 1024 * 1024

            extract_dir = os.path.join(self.work_dir, "extract")
            os.makedirs(extract_dir, exist_ok=True)
            _set_secure_perms(extract_dir)

            with py7zr.SevenZipFile(archive_path, 'r') as archive:
                total_size = 0
                file_count = 0
                for item in archive.list():
                    file_count += 1
                    if file_count > MAX_FILES:
                        raise ValueError("压缩包内文件数量超过限制")
                    member_name = item['filename'] if isinstance(item, dict) else item.filename
                    member_size = item['uncompressed'] if isinstance(item, dict) else item.uncompressed
                    if not _is_safe_member_name(member_name):
                        raise ValueError("压缩包内包含不安全路径")
                    if member_size > MAX_SINGLE_SIZE:
                        raise ValueError("压缩包内文件过大")
                    total_size += member_size
                if total_size > MAX_TOTAL_SIZE:
                    raise ValueError("压缩包解压后总大小超过限制")
                archive.extractall(extract_dir)

            _verify_extracted_safety(extract_dir)

            json_path = os.path.join(extract_dir, "content.json")
            with open(json_path, 'r', encoding='utf-8') as f:
                content_data = json.load(f)

            # 清空界面
            self.text_area.delete(1.0, tk.END)
            self.images.clear()
            for p in self.image_tmp_paths.values():
                if os.path.exists(p):
                    _secure_delete_file(p)
            self.image_tmp_paths.clear()
            for p in self.attachments.values():
                if os.path.exists(p):
                    _secure_delete_file(p)
            self.attachments.clear()
            self.attachments_list.clear()
            self.attach_listbox.delete(0, tk.END)

            self.subject_var.set(content_data.get("subject", ""))
            self.text_area.insert(1.0, content_data.get("text", ""))

            img_dir = os.path.join(extract_dir, "images")
            if os.path.exists(img_dir):
                for img_name in content_data.get("images", []):
                    if not _is_plain_name(img_name):
                        continue
                    img_full = os.path.join(img_dir, img_name)
                    if os.path.exists(img_full):
                        if not _validate_image_format(img_full):
                            continue
                        tmp_img = self._uuid_file("img", os.path.splitext(img_name)[1])
                        shutil.copy2(img_full, tmp_img)
                        _set_secure_perms(tmp_img)
                        img = Image.open(tmp_img)
                        self._check_image_size(img)
                        img.thumbnail((400, 400))
                        photo = ImageTk.PhotoImage(img)
                        img_id = f"img_{len(self.images)}"
                        self.images.append(photo)
                        self.image_tmp_paths[img_id] = tmp_img
                        self.text_area.image_create(tk.END, image=photo)
                        self.text_area.insert(tk.END, "\n")

            attach_dir = os.path.join(extract_dir, "attachments")
            if os.path.exists(attach_dir):
                for fname in content_data.get("attachments", []):
                    if not _is_plain_name(fname):
                        continue
                    src = os.path.join(attach_dir, fname)
                    if os.path.exists(src):
                        dst = self._uuid_file("att")
                        shutil.copy2(src, dst)
                        _set_secure_perms(dst)
                        self.attachments[fname] = dst
                        self.attachments_list.append(fname)
                        self.attach_listbox.insert(tk.END, fname)

            self.current_file = file_path
            self.status.config(text=t('status_decrypted', os.path.basename(file_path)))
            messagebox.showinfo(t('decrypt_btn'), t('decrypt_success'))

        except ValueError as e:
            time.sleep(WRONG_PASSWORD_DELAY)
            messagebox.showerror(t('decrypt_btn'), str(e))
        except Exception as e:
            print(f"[ERROR] 解密失败: {e}", file=sys.stderr)
            messagebox.showerror(t('decrypt_btn'), t('error_decrypt'))
        finally:
            self._clean_work_dir()

# ===================== 程序入口 =====================
def main():
    root = tk.Tk()
    app = LynEditor(root)
    root.mainloop()

if __name__ == "__main__":
    main()