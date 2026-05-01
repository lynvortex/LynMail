注：当前只有离线版本
### 概述
**LynMail** 是一款本地桌面加密工具，用于撰写包含文字、图片和附件的加密笔记（或类似邮件的文档），并打包为 `.lyn` 文件。  
使用 **Argon2id 密码派生 + AES‑GCM 数据加密 + DEK 封装** 的多层安全机制，确保只有持有正确密码的人才能解密内容。

主要应用场景：安全地存储/传输敏感笔记、图片和附件，可通过不安全的渠道（如云盘、微信）分发 `.lyn` 文件，同时保持高强度加密。

### ✨ 功能特性
- 🔐 强加密：Argon2id 密钥派生（抗暴力破解） + AES‑256‑GCM 数据加密
- 📦 智能打包：文字、图片、附件先压缩为 7z（可选 0‑9 级压缩），再整体加密
- 🖼 图片安全：插入图片时自动清除 EXIF 信息，可选压缩或保留原图
- 🧹 内存安全：密码使用后立即从内存中擦除（bytearray 置零）
- 🛡 深度防御：
  - 临时文件自动安全擦除（覆写随机数据 + 0 填充）
  - 解压时防路径穿越、防炸弹（限制文件数量/大小）
  - 文件名/路径严格校验（防非法字符、Unicode 控制符等）
- 📜 多语言界面：中文 / English / Русский，实时切换
- 📊 密码强度指示器 + 确认密码验证
- ⏱ 错误密码延迟响应（减缓暴力尝试）

### 依赖环境
- Python 3.9+
- tkinter（Python 自带）
- `Pillow`（图片处理）
- `argon2-cffi`（Argon2id 实现）
- `pycryptodome`（AES‑GCM / HKDF）
- `py7zr`（7z 压缩）
- 可选 `piexif`（更彻底的 EXIF 清理）

安装：
```bash
pip install pillow argon2-cffi pycryptodome py7zr
pip install piexif   # 可选，推荐安装
```

### 使用方法

#### 启动程序
```bash
python main.py
```

#### 撰写与加密
1. 输入**主题**（可选）。
2. 在编辑区输入文本，通过工具栏按钮插入**图片**或**附件**。
3. 图片可选择压缩（最大 800px）或保留原图品质（自动清除 EXIF）。
4. 点击 **🔒 加密保存**：
   - 设置一个**强密码**（推荐 12 位以上，混合大小写/数字/符号）。
   - 选择 7z 压缩级别（0 为仅存储，9 为最高压缩）。
   - 选择保存位置，生成 `.lyn` 文件。

#### 解密与查看
1. 点击 **🔓 解密打开**，选择 `.lyn` 文件。
2. 输入正确密码，程序自动解密并还原文字、图片、附件。
3. 所有内容显示在编辑界面中，可再次修改并保存。

### 安全设计
- **密码永不存储**：.lyn 文件中仅保存 Argon2id 的 salt 和验证标签（Verify Tag），密码本身不出现在文件中。
- **密钥分层**：
  - 由密码派生主密钥（Master）
  - 主密钥再派生出加密密钥（Enc Key）和验证密钥（Verify Key）
  - 随机生成数据加密密钥（DEK）加密实际数据
  - DEK 用 Enc Key 加密后保存在文件头
- **完整性保护**：Verify Tag 可在解密前快速校验密码是否正确，防止后续的无效解密操作。
- **反取证**：程序退出时自动安全擦除所有临时文件。
- **防恶意压缩包**：解压时限制文件数量 ≤ 200、总大小 ≤ 200MB、单文件 ≤ 50MB，并拦截路径穿越攻击。

### 注意事项
- 密码丢失**不可恢复**，请妥善保管。
- 图片插入时默认清除 GPS/相机参数等 EXIF 数据，若需完整原图请使用附件方式。
- 如需安装 `piexif` 以获得更彻底的 JPEG EXIF 清除，请执行 `pip install piexif`。

### 开源协议
MIT License  
© 2025 LynVortex  

### Overview
**LynMail** is a local desktop encryption tool for composing encrypted notes (or email‑like documents) containing text, images, and attachments, and packaging them into `.lyn` files.  
It uses **Argon2id password derivation + AES‑GCM data encryption + DEK wrapping** to ensure that only someone with the correct password can decrypt the content.

Common use cases: securely storing/sharing sensitive notes, images, and attachments; the resulting `.lyn` file can be distributed via insecure channels (cloud storage, messengers) while maintaining strong encryption.

### ✨ Features
- 🔐 Strong Encryption: Argon2id key derivation (brute‑force resistant) + AES‑256‑GCM
- 📦 Smart Packaging: text, images, and attachments are first compressed into a 7z archive (0‑9 compression level), then encrypted as a whole
- 🖼 Image Safety: automatic EXIF removal when inserting images; optional compression or lossless quality
- 🧹 Memory Safety: password is immediately wiped from memory after use (bytearray zeroing)
- 🛡 Defense in Depth:
  - Temporary files are securely erased (random overwrite + zero fill)
  - Extraction guards against path traversal and archive bombs (limits on file count / size)
  - Strict filename/path validation (no illegal characters, Unicode control chars, etc.)
- 📜 Multi‑language UI: Chinese / English / Русский, switchable on the fly
- 📊 Password strength indicator + confirmation check
- ⏱ Intentional delay on wrong password to slow brute‑force attacks

### Dependencies
- Python 3.9+
- tkinter (included with Python)
- `Pillow`
- `argon2-cffi`
- `pycryptodome`
- `py7zr`
- Optional `piexif` for more thorough EXIF cleaning

Install:
```bash
pip install pillow argon2-cffi pycryptodome py7zr
pip install piexif   # optional but recommended
```

### Usage

#### Launch
```bash
python main.py
```

#### Composing & Encrypting
1. Enter an optional **subject**.
2. Type your text, and use toolbar buttons to insert **images** or **attachments**.
3. Images can be compressed (max 800px) or kept with original quality (EXIF removed automatically).
4. Click **🔒 Encrypt & Save**:
   - Set a **strong password** (12+ characters, mixed types recommended).
   - Choose 7z compression level (0 = store, 9 = maximum).
   - Select a save location to generate the `.lyn` file.

#### Decrypting & Viewing
1. Click **🔓 Decrypt & Open** and select a `.lyn` file.
2. Enter the correct password; the program will automatically decrypt and restore text, images, and attachments.
3. All content appears in the editor and can be modified and re‑saved.

### Security Design
- **Password is never stored**: the `.lyn` file only contains the Argon2id salt and a verify tag; the password itself is not saved.
- **Key hierarchy**:
  - Password → Master Key (Argon2id)
  - Master Key → Encryption Key (Enc Key) + Verification Key (Verify Key) via HKDF
  - A random Data Encryption Key (DEK) encrypts the actual payload
  - DEK is encrypted with Enc Key and stored in the file header
- **Integrity check**: the Verify Tag quickly validates the password before attempting full decryption.
- **Anti‑forensic**: all temporary working files are securely wiped on exit.
- **Malicious archive protection**: extraction limits (≤ 200 files, ≤ 200 MB total, ≤ 50 MB per file) and path traversal prevention.

### Notes
- Passwords are **irrecoverable**; store them safely.
- Inserted images have EXIF data removed by default. To preserve original files, attach them as regular attachments.
- For the most thorough JPEG EXIF stripping, install `piexif` with `pip install piexif`.

### License
MIT License  
© 2025 LynVortex  
