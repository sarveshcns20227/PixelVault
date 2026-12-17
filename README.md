# PixelVault – Secure Image Encryption Tool

PixelVault is a local desktop application that demonstrates reversible image pixel
manipulation combined with authenticated encryption.

## 🖥️ Application Preview

![PixelVault Main Interface](screenshots/pixelvault-main.png)
## Features
- Select PNG, JPG, JPEG, BMP, and TIFF images.
- Reversible RGB inversion (255 - channel value).
- AES-256-GCM authenticated encryption.
- Scrypt password-based key derivation.
- Fresh random salt and nonce for every encryption.
- Detects incorrect passwords and tampered encrypted files.
- Decrypts `.pixenc` files back to PNG.
- All processing happens locally.

## Requirements
- Python 3.10 or later
- Pillow
- cryptography
- Tkinter (usually included with standard Windows Python installations)

## Windows setup
Open Command Prompt inside this folder and run:

```bat
py -m pip install -r requirements.txt
py app.py
```

Or double-click `run.bat`.

## How to use
1. Select **Encrypt image**.
2. Choose an image.
3. Enter a password of at least 12 characters.
4. Click **ENCRYPT IMAGE** and choose where to save the `.pixenc` file.
5. To restore it, select **Decrypt image**, choose the `.pixenc` file,
   enter exactly the same password, and save the resulting PNG.

## Security notes
- AES-GCM provides confidentiality and integrity/authentication.
- Scrypt derives a 256-bit AES key from the password and a random salt.
- The nonce and salt are stored with the encrypted file; neither is secret.
- The password is never stored in the file.
- If the password is lost, the encrypted image cannot be recovered by this app.
- Pixel inversion is a reversible educational preprocessing step, not a
  cryptographic security layer. AES-GCM is the actual security mechanism.
- Use a unique, long password. Do not reuse a password from another account.
- Keep a separate backup of important original images.

## Encrypted file format
`PIXENC1 | 16-byte salt | 12-byte nonce | AES-GCM ciphertext + authentication tag`

The `PIXENC1` version marker is authenticated as AES-GCM additional data.
