#!/usr/bin/env python3
"""
aes_file_crypto.py
Alur enkripsi-dekripsi file teks dengan AES-256-GCM (library cryptography).
1. Generate key AES-256 -> simpan ke file terpisah
2. Enkripsi file plaintext -> .enc
3. Dekripsi .enc -> plaintext
4. Verifikasi hasil identik (SHA-256)
"""

import hashlib
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = Path("secret.key")
PLAIN_FILE = Path("plaintext.txt")
ENC_FILE = Path("plaintext.txt.enc")
DEC_FILE = Path("decrypted.txt")

KEY_SIZE_BYTES = 32    # 32 byte = 256 bit
NONCE_SIZE_BYTES = 12  # ukuran nonce standar GCM

# ---------------------------------------------------------------------------
# DOKUMENTASI KEAMANAN KEY
# 1) DI MANA KEY DISIMPAN?
#    Di file terpisah `secret.key` (biner 32 byte) dengan permission 0o600
#    (hanya pemilik yang bisa baca/tulis). Key TIDAK di-hardcode di kode
#    supaya tidak ikut ter-upload ke repository.
#
# 2) RISIKO JIKA KEY BOCOR
#    - Siapa pun bisa mendekripsi semua file yang dienkripsi dengan key itu.
#    - Penyerang bisa membuat ciphertext palsu yang valid (integrity hilang).
#    - File .enc yang sudah tersebar tidak bisa "ditarik kembali"; harus
#      rotasi key dan enkripsi ulang data.
#    - Jika key HILANG, data tidak bisa dipulihkan.
#
# 3) CARA AMAN DI PRODUCTION
#    - Pakai KMS / Secrets Manager (AWS KMS, GCP KMS, Azure Key Vault, Vault).
#    - Envelope encryption: Data Key dienkripsi oleh Master Key di KMS/HSM.
#    - Jangan simpan key di Git, image Docker, log, atau chat (*.key di .gitignore).
#    - Least privilege, audit log akses key, dan rotasi key berkala.
#    - Key dari password: pakai KDF (Scrypt/Argon2/PBKDF2) + salt acak.
# ---------------------------------------------------------------------------


def sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


# 1. GENERATE KEY
def generate_key(key_path: Path = KEY_FILE) -> bytes:
    if key_path.exists():
        raise FileExistsError(f"'{key_path}' sudah ada. Hapus manual jika ingin key baru.")
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    print(f"[1] Key AES-256 dibuat dan disimpan di '{key_path}'")
    return key


def load_key(key_path: Path = KEY_FILE) -> bytes:
    key = key_path.read_bytes()
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Ukuran key tidak valid: {len(key)} byte.")
    return key


# 2. ENKRIPSI  (format .enc: [nonce 12 byte][ciphertext + auth tag])
def encrypt_file(plain_path: Path, enc_path: Path, key: bytes) -> None:
    plaintext = plain_path.read_bytes()
    nonce = os.urandom(NONCE_SIZE_BYTES)  # harus unik tiap enkripsi
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    enc_path.write_bytes(nonce + ciphertext)
    print(f"[2] '{plain_path}' dienkripsi -> '{enc_path}'")


# 3. DEKRIPSI
def decrypt_file(enc_path: Path, dec_path: Path, key: bytes) -> None:
    data = enc_path.read_bytes()
    nonce, ciphertext = data[:NONCE_SIZE_BYTES], data[NONCE_SIZE_BYTES:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Dekripsi gagal: key salah atau file .enc dimodifikasi/rusak.")
    dec_path.write_bytes(plaintext)
    print(f"[3] '{enc_path}' didekripsi -> '{dec_path}'")


# 4. VERIFIKASI
def verify(original: Path, decrypted: Path) -> bool:
    h1, h2 = sha256_of_file(original), sha256_of_file(decrypted)
    print(f"[4] SHA-256 asli     : {h1}")
    print(f"    SHA-256 dekripsi : {h2}")
    ok = h1 == h2
    print("    HASIL: " + ("SUKSES, file identik." if ok else "GAGAL, file berbeda!"))
    return ok


def main() -> int:
    if not PLAIN_FILE.exists():
        PLAIN_FILE.write_text(
            "Ini adalah contoh teks rahasia.\n"
            "Baris kedua: data sensitif untuk latihan enkripsi AES-256.\n",
            encoding="utf-8",
        )
        print(f"[0] File contoh '{PLAIN_FILE}' dibuat")

    if KEY_FILE.exists():
        key = load_key()
        print(f"[1] Key dimuat dari '{KEY_FILE}'")
    else:
        key = generate_key()

    encrypt_file(PLAIN_FILE, ENC_FILE, key)
    decrypt_file(ENC_FILE, DEC_FILE, key)
    return 0 if verify(PLAIN_FILE, DEC_FILE) else 1


if __name__ == "__main__":
    sys.exit(main())
