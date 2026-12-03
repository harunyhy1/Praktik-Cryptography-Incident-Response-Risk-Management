# Enkripsi & Dekripsi File dengan AES-256-GCM

Script Python untuk alur lengkap enkripsi-dekripsi file teks memakai library `cryptography`.

## Persyaratan

- Python 3.8+
- Library `cryptography` (`pip install cryptography`)

## Cara Menjalankan

    python3 aes_file_crypto.py

Script akan otomatis:

1. Membuat key AES-256 dan menyimpannya ke `secret.key` (permission 600, tidak di-hardcode)
2. Mengenkripsi `plaintext.txt` menjadi `plaintext.txt.enc`
3. Mendekripsi `plaintext.txt.enc` menjadi `decrypted.txt`
4. Memverifikasi hasil dekripsi identik dengan file asli (SHA-256)

Jika `plaintext.txt` belum ada, script membuat file contoh. Jika `secret.key` sudah ada, key itu dipakai ulang (tidak ditimpa).

## Format File .enc

    [nonce 12 byte][ciphertext + auth tag 16 byte]

Algoritma: AES-256-GCM (authenticated encryption), nonce acak untuk setiap enkripsi.

## Keamanan Key

- **Lokasi key:** file terpisah `secret.key` dengan permission 600, bukan di dalam kode.
- **Risiko jika bocor:** siapa pun dapat mendekripsi semua data dan membuat data palsu yang valid. File .enc yang sudah tersebar tidak bisa ditarik kembali, sehingga perlu rotasi key dan enkripsi ulang. Jika key hilang, data tidak bisa dipulihkan.
- **Cara aman di production:** simpan key di KMS/Secrets Manager (AWS KMS, Vault, dll), gunakan envelope encryption, jangan commit key ke Git (`*.key` di .gitignore), terapkan least privilege, audit log, dan rotasi key berkala.

## Contoh Output

    [1] Key AES-256 dibuat dan disimpan di 'secret.key'
    [2] 'plaintext.txt' dienkripsi -> 'plaintext.txt.enc'
    [3] 'plaintext.txt.enc' didekripsi -> 'decrypted.txt'
    [4] SHA-256 asli     : dc94f675...
        SHA-256 dekripsi : dc94f675...
        HASIL: SUKSES, file identik.
