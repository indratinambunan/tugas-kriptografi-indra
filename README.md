# Tugas Kriptografi

Project tugas kriptografi menggunakan Python.

Repository ini berisi implementasi beberapa algoritma kriptografi dan steganography sebagai bagian dari tugas perkuliahan.

## Anggota / Identitas

- Nama : Indra Jeremia Tinambunan
- NIM  : 231112760

---

# Daftar Program

## 1. SHA-256 (Excel)

File:

```bash
sha256_module.py
```

Fitur:

- Input nama lengkap dan NIM
- Konversi string ke biner
- Preprocessing SHA-256
- Perhitungan message schedule W16 – W17
- Perhitungan variabel a,b,c,d,e,f,g,h iterasi 0 dan 1

Menjalankan program:

```bash
python sha256_module.py
```

Input yang dimasukkan:

```text
Masukkan Nama Lengkap
Masukkan NIM
```

Contoh:

```text
Nama : IndraJeremia
NIM  : 231112760
```

Program dapat dijalankan berulang kali tanpa restart.

---

## 2. Digital Signature

Terdiri dari 4 algoritma:

- RSA
- ElGamal
- Schnorr
- DSA

---

## 2A. RSA Digital Signature

File:

```bash
rsa_signature.py
```

Fitur:

- Generate bilangan prima p dan q (6–7 digit)
- Key generation
- Signing
- Verification
- Uji integritas

Menjalankan:

```bash
python rsa_signature.py
```

Input:

```text
Masukkan pesan
```

Contoh:

```text
Halo Dunia
```

---

## 2B. ElGamal Digital Signature

File:

```bash
elgamal_signature.py
```

Fitur:

- Generate prime number 6–7 digit
- Key generation
- Signing
- Verification
- Integrity checking

Menjalankan:

```bash
python elgamal_signature.py
```

Input:

```text
Masukkan pesan
```

Contoh:

```text
Halo Dunia
```

---

## 2C. Schnorr Digital Signature

File:

```bash
schnorr_signature.py
```

Fitur:

- Menggunakan bilangan 32-bit
- Key generation
- Signing
- Verification
- Integrity checking

Menjalankan:

```bash
python schnorr_signature.py
```

Input:

```text
Masukkan pesan
```

Contoh:

```text
Halo Dunia
```

---

## 2D. DSA Digital Signature

File:

```bash
dsa_signature.py
```

Fitur:

- Bilangan prima 32-bit
- Key generation
- Signing
- Verification
- Integrity checking

Menjalankan:

```bash
python dsa_signature.py
```

Input:

```text
Masukkan pesan
```

Contoh:

```text
Halo Dunia
```

---

# 3. Steganography LSB

File:

```bash
stego_app.py
```

Metode:

- LSB (Least Significant Bit)
- Menyisipkan pesan pada channel Blue
- Extraction pesan
- Menghitung PSNR

Fitur:

- Upload image minimal 250x250
- Embed secret message
- Extract hidden message
- Download stego image
- Perhitungan PSNR

Menjalankan program:

```bash
python -m streamlit run stego_app.py
```

Input:

- Upload gambar
- Masukkan pesan rahasia

Output:

- Stego image
- Download hasil
- Extract pesan kembali

---

# Cara Clone Repository

Clone project:

```bash
git clone https://github.com/indratinambunan/tugas-kriptografi-indra.git
```

Masuk folder:

```bash
cd tugas-kriptografi-indra
```

---

# Install Library

Install dependency:

```bash
pip install streamlit pillow numpy
```

Atau:

```bash
python -m pip install streamlit pillow numpy
```

---

# Struktur Project

```bash
tugas-kriptografi-indra/
│
├── sha256_module.py
├── rsa_signature.py
├── elgamal_signature.py
├── schnorr_signature.py
├── dsa_signature.py
├── stego_app.py
└── README.md
```

---

# Teknologi

- Python
- Streamlit
- NumPy
- Pillow

---

Project dibuat untuk memenuhi tugas mata kuliah Kriptografi.
