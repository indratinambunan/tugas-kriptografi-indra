"""
rsa_signature.py
Implementasi RSA Digital Signature untuk tugas Kriptografi.

Menggunakan:
- Pembangkit bilangan prima acak manual (Miller-Rabin)
- RSA key generation manual
- SHA-256 (hashlib) untuk hash pesan
- Modular exponentiation manual
- Modular inverse manual (Extended Euclidean)

TIDAK menggunakan library cryptography atau rsa package.
"""

import random
import hashlib
import sys


# ============================================================
# Fungsi Bantuan Matematika
# ============================================================

def fast_modular_exponentiation(base, exp, mod):
    """
    Fast Modular Exponentiation (Square-and-Multiply).
    
    Menghitung (base^exp) mod mod secara efisien
    menggunakan metode binary exponentiation.
    
    Kompleksitas: O(log exp) operasi perkalian modular.
    """
    hasil = 1
    base = base % mod
    while exp > 0:
        if exp & 1:
            hasil = (hasil * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return hasil


def extended_gcd(a, b):
    """
    Extended Euclidean Algorithm.
    
    Mengembalikan tuple (gcd, x, y) dimana:
    a*x + b*y = gcd(a, b)
    
    Digunakan untuk menghitung modular inverse.
    """
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return gcd, x, y


def modular_inverse(a, m):
    """
    Menghitung modular inverse dari a modulo m.
    
    a^(-1) mod m, dimana gcd(a, m) = 1.
    Gunakan Extended Euclidean Algorithm.
    """
    gcd, x, _ = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError(f"Modular inverse tidak ada: gcd({a}, {m}) = {gcd}")
    return x % m


# ============================================================
# Primality Testing dengan Miller-Rabin
# ============================================================

DAFTAR_PRIMA_KECIL = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113
]


def miller_rabin_test(n, k=20):
    """
    Miller-Rabin Primality Test.
    
    Parameters:
        n: Bilangan yang akan diuji keprimaannya (n > 3, n ganjil)
        k: Jumlah iterasi pengujian (semakin besar semakin akurat)
    
    Returns:
        True jika n prima (dengan probabilitas tinggi)
        False jika n komposit
    
    Algoritma:
    1. Tulis n-1 = 2^s * d (d ganjil)
    2. Pilih a acak dalam range [2, n-2]
    3. Hitung x = a^d mod n
    4. Jika x = 1 atau x = n-1, lanjut ke a berikutnya
    5. Ulang s-1 kali: x = x^2 mod n
       Jika x = n-1, lanjut ke a berikutnya
    6. Jika tidak ada x yang = n-1, n komposit
    
    Probabilitas error untuk 1 iterasi: 1/4
    Untuk k=20 iterasi: error rate = (1/4)^20 ≈ 10^(-12)
    """
    if n < 2:
        return False
    if n in DAFTAR_PRIMA_KECIL:
        return True
    for p in DAFTAR_PRIMA_KECIL:
        if n % p == 0:
            return False

    # Tulis n-1 = 2^s * d (d ganjil)
    s = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        s += 1

    # Lakukan k iterasi pengujian
    for _ in range(k):
        a = random.randrange(2, n - 2)
        x = fast_modular_exponentiation(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False

    return True


# ============================================================
# Pembangkit Bilangan Prima Acak
# ============================================================

def generate_random_prime(batas_bawah=100000, batas_atas=9999999):
    """
    Menghasilkan bilangan prima acak dalam rentang tertentu.
    
    Parameters:
        batas_bawah: Batas minimal (default 100000 = 6 digit)
        batas_atas: Batas maksimal (default 9999999 = 7 digit)
    
    Strategi:
    1. Generate bilangan acak dalam rentang
    2. Pastikan ganjil (karena bilangan prima > 2 selalu ganjil)
    3. Uji dengan Miller-Rabin
    4. Jika gagal, increment 2 dan uji lagi
    """
    while True:
        # Generate bilangan acak dalam rentang
        n = random.randint(batas_bawah, batas_atas)
        # Pastikan ganjil
        if n % 2 == 0:
            n += 1
        # Uji primalitas dengan Miller-Rabin
        if miller_rabin_test(n):
            return n


# ============================================================
# Pembentukan Kunci RSA
# ============================================================

def generate_rsa_keys(batas_bawah=100000, batas_atas=9999999):
    """
    Membangkitkan pasangan kunci RSA.
    
    Parameters:
        batas_bawah: Batas minimal untuk p dan q
        batas_atas: Batas maksimal untuk p dan q
    
    Returns:
        dict: Berisi p, q, n, phi_n, e, d
    
    Algoritma:
    1. Generate p dan q (bilangan prima acak, p != q)
    2. n = p * q
    3. phi(n) = (p-1) * (q-1)
    4. Pilih e = 65537 (RSA-SPEC), pastikan gcd(e, phi) = 1
    5. d = e^(-1) mod phi(n)
    """
    print("  [Proses] Membangkitkan p...")
    p = generate_random_prime(batas_bawah, batas_atas)
    print(f"  [Proses] p = {p}")

    print("  [Proses] Membangkitkan q...")
    while True:
        q = generate_random_prime(batas_bawah, batas_atas)
        if q != p:
            break
    print(f"  [Proses] q = {q}")

    n = p * q
    phi_n = (p - 1) * (q - 1)

    # Gunakan e standar RSA (65537 adalah bilangan prima Fermat F4)
    e = 65537

    # Pastikan gcd(e, phi) = 1
    gcd_check, _, _ = extended_gcd(e, phi_n)
    if gcd_check != 1:
        raise ValueError(f"e dan phi(n) tidak coprime: gcd({e}, {phi_n}) = {gcd_check}")

    d = modular_inverse(e, phi_n)

    return {
        'p': p,
        'q': q,
        'n': n,
        'phi_n': phi_n,
        'e': e,
        'd': d
    }


# ============================================================
# Digital Signature: Signing
# ============================================================

def hash_message(message):
    """
    Menghitung SHA-256 hash dari pesan.
    
    Parameters:
        message: String pesan yang akan di-hash
    
    Returns:
        int: Nilai integer dari hash SHA-256 (256 bit)
        str: String hex dari hash
    """
    hash_obj = hashlib.sha256(message.encode('utf-8'))
    hash_hex = hash_obj.hexdigest()
    hash_int = int(hash_hex, 16)
    return hash_int, hash_hex


def sign(message, d, n):
    """
    Membuat digital signature.
    
    signature = hash(message)^d mod n
    
    Karena hash (256 bit) bisa lebih besar dari n (40-46 bit),
    maka hash direduksi modulo n terlebih dahulu:
    m = hash(message) mod n
    signature = m^d mod n
    
    Parameters:
        message: String pesan yang akan ditandatangani
        d: Private key RSA
        n: Modulus RSA
    
    Returns:
        int: Nilai signature
        int: Nilai hash integer asli
        int: Nilai hash setelah mod n (yang ditandatangani)
        str: String hex hash
    """
    hash_int, hash_hex = hash_message(message)

    # Reduksi hash modulo n (karena hash > n pada kunci kecil)
    hash_mod_n = hash_int % n

    # RSA signing: signature = (hash mod n)^d mod n
    signature = fast_modular_exponentiation(hash_mod_n, d, n)

    return signature, hash_int, hash_mod_n, hash_hex


# ============================================================
# Digital Signature: Verification
# ============================================================

def verify(signature, e, n):
    """
    Verifikasi digital signature.
    
    decrypted = signature^e mod n
    
    Parameters:
        signature: Nilai signature yang akan diverifikasi
        e: Public key RSA
        n: Modulus RSA
    
    Returns:
        int: Nilai dekripsi dari signature
    """
    decrypted = fast_modular_exponentiation(signature, e, n)
    return decrypted


# ============================================================
# Program Utama
# ============================================================

def main():
    print("=" * 70)
    print("RSA DIGITAL SIGNATURE - TUGAS KRIPTOGRAFI")
    print("=" * 70)

    # ============================================================
    # Input Pesan
    # ============================================================
    print("\n" + "-" * 70)
    print("INPUT PESAN")
    print("-" * 70)

    message = input("\nMasukkan pesan yang akan ditandatangani: ")
    print(f"\nPesan yang akan ditandatangani: \"{message}\"")

    # ============================================================
    # KEY GENERATION
    # ============================================================
    print("\n" + "=" * 70)
    print("=== KEY GENERATION ===")
    print("=" * 70)

    keys = generate_rsa_keys()
    print(f"\np       = {keys['p']}")
    print(f"q       = {keys['q']}")
    print(f"n       = {keys['n']}")
    print(f"phi(n)  = {keys['phi_n']}")
    print(f"e       = {keys['e']}")
    print(f"d       = {keys['d']}")

    # Verifikasi
    print(f"\n[Verifikasi] gcd(e, phi(n)) = 1 ? {extended_gcd(keys['e'], keys['phi_n'])[0]}")
    print(f"[Verifikasi] (e * d) mod phi(n) = {(keys['e'] * keys['d']) % keys['phi_n']}")

    # ============================================================
    # SIGNING
    # ============================================================
    print("\n" + "=" * 70)
    print("=== SIGNING ===")
    print("=" * 70)

    signature, hash_int, hash_mod_n, hash_hex = sign(message, keys['d'], keys['n'])

    print(f"\nPesan            = \"{message}\"")
    print(f"Hash (SHA-256)   = {hash_hex}")
    print(f"Hash (integer)   = {hash_int}")
    print(f"Hash mod n       = {hash_int} mod {keys['n']}")
    print(f"                 = {hash_mod_n}  (nilai yang akan ditandatangani)")
    print(f"\nRumus: signature = (hash mod n)^d mod n")
    print(f"         = {hash_mod_n}^{keys['d']} mod {keys['n']}")
    print(f"\nSignature        = {signature}")

    # ============================================================
    # VERIFY
    # ============================================================
    print("\n" + "=" * 70)
    print("=== VERIFY ===")
    print("=" * 70)

    decrypted = verify(signature, keys['e'], keys['n'])

    print(f"\nSignature         = {signature}")
    print(f"Rumus: decrypted  = signature^e mod n")
    print(f"          = {signature}^{keys['e']} mod {keys['n']}")
    print(f"Decrypted         = {decrypted}")
    print(f"Hash mod n        = {hash_mod_n}")

    print(f"\nStatus            = ", end="")
    if decrypted == hash_mod_n:
        print("VALID")
        print(f"  ({decrypted} == {hash_mod_n})")
    else:
        print("INVALID")
        print(f"  ({decrypted} != {hash_mod_n})")

    # ============================================================
    # Verifikasi dengan manipulasi pesan
    # ============================================================
    print("\n" + "=" * 70)
    print("=== VERIFIKASI TAMBAHAN: UJI INTEGRITAS ===")
    print("=" * 70)

    # Uji dengan pesan yang berbeda
    pesan_palsu = message + "0"
    hash_palsu_int, hash_palsu_hex = hash_message(pesan_palsu)
    hash_palsu_mod_n = hash_palsu_int % keys['n']
    print(f"\nJika pesan diubah menjadi: \"{pesan_palsu}\"")
    print(f"Hash pesan palsu  = {hash_palsu_hex}")
    print(f"Hash mod n        = {hash_palsu_mod_n}")
    print(f"Decrypted match?  = ", end="")
    if decrypted == hash_palsu_mod_n:
        print("MATCH (INTEGRITAS GAGAL - hash palsu cocok!)")
    else:
        print("TIDAK MATCH (Integritas terjaga)")
        print(f"  Decrypted: {decrypted}")
        print(f"  Hash palsu mod n: {hash_palsu_mod_n}")

    print("\n" + "=" * 70)
    print("SELESAI - RSA Digital Signature")
    print("=" * 70)


if __name__ == "__main__":
    while True:
        main()
        ulang = input("\nApakah ingin mencoba pesan lain? (y/n): ").strip().lower()
        if ulang != 'y':
            break
