"""
elgamal_signature.py
Implementasi ElGamal Digital Signature untuk tugas Kriptografi.

Menggunakan:
- Pembangkit bilangan prima acak manual (Miller-Rabin)
- Generator g manual
- SHA-256 (hashlib) untuk hash pesan
- Modular arithmetic manual

TIDAK menggunakan library cryptography atau pycryptodome.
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
    Menghitung (base^exp) mod mod secara efisien.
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
    Mengembalikan (gcd, x, y) dimana a*x + b*y = gcd(a, b).
    """
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


def modular_inverse(a, m):
    """
    Menghitung a^(-1) mod m.
    gcd(a, m) harus 1.
    """
    gcd, x, _ = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError(f"gcd({a}, {m}) = {gcd}, inverse tidak ada")
    return x % m


# ============================================================
# Primality Testing dengan Miller-Rabin
# ============================================================

PRIMA_KECIL = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97
]


def miller_rabin_test(n, k=20):
    """
    Miller-Rabin Primality Test.
    n: bilangan yang diuji (n > 3, ganjil)
    k: jumlah iterasi
    """
    if n < 2:
        return False
    if n in PRIMA_KECIL:
        return True
    for p in PRIMA_KECIL:
        if n % p == 0:
            return False

    # n-1 = 2^s * d, d ganjil
    s, d = 0, n - 1
    while d % 2 == 0:
        d //= 2
        s += 1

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


def generate_prime(batas_bawah=100000, batas_atas=9999999):
    """
    Menghasilkan bilangan prima acak dalam rentang tertentu.
    """
    while True:
        n = random.randint(batas_bawah, batas_atas)
        if n % 2 == 0:
            n += 1
        if miller_rabin_test(n):
            return n


# ============================================================
# Generator g untuk ElGamal
# ============================================================

def find_generator(p):
    """
    Mencari generator g untuk grup Z_p^*.
    
    g adalah primitive root modulo p jika:
    - g != 1
    - g^(p-1) = 1 (mod p)  [Fermat, selalu benar untuk g != 0 mod p]
    
    Untuk memverifikasi generator secara praktis, kita cek:
    Untuk setiap faktor prima q dari (p-1):
      g^((p-1)/q) != 1 (mod p)
    
    Jika p-1 tidak dapat difaktorkan penuh, gunakan pendekatan:
    coba g = 2, 3, 5, 7, ... dan verifikasi dengan subset faktor.
    """
    # Faktorisasi p-1 untuk verifikasi generator
    # Cari faktor-faktor prima dari p-1
    factors = factorize(p - 1)

    g = 2
    while g < p - 1:
        ok = True
        for q in factors:
            if q == 1:
                continue
            if fast_modular_exponentiation(g, (p - 1) // q, p) == 1:
                ok = False
                break
        if ok:
            return g
        g += 1

    return g


def factorize(n):
    """
    Faktorisasi sederhana dengan trial division.
    Mengembalikan daftar faktor prima unik dari n.
    """
    factors = set()
    temp = n
    for p in PRIMA_KECIL:
        if temp % p == 0:
            factors.add(p)
            while temp % p == 0:
                temp //= p
        if temp == 1:
            break

    # Jika masih ada sisa, itu adalah faktor prima (n > prima_kecil terakhir)
    if temp > 1:
        factors.add(temp)

    return factors


# ============================================================
# Hash pesan dengan SHA-256
# ============================================================

def hash_message(message):
    """
    Menghitung SHA-256 hash dari pesan.
    Hash direduksi modulo (p-1) untuk digunakan dalam signing.
    
    Returns:
        int: hash integer penuh (256 bit)
        str: hash hex
    """
    hash_obj = hashlib.sha256(message.encode('utf-8'))
    hash_hex = hash_obj.hexdigest()
    hash_int = int(hash_hex, 16)
    return hash_int, hash_hex


# ============================================================
# Key Generation ElGamal
# ============================================================

def generate_elgamal_keys():
    """
    Membangkitkan kunci ElGamal.
    
    1. Generate bilangan prima p (6-7 digit)
    2. Cari generator g
    3. Pilih private key x (1 < x < p-1)
    4. Hitung public key y = g^x mod p
    
    Returns:
        dict: p, g, x, y
    """
    print("  [Proses] Membangkitkan bilangan prima p...")
    p = generate_prime()
    print(f"  [Proses] p = {p}")

    print("  [Proses] Mencari generator g...")
    g = find_generator(p)
    print(f"  [Proses] g = {g}")

    # Private key x: 1 < x < p-1
    x = random.randint(2, p - 2)
    print(f"  [Proses] Private key x (acak)")

    # Public key y = g^x mod p
    y = fast_modular_exponentiation(g, x, p)
    print(f"  [Proses] y = g^x mod p = {y}")

    return {'p': p, 'g': g, 'x': x, 'y': y}


# ============================================================
# Signing Process
# ============================================================

def sign(message, p, g, x):
    """
    ElGamal Digital Signature - Signing.
    
    1. Hash pesan: h = H(m)
    2. Reduksi h modulo (p-1)
    3. Pilih k acak dengan gcd(k, p-1) = 1
    4. r = g^k mod p
    5. s = k^(-1) * (h - x*r) mod (p-1)
    
    Returns:
        dict: hash_int, hash_hex, hash_mod, k, r, s
    """
    hash_int, hash_hex = hash_message(message)
    hash_mod = hash_int % (p - 1)

    # Pilih k dengan gcd(k, p-1) = 1
    while True:
        k = random.randint(2, p - 2)
        if extended_gcd(k, p - 1)[0] == 1:
            break

    # r = g^k mod p
    r = fast_modular_exponentiation(g, k, p)

    # s = k^(-1) * (h - x*r) mod (p-1)
    k_inv = modular_inverse(k, p - 1)
    s = (k_inv * (hash_mod - x * r)) % (p - 1)

    # Jika s = 0, pilih k lain
    if s == 0:
        while s == 0:
            k = random.randint(2, p - 2)
            if extended_gcd(k, p - 1)[0] == 1:
                r = fast_modular_exponentiation(g, k, p)
                k_inv = modular_inverse(k, p - 1)
                s = (k_inv * (hash_mod - x * r)) % (p - 1)

    return {
        'hash_int': hash_int,
        'hash_hex': hash_hex,
        'hash_mod': hash_mod,
        'k': k,
        'r': r,
        's': s
    }


# ============================================================
# Verification Process
# ============================================================

def verify(message, p, g, y, r, s):
    """
    ElGamal Digital Signature - Verification.
    
    1. Hash pesan: h = H(m)
    2. v1 = (y^r * r^s) mod p
    3. v2 = g^(h mod (p-1)) mod p
    4. Jika v1 = v2, signature VALID.
    
    Returns:
        int: v1
        int: v2
        bool: valid
    """
    hash_int, hash_hex = hash_message(message)
    hash_mod = hash_int % (p - 1)

    # v1 = y^r * r^s mod p
    yr = fast_modular_exponentiation(y, r, p)
    rs = fast_modular_exponentiation(r, s, p)
    v1 = (yr * rs) % p

    # v2 = g^h mod p
    v2 = fast_modular_exponentiation(g, hash_mod, p)

    valid = (v1 == v2)

    return v1, v2, valid, hash_mod, hash_hex


# ============================================================
# Program Utama
# ============================================================

def main():
    print("=" * 70)
    print("ELGAMAL DIGITAL SIGNATURE - TUGAS KRIPTOGRAFI")
    print("=" * 70)

    # ============================================================
    # Input Pesan
    # ============================================================
    print("\n" + "-" * 70)
    print("INPUT PESAN")
    print("-" * 70)

    message = input("\nMasukkan pesan: ")
    print(f"\nPesan yang akan ditandatangani: \"{message}\"")

    # ============================================================
    # KEY GENERATION
    # ============================================================
    print("\n" + "=" * 70)
    print("=== KEY GENERATION ===")
    print("=" * 70)

    keys = generate_elgamal_keys()

    print(f"\np         = {keys['p']}")
    print(f"g         = {keys['g']}")
    print(f"x (prv)   = {keys['x']}")
    print(f"y (pub)   = {keys['y']}")

    # Verifikasi: y = g^x mod p
    y_check = fast_modular_exponentiation(keys['g'], keys['x'], keys['p'])
    print(f"\n[Verifikasi] g^x mod p = {y_check}")
    print(f"[Verifikasi] y == g^x mod p ? {'YA' if y_check == keys['y'] else 'TIDAK'}")

    # ============================================================
    # SIGNING
    # ============================================================
    print("\n" + "=" * 70)
    print("=== SIGNING ===")
    print("=" * 70)

    sig = sign(message, keys['p'], keys['g'], keys['x'])

    print(f"\nPesan            = \"{message}\"")
    print(f"Hash (SHA-256)   = {sig['hash_hex']}")
    print(f"Hash (integer)   = {sig['hash_int']}")
    print(f"Hash mod (p-1)   = {sig['hash_int']} mod {keys['p'] - 1}")
    print(f"                 = {sig['hash_mod']}")

    print(f"\nk (acak)         = {sig['k']}")
    print(f"r = g^k mod p    = {sig['r']}")
    print(f"s = k^(-1)*(h - x*r) mod (p-1)")
    k_inv_display = modular_inverse(sig['k'], keys['p'] - 1)
    print(f"  = {k_inv_display} * ({sig['hash_mod']} - {keys['x']} * {sig['r']}) mod {keys['p'] - 1}")
    print(f"  = {sig['s']}")

    # ============================================================
    # VERIFY
    # ============================================================
    print("\n" + "=" * 70)
    print("=== VERIFY ===")
    print("=" * 70)

    v1, v2, valid, hash_mod_v, hash_hex_v = verify(
        message, keys['p'], keys['g'], keys['y'],
        sig['r'], sig['s']
    )

    print(f"\nPesan            = \"{message}\"")
    print(f"Hash (SHA-256)   = {hash_hex_v}")
    print(f"Hash mod (p-1)   = {hash_mod_v}")

    print(f"\nv1 = (y^r * r^s) mod p")
    yr_v = fast_modular_exponentiation(keys['y'], sig['r'], keys['p'])
    rs_v = fast_modular_exponentiation(sig['r'], sig['s'], keys['p'])
    print(f"  y^r mod p      = {yr_v}")
    print(f"  r^s mod p      = {rs_v}")
    print(f"  v1             = {v1}")

    print(f"\nv2 = g^(H(m) mod (p-1)) mod p")
    print(f"  v2             = {v2}")

    print(f"\nStatus           = ", end="")
    if valid:
        print("VALID")
        print(f"  (v1 = v2 = {v1})")
    else:
        print("INVALID")
        print(f"  (v1 = {v1} != v2 = {v2})")

    # ============================================================
    # Uji Integritas
    # ============================================================
    print("\n" + "=" * 70)
    print("=== UJI INTEGRITAS ===")
    print("=" * 70)

    pesan_palsu = message + "0"
    v1_fake, v2_fake, valid_fake, _, _ = verify(
        pesan_palsu, keys['p'], keys['g'], keys['y'],
        sig['r'], sig['s']
    )
    print(f"\nJika pesan diubah: \"{message}\" -> \"{pesan_palsu}\"")
    print(f"  v1                = {v1_fake}")
    print(f"  v2                = {v2_fake}")
    print(f"  Status            = ", end="")
    if valid_fake:
        print("PALSU VALID (integritas gagal!)")
    else:
        print("INVALID (integritas terjaga)")

    print("\n" + "=" * 70)
    print("SELESAI - ElGamal Digital Signature")
    print("=" * 70)


if __name__ == "__main__":
    while True:
        main()
        ulang = input("\nApakah ingin mencoba lagi? (y/n): ").strip().lower()
        if ulang != 'y':
            break
