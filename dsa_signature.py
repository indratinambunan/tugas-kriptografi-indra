"""
dsa_signature.py
Implementasi DSA (Digital Signature Algorithm) untuk tugas Kriptografi.

Menggunakan:
- Bilangan prima 32-bit untuk p
- Bilangan prima q sebagai faktor prima dari p-1
- Generator g untuk subgroup orde q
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
    hasil = 1
    base = base % mod
    while exp > 0:
        if exp & 1:
            hasil = (hasil * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return hasil


def extended_gcd(a, b):
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


def modular_inverse(a, m):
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
    if n < 2:
        return False
    if n in PRIMA_KECIL:
        return True
    for p in PRIMA_KECIL:
        if n % p == 0:
            return False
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


def generate_q_prime(bits=16):
    batas_bawah = 2**(bits - 1)
    batas_atas = 2**bits - 1
    while True:
        n = random.randint(batas_bawah, batas_atas)
        if n % 2 == 0:
            n += 1
        if miller_rabin_test(n):
            return n


# ============================================================
# DSA Parameter Generation
# ============================================================

def generate_dsa_parameters():
    print("  [Proses] Membangkitkan q...")
    q = generate_q_prime(16)
    print(f"  [Proses] q = {q}")

    print("  [Proses] Membangkitkan p (32-bit) dengan p-1 habis dibagi q...")
    p = 0
    while True:
        k = random.randint((2**31) // q, (2**32 - 1) // q)
        p = k * q + 1
        if p >= 2**31 and p <= 2**32 - 1 and p % 2 == 1 and miller_rabin_test(p):
            break
    print(f"  [Proses] p = {p}")
    print(f"  [Proses] (p-1) mod q = {(p-1) % q} (harus 0)")

    print("  [Proses] Mencari generator g...")
    g = find_generator(p, q)
    print(f"  [Proses] g = {g}")

    verif_g = fast_modular_exponentiation(g, q, p)
    print(f"  [Verifikasi] g^q mod p = {verif_g} (harus 1)")

    return {'p': p, 'q': q, 'g': g}


def find_generator(p, q):
    exponent = (p - 1) // q
    for h in range(2, p - 1):
        g = fast_modular_exponentiation(h, exponent, p)
        if g > 1:
            return g
    return 2


# ============================================================
# Key Generation DSA
# ============================================================

def generate_dsa_keys(p, q, g):
    x = random.randint(2, q - 1)
    y = fast_modular_exponentiation(g, x, p)
    return {'x': x, 'y': y}


# ============================================================
# Hash pesan dengan SHA-256
# ============================================================

def hash_message(message):
    hash_obj = hashlib.sha256(message.encode('utf-8'))
    hash_hex = hash_obj.hexdigest()
    hash_int = int(hash_hex, 16)
    return hash_int, hash_hex


# ============================================================
# Signing Process DSA
# ============================================================

def sign(message, p, q, g, x):
    hash_int, hash_hex = hash_message(message)
    hash_mod_q = hash_int % q

    while True:
        k = random.randint(2, q - 1)
        if extended_gcd(k, q)[0] != 1:
            continue
        r = fast_modular_exponentiation(g, k, p) % q
        if r == 0:
            continue
        k_inv = modular_inverse(k, q)
        s = (k_inv * (hash_mod_q + x * r)) % q
        if s == 0:
            continue
        break

    return {
        'hash_int': hash_int,
        'hash_hex': hash_hex,
        'hash_mod_q': hash_mod_q,
        'k': k,
        'r': r,
        's': s
    }


# ============================================================
# Verification Process DSA
# ============================================================

def verify(message, p, q, g, y, r, s):
    hash_int, hash_hex = hash_message(message)
    hash_mod_q = hash_int % q

    w = modular_inverse(s, q)
    u1 = (hash_mod_q * w) % q
    u2 = (r * w) % q

    gu1 = fast_modular_exponentiation(g, u1, p)
    yu2 = fast_modular_exponentiation(y, u2, p)
    v = ((gu1 * yu2) % p) % q

    valid = (v == r)

    return {
        'w': w,
        'u1': u1,
        'u2': u2,
        'v': v,
        'valid': valid,
        'hash_hex': hash_hex,
        'hash_mod_q': hash_mod_q
    }


# ============================================================
# Program Utama
# ============================================================

def main():
    print("=" * 70)
    print("DSA (DIGITAL SIGNATURE ALGORITHM) - TUGAS KRIPTOGRAFI")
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
    # PARAMETER GENERATION
    # ============================================================
    print("\n" + "=" * 70)
    print("=== PARAMETERS ===")
    print("=" * 70)

    params = generate_dsa_parameters()
    p = params['p']
    q = params['q']
    g = params['g']

    print(f"\np = {p}")
    print(f"q = {q}")
    print(f"g = {g}")

    # ============================================================
    # KEY GENERATION
    # ============================================================
    print("\n" + "=" * 70)
    print("=== KEY GENERATION ===")
    print("=" * 70)

    keys = generate_dsa_keys(p, q, g)
    x = keys['x']
    y = keys['y']

    print(f"\nprivate key x = {x}")
    print(f"public key  y = {y}")

    # Verifikasi y = g^x mod p
    y_check = fast_modular_exponentiation(g, x, p)
    print(f"\n[Verifikasi] g^x mod p = {y_check}")
    print(f"[Verifikasi] y == g^x mod p ? {'YA' if y_check == y else 'TIDAK'}")

    # ============================================================
    # SIGNING
    # ============================================================
    print("\n" + "=" * 70)
    print("=== SIGNING ===")
    print("=" * 70)

    sig = sign(message, p, q, g, x)

    print(f"\nmessage   = \"{message}\"")
    print(f"hash      = {sig['hash_hex']}")
    print(f"hash mod q = {sig['hash_mod_q']}")
    print(f"k         = {sig['k']}")
    print(f"r         = {sig['r']}")
    print(f"s         = {sig['s']}")

    # Detail perhitungan s
    k_inv_display = modular_inverse(sig['k'], q)
    print(f"\nDetail s:")
    print(f"  k^(-1) mod q = {k_inv_display}")
    print(f"  s = k^(-1) * (H(m) + x*r) mod q")
    print(f"    = {k_inv_display} * ({sig['hash_mod_q']} + {x} * {sig['r']}) mod {q}")
    print(f"    = {sig['s']}")

    # ============================================================
    # VERIFY
    # ============================================================
    print("\n" + "=" * 70)
    print("=== VERIFY ===")
    print("=" * 70)

    ver = verify(message, p, q, g, y, sig['r'], sig['s'])

    print(f"\nw  = s^(-1) mod q = {ver['w']}")
    print(f"u1 = H(m) * w mod q = {ver['u1']}")
    print(f"u2 = r * w mod q = {ver['u2']}")

    # Detail v
    gu1_v = fast_modular_exponentiation(g, ver['u1'], p)
    yu2_v = fast_modular_exponentiation(y, ver['u2'], p)
    print(f"\nv  = ((g^u1 * y^u2) mod p) mod q")
    print(f"  g^u1 mod p = {gu1_v}")
    print(f"  y^u2 mod p = {yu2_v}")
    print(f"  (g^u1 * y^u2) mod p = {(gu1_v * yu2_v) % p}")
    print(f"  v         = {ver['v']}")
    print(f"  r         = {sig['r']}")

    print(f"\nStatus = ", end="")
    if ver['valid']:
        print("VALID (v = r)")
    else:
        print("INVALID (v != r)")

    # ============================================================
    # Uji Integritas
    # ============================================================
    print("\n" + "=" * 70)
    print("=== UJI INTEGRITAS ===")
    print("=" * 70)

    pesan_palsu = message + "0"
    ver_fake = verify(pesan_palsu, p, q, g, y, sig['r'], sig['s'])

    print(f"\nPesan asli  : \"{message}\"")
    print(f"Pesan ubah  : \"{pesan_palsu}\"")
    print(f"Hash asli   : {sig['hash_hex']}")
    print(f"Hash ubah   : {ver_fake['hash_hex']}")
    print(f"v           = {ver_fake['v']}")
    print(f"r           = {sig['r']}")
    print(f"Status      = ", end="")
    if ver_fake['valid']:
        print("PALSU VALID (integritas gagal!)")
    else:
        print("INVALID (integritas terjaga)")

    print("\n" + "=" * 70)
    print("SELESAI - DSA Digital Signature")
    print("=" * 70)


if __name__ == "__main__":
    while True:
        main()
        ulang = input("\nApakah ingin mencoba lagi? (y/n): ").strip().lower()
        if ulang != 'y':
            break
