"""
schnorr_signature.py
Implementasi Schnorr Digital Signature untuk tugas Kriptografi.

Parameter 32-bit:
- p = bilangan prima 32 bit
- q = faktor prima dari p-1
- g = generator subgroup orde q

Signing:
  r = g^k mod p
  e = H(message || r)
  s = (k + x*e) mod q

Verification:
  rv = g^s * y^(-e) mod p
  ev = H(message || rv)
  VALID jika ev == e

TIDAK menggunakan library cryptography.
"""

import random
import hashlib
import sys


# ============================================================
# Fungsi Bantuan Matematika
# ============================================================

def fast_modular_exponentiation(base, exp, mod):
    """Fast modular exponentiation (square-and-multiply)."""
    hasil = 1
    base = base % mod
    while exp > 0:
        if exp & 1:
            hasil = (hasil * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return hasil


def extended_gcd(a, b):
    """Extended Euclidean: return (gcd, x, y) where a*x + b*y = gcd."""
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


def modular_inverse(a, m):
    """Modular inverse a^(-1) mod m, gcd(a, m) must be 1."""
    gcd, x, _ = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError(f"gcd({a}, {m}) = {gcd}, inverse tidak ada")
    return x % m


# ============================================================
# Primality Testing
# ============================================================

PRIMA_KECIL = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
    127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271,
    277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359,
    367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443,
    449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
    547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619,
    631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709, 719,
    727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 821,
    823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911,
    919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997
]


def is_prime(n, k=20):
    """Miller-Rabin primality test."""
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


# ============================================================
# Parameter Generation (32-bit)
# ============================================================

def generate_32bit_prime():
    """
    Menghasilkan bilangan prima acak 32-bit.
    Range: [2^31, 2^32 - 1] = [2147483648, 4294967295]
    """
    while True:
        n = random.randint(2147483648, 4294967295)
        if n % 2 == 0:
            n += 1
        if is_prime(n):
            return n


def find_prime_factors(n):
    """
    Mencari faktor-faktor prima dari n menggunakan trial division.
    Mengembalikan list faktor prima unik.
    """
    factors = []
    temp = n
    for p in PRIMA_KECIL:
        if temp % p == 0:
            factors.append(p)
            while temp % p == 0:
                temp //= p
        if temp == 1:
            break
    if temp > 1:
        factors.append(temp)
    return factors


def generate_parameters():
    """
    Membangkitkan parameter Schnorr:
    1. p = bilangan prima 32-bit
    2. q = faktor prima dari p-1  (pilih yang terbesar)
    3. g = generator subgroup orde q
    
    Metode untuk g:
    Ambil h acak, hitung g = h^((p-1)/q) mod p
    Jika g = 1, ulangi dengan h lain.
    """
    print("  [Proses] Mencari bilangan prima p 32-bit...")

    while True:
        p = generate_32bit_prime()
        factors = find_prime_factors(p - 1)

        # Pilih faktor prima terbesar sebagai q
        if len(factors) > 0:
            q = max(factors)
            # Pastikan q cukup besar (minimal 8-bit untuk keamanan edukasi)
            if q >= 251:
                break

    print(f"  [Proses] p = {p}")
    print(f"  [Proses] Faktor prima p-1: {factors}")
    print(f"  [Proses] q = {q} (faktor prima terbesar)")

    # Cari generator g dengan orde q
    print("  [Proses] Mencari generator g...")
    g = 1
    while g == 1:
        h = random.randint(2, p - 2)
        g = fast_modular_exponentiation(h, (p - 1) // q, p)

    print(f"  [Proses] g = {g}")

    return {'p': p, 'q': q, 'g': g}


def generate_keys(params):
    """
    Membangkitkan pasangan kunci Schnorr.
    
    x = private key (acak, 1 < x < q)
    y = public key = g^x mod p
    """
    x = random.randint(2, params['q'] - 1)
    y = fast_modular_exponentiation(params['g'], x, params['p'])

    return {'x': x, 'y': y}


# ============================================================
# Signing Process
# ============================================================

def sign(message, p, q, g, x):
    """
    Schnorr Digital Signature - Signing.
    
    1. Pilih k acak (1 < k < q)
    2. r = g^k mod p
    3. e = SHA-256(message || r)  (konkatenasi string)
    4. s = (k + x*e) mod q
    """
    # Pilih k acak
    k = random.randint(2, q - 1)

    # r = g^k mod p
    r = fast_modular_exponentiation(g, k, p)

    # e = H(message || r)
    hash_input = message + str(r)
    hash_obj = hashlib.sha256(hash_input.encode('utf-8'))
    hash_hex = hash_obj.hexdigest()
    e = int(hash_hex, 16)

    # s = (k + x*e) mod q
    s = (k + x * e) % q

    return {
        'k': k,
        'r': r,
        'e': e,
        'e_hex': hash_hex,
        's': s,
        'hash_input': hash_input
    }


# ============================================================
# Verification Process
# ============================================================

def verify(message, p, q, g, y, r, e, s):
    """
    Schnorr Digital Signature - Verification.
    
    1. rv = g^s * y^(-e) mod p
       y^(-e) = (y^e)^(-1) mod p  (modular inverse)
    2. ev = SHA-256(message || rv)
    3. VALID jika ev == e
    """
    # rv = g^s * y^(-e) mod p
    gs = fast_modular_exponentiation(g, s, p)

    ye = fast_modular_exponentiation(y, e, p)
    ye_inv = modular_inverse(ye, p)

    rv = (gs * ye_inv) % p

    # ev = H(message || rv)
    hash_input = message + str(rv)
    hash_obj = hashlib.sha256(hash_input.encode('utf-8'))
    hash_hex = hash_obj.hexdigest()
    ev = int(hash_hex, 16)

    # Verifikasi: ev == e
    # Juga verifikasi rv == r (konsistensi internal)
    valid = (ev == e)

    return {
        'rv': rv,
        'ev': ev,
        'ev_hex': hash_hex,
        'valid': valid,
        'hash_input': hash_input
    }


# ============================================================
# Program Utama
# ============================================================

def main():
    print("=" * 70)
    print("SCHNORR DIGITAL SIGNATURE - TUGAS KRIPTOGRAFI")
    print("=" * 70)

    # ============================================================
    # Input Pesan
    # ============================================================
    print("\n" + "-" * 70)
    print("INPUT PESAN")
    print("-" * 70)

    message = input("\nMasukkan pesan: ")
    print(f"\nPesan: \"{message}\"")

    # ============================================================
    # PARAMETERS
    # ============================================================
    print("\n" + "=" * 70)
    print("=== PARAMETERS ===")
    print("=" * 70)

    params = generate_parameters()

    print(f"\np = {params['p']}")
    print(f"q = {params['q']}  (faktor prima dari p-1)")
    print(f"g = {params['g']}")

    # Verifikasi: g^q mod p = 1
    gq = fast_modular_exponentiation(params['g'], params['q'], params['p'])
    print(f"\n[Verifikasi] g^q mod p = {gq}  (harus 1)")

    # ============================================================
    # KEY GENERATION
    # ============================================================
    print("\n" + "=" * 70)
    print("=== KEY GENERATION ===")
    print("=" * 70)

    keys = generate_keys(params)

    print(f"\nPrivate key x = {keys['x']}")
    print(f"Public key  y = {keys['y']}")

    # Verifikasi: y = g^x mod p
    y_check = fast_modular_exponentiation(params['g'], keys['x'], params['p'])
    print(f"[Verifikasi] g^x mod p = {y_check}  {'= y (OK)' if y_check == keys['y'] else '!= y (ERROR)'}")

    # ============================================================
    # SIGNING
    # ============================================================
    print("\n" + "=" * 70)
    print("=== SIGNING ===")
    print("=" * 70)

    sig = sign(message, params['p'], params['q'], params['g'], keys['x'])

    print(f"\nPesan            = \"{message}\"")
    print(f"Hash input       = \"{sig['hash_input']}\"")
    print(f"e = SHA-256(input) = {sig['e_hex']}")
    print(f"e (integer)      = {sig['e']}")

    print(f"\nk (acak)         = {sig['k']}")
    print(f"r = g^k mod p    = {sig['r']}")

    print(f"\nRumus: s = (k + x*e) mod q")
    print(f"         = ({sig['k']} + {keys['x']} * {sig['e']}) mod {params['q']}")
    print(f"         = {sig['s']}")

    # ============================================================
    # VERIFY
    # ============================================================
    print("\n" + "=" * 70)
    print("=== VERIFY ===")
    print("=" * 70)

    ver = verify(
        message, params['p'], params['q'], params['g'],
        keys['y'], sig['r'], sig['e'], sig['s']
    )

    print(f"\nPesan            = \"{message}\"")
    print(f"Hash input       = \"{ver['hash_input']}\"")
    print(f"ev = SHA-256(input) = {ver['ev_hex']}")

    print(f"\nRumus: rv = g^s * y^(-e) mod p")
    gs_v = fast_modular_exponentiation(params['g'], sig['s'], params['p'])
    ye_v = fast_modular_exponentiation(keys['y'], sig['e'], params['p'])
    print(f"  g^s mod p      = {gs_v}")
    print(f"  y^e mod p      = {ye_v}")
    print(f"  (y^e)^(-1)     = {modular_inverse(ye_v, params['p'])}")
    print(f"  rv             = {ver['rv']}")
    print(f"  (cek: r asli   = {sig['r']})")

    print(f"\n  ev             = {ver['ev']}")
    print(f"  e asli         = {sig['e']}")

    # Verifikasi rv == r sebagai cek tambahan
    print(f"\n  rv == r ? {'YA' if ver['rv'] == sig['r'] else 'TIDAK'}")

    print(f"\nStatus           = ", end="")
    if ver['valid']:
        print("VALID")
        print(f"  (ev = e = {ver['ev']})")
    else:
        print("INVALID")
        print(f"  (ev = {ver['ev']} != e = {sig['e']})")

    # ============================================================
    # Uji Integritas
    # ============================================================
    print("\n" + "=" * 70)
    print("=== UJI INTEGRITAS ===")
    print("=" * 70)

    pesan_palsu = message + "0"
    # Verifikasi dengan pesan palsu tapi signature asli
    ver_fake = verify(
        pesan_palsu, params['p'], params['q'], params['g'],
        keys['y'], sig['r'], sig['e'], sig['s']
    )

    print(f"\nPesan asli : \"{message}\"")
    print(f"Pesan palsu: \"{pesan_palsu}\"")
    print(f"  ev (palsu) = {ver_fake['ev']}")
    print(f"  e (asli)   = {sig['e']}")
    print(f"  Status     = ", end="")
    if ver_fake['valid']:
        print("PALSU VALID (integritas gagal!)")
    else:
        print("INVALID (integritas terjaga)")

    print("\n" + "=" * 70)
    print("SELESAI - Schnorr Digital Signature")
    print("=" * 70)


if __name__ == "__main__":
    while True:
        main()
        ulang = input("\nApakah ingin mencoba lagi? (y/n): ").strip().lower()
        if ulang != 'y':
            break
