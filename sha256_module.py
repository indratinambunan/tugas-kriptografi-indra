"""
sha256_module.py
Modul implementasi manual SHA-256 - Bagian Preprocessing & Message Schedule

Algoritma SHA-256 (Secure Hash Algorithm 256-bit)
Standar: FIPS PUB 180-4

Modul ini mengimplementasikan:
1. Konversi string ke biner
2. Padding SHA-256
3. Pembentukan blok 512-bit
4. Message Schedule (W0 - W17)
5. Detail perhitungan W16 dan W17

Fungsi-fungsi SHA-256 internal yang diimplementasikan:
- ROTR  : Right Rotation (rotasi ke kanan)
- SHR   : Right Shift (geser ke kanan)
- sigma0: σ0 kecil (digunakan dalam message schedule)
- sigma1: σ1 kecil (digunakan dalam message schedule)
"""


# ============================================================
# Fungsi Bantuan (Helper Functions) - Operasi Bit 32-bit
# ============================================================

def rotr(x, n):
    """
    ROTR (Right Rotation / Circular Right Shift)
    Memutar bit x ke kanan sebanyak n posisi.
    Bit yang keluar dari ujung kanan masuk kembali ke ujung kiri.
    
    Contoh: ROTR(0b11001100, 2) = 0b00110011
    """
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def shr(x, n):
    """
    SHR (Right Shift)
    Menggeser bit x ke kanan sebanyak n posisi.
    Bit di kiri diisi dengan 0. Bit yang keluar di ujung kanan hilang.
    
    Contoh: SHR(0b11001100, 2) = 0b00110011
    """
    return x >> n


def sigma0(x):
    """
    σ0 (sigma0 kecil) - Digunakan dalam Message Schedule untuk W16-W63
    
    σ0(x) = ROTR(x, 7)  XOR  ROTR(x, 18)  XOR  SHR(x, 3)
    
    Fungsi ini mencampur bit-bit dari x dengan memutar dan menggeser,
    lalu menggabungkannya dengan XOR.
    """
    return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3)


def sigma1(x):
    """
    σ1 (sigma1 kecil) - Digunakan dalam Message Schedule untuk W16-W63
    
    σ1(x) = ROTR(x, 17)  XOR  ROTR(x, 19)  XOR  SHR(x, 10)
    """
    return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10)


# ============================================================
# Konversi String ke Biner
# ============================================================

def string_ke_bits(teks):
    """
    Mengubah string menjadi representasi bit biner.
    
    Algoritma:
    1. Encode string ke bytes menggunakan UTF-8
    2. Setiap byte diubah menjadi 8 bit
    3. Semua bit digabung menjadi satu array
    
    Args:
        teks: String input (misal: "BudiSantoso12345678")
    
    Returns:
        List of int (0/1): Representasi bit dari string
        int: Panjang pesan asli dalam bit
    """
    bytes_data = teks.encode('utf-8')
    bits = []
    for byte in bytes_data:
        # Ubah setiap byte menjadi 8 bit MSB-first
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    
    panjang_bit = len(bits)
    return bits, panjang_bit


# ============================================================
# Padding SHA-256
# ============================================================

def sha256_padding(bits, panjang_asli):
    """
    Melakukan padding sesuai standar SHA-256.
    
    Aturan padding:
    1. Tambahkan bit '1' di akhir pesan
    2. Tambahkan bit '0' sebanyak k, dimana:
       (panjang_asli + 1 + k) ≡ 448 (mod 512)
       Artinya: sisa setelah ditambah '1' harus 448 mod 512
    3. Tambahkan panjang pesan asli dalam 64-bit big-endian
    
    Args:
        bits: List of int (0/1) - bit pesan asli
        panjang_asli: Panjang pesan asli dalam bit
    
    Returns:
        List of int (0/1): Pesan setelah padding (kelipatan 512 bit)
        dict: Informasi padding untuk ditampilkan
    """
    info_padding = {}
    
    # Step 1: Tambahkan bit '1'
    bits_padded = bits[:]
    bits_padded.append(1)
    jumlah_setelah_satu = len(bits_padded)
    
    # Step 2: Hitung jumlah bit 0 yang diperlukan
    # (panjang_asli + 1 + k) % 512 == 448
    # k = (448 - (panjang_asli + 1)) % 512
    # Tapi kita pakai modulo positif: (448 - (len(bits) + 1 + 64)) mod 512
    # Karena 64 bit terakhir untuk panjang, maka target sisa = 448
    k = (448 - (panjang_asli + 1) % 512) % 512
    if k < 0:
        k += 512
    
    # Tambahkan bit '0' sebanyak k
    for _ in range(k):
        bits_padded.append(0)
    jumlah_setelah_zero = len(bits_padded)
    
    # Step 3: Tambahkan panjang asli dalam 64-bit big-endian
    for i in range(63, -1, -1):
        bits_padded.append((panjang_asli >> i) & 1)
    
    info_padding = {
        'panjang_asli_bit': panjang_asli,
        'panjang_asli_byte': (panjang_asli + 7) // 8,
        'bit_satu': 1,
        'jumlah_bit_zero': k,
        'panjang_padded_bit': len(bits_padded),
        'jumlah_blok': len(bits_padded) // 512
    }
    
    return bits_padded, info_padding


# ============================================================
# Parse Blok 512-bit menjadi 16 Words (Masing-masing 32-bit)
# ============================================================

def bits_ke_words(blok_512):
    """
    Mengubah blok 512-bit menjadi 16 word (masing-masing 32-bit).
    
    Blok 512-bit dipecah menjadi 16 bagian @ 32-bit.
    Setiap word adalah 32-bit big-endian (MSB first).
    
    Args:
        blok_512: List of int (0/1) - satu blok 512 bit
    
    Returns:
        List of int: 16 word 32-bit (W0 - W15)
    """
    words = []
    for i in range(16):
        word = 0
        start = i * 32
        for j in range(32):
            word = (word << 1) | blok_512[start + j]
        words.append(word)
    return words


# ============================================================
# Message Schedule - Perhitungan W16 dan W17 dengan Detail
# ============================================================

def hitung_word_baru(w, indeks, detail=True):
    """
    Menghitung word baru dalam Message Schedule.
    
    Rumus: W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]
    
    Semua operasi penjumlahan dilakukan modulo 2^32.
    
    Args:
        w: List of int - word yang sudah ada (W0 sampai W[t-1])
        indeks: Index word yang akan dihitung
    
    Returns:
        int: Nilai word baru
        dict: Detail perhitungan (jika detail=True)
    """
    t = indeks
    
    # Ambil word-word yang diperlukan
    w_t2  = w[t - 2]   # W[t-2]
    w_t7  = w[t - 7]   # W[t-7]
    w_t15 = w[t - 15]  # W[t-15]
    w_t16 = w[t - 16]  # W[t-16]
    
    # Hitung sigma0(W[t-15]) dan sigma1(W[t-2])
    s1 = sigma1(w_t2)   # σ1(W[t-2])
    s0 = sigma0(w_t15)  # σ0(W[t-15])
    
    # Jumlahkan semua: σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]
    hasil = (s1 + w_t7 + s0 + w_t16) & 0xFFFFFFFF
    
    if detail:
        detail_info = {
            'indeks': t,
            'w_t2':  {'nilai': w_t2,  'desk': f'W[{t-2}]'},
            'w_t7':  {'nilai': w_t7,  'desk': f'W[{t-7}]'},
            'w_t15': {'nilai': w_t15, 'desk': f'W[{t-15}]'},
            'w_t16': {'nilai': w_t16, 'desk': f'W[{t-16}]'},
            'sigma1_w_t2':  {'nilai': s1, 'desk': f'sigma1(W[{t-2}])'},
            'sigma0_w_t15': {'nilai': s0, 'desk': f'sigma0(W[{t-15}])'},
            'hasil': hasil,
            'rumus': f'W[{t}] = sigma1(W[{t-2}]) + W[{t-7}] + sigma0(W[{t-15}]) + W[{t-16}]'
        }
        return hasil, detail_info
    
    return hasil


def message_schedule(blok_512):
    """
    Membentuk Message Schedule lengkap dari blok 512-bit.
    
    Message Schedule terdiri dari 64 word (W0 - W63).
    - W0 - W15: Langsung dari blok 512-bit
    - W16 - W63: Dihitung dengan rumus:
      W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]
    
    Args:
        blok_512: List of int (0/1) - satu blok 512 bit
    
    Returns:
        List of int: 64 word (W0 - W63)
        List of dict: Detail perhitungan untuk setiap word
    """
    # Step 1: Parse blok menjadi 16 word awal
    w = bits_ke_words(blok_512)
    
    # Step 2: Hitung W16 - W63
    detail_words = []
    for i in range(16, 64):
        word_baru, detail = hitung_word_baru(w, i, detail=True)
        w.append(word_baru)
        detail_words.append(detail)
    
    return w, detail_words


# ============================================================
# SHA-256 Constants (K) - 64 Constant Words
# ============================================================
# K[0..63] adalah 32-bit pertama dari bagian pecahan akar pangkat tiga
# (cube root) dari 64 bilangan prima pertama.
#
# Sumber: FIPS PUB 180-4

K256 = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
]


# ============================================================
# Fungsi Compression Function SHA-256
# ============================================================

def SIGMA0_besar(x):
    """
    Sigma0 besar (capital Sigma 0) - Digunakan dalam Compression Function.

    Σ0(x) = ROTR(x, 2) XOR ROTR(x, 13) XOR ROTR(x, 22)

    Berbeda dengan sigma0 kecil (digunakan di Message Schedule).
    """
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)


def SIGMA1_besar(x):
    """
    Sigma1 besar (capital Sigma 1) - Digunakan dalam Compression Function.

    Σ1(x) = ROTR(x, 6) XOR ROTR(x, 11) XOR ROTR(x, 25)
    """
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)


def Ch(x, y, z):
    """
    Ch (Choice) - Fungsi pemilihan bit.

    Ch(x, y, z) = (x AND y) XOR ((NOT x) AND z)

    Untuk setiap posisi bit:
    - Jika bit x = 1, pilih bit dari y
    - Jika bit x = 0, pilih bit dari z
    """
    return (x & y) ^ ((~x & 0xFFFFFFFF) & z)


def Maj(x, y, z):
    """
    Maj (Majority) - Fungsi mayoritas.

    Maj(x, y, z) = (x AND y) XOR (x AND z) XOR (y AND z)

    Untuk setiap posisi bit, pilih nilai yang muncul paling banyak
    (mayoritas) dari x, y, z.
    """
    return (x & y) ^ (x & z) ^ (y & z)


def inisialisasi_hash():
    """
    Inisialisasi 8 register awal SHA-256 (H0 - H7).

    Nilai-nilai ini adalah 32-bit pertama dari bagian pecahan akar
    pangkat dua (square root) dari 8 bilangan prima pertama.

    H0 = 0x6A09E667  (sqrt(2))
    H1 = 0xBB67AE85  (sqrt(3))
    H2 = 0x3C6EF372  (sqrt(5))
    H3 = 0xA54FF53A  (sqrt(7))
    H4 = 0x510E527F  (sqrt(11))
    H5 = 0x9B05688C  (sqrt(13))
    H6 = 0x1F83D9AB  (sqrt(17))
    H7 = 0x5BE0CD19  (sqrt(19))
    """
    return [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]


def compression_function(w, hash_init, K=K256):
    """
    Compression Function SHA-256.

    Tahap inti dari algoritma SHA-256.
    Menerima message schedule (64 word) dan hash awal (8 register),
    menghasilkan hash baru setelah 64 iterasi kompresi.

    Setiap iterasi i (0..63) melakukan:
    1. Hitung temp1 = h + S1(e) + Ch(e,f,g) + K[i] + W[i]
    2. Hitung temp2 = S0(a) + Maj(a,b,c)
    3. Update working variables: a,b,c,d,e,f,g,h

    Args:
        w: List of 64 word (W[0] - W[63]) dari message schedule
        hash_init: List of 8 hash awal (h0 - h7)
        K: List of 64 konstanta K[0..63]

    Returns:
        list: Hash baru (8 register setelah kompresi)
        list: Detail perhitungan setiap iterasi (0..63)
    """
    # Inisialisasi working variables dari hash_init
    a, b, c, d, e, f, g, h = hash_init

    detail_iterasi = []

    for i in range(64):
        state_sebelum = {
            'a': a, 'b': b, 'c': c, 'd': d,
            'e': e, 'f': f, 'g': g, 'h': h
        }

        S1 = SIGMA1_besar(e)
        ch_val = Ch(e, f, g)
        temp1 = (h + S1 + ch_val + K[i] + w[i]) & 0xFFFFFFFF

        S0 = SIGMA0_besar(a)
        maj_val = Maj(a, b, c)
        temp2 = (S0 + maj_val) & 0xFFFFFFFF

        detail = {
            'i': i,
            'sebelum': state_sebelum,
            'S1': S1,
            'ch': ch_val,
            'temp1': temp1,
            'S0': S0,
            'maj': maj_val,
            'temp2': temp2,
            'K': K[i],
            'W': w[i]
        }

        # Update working variables
        h = g
        g = f
        f = e
        e = (d + temp1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & 0xFFFFFFFF

        detail['sesudah'] = {
            'a': a, 'b': b, 'c': c, 'd': d,
            'e': e, 'f': f, 'g': g, 'h': h
        }

        detail_iterasi.append(detail)

    hash_baru = [
        (hash_init[0] + a) & 0xFFFFFFFF,
        (hash_init[1] + b) & 0xFFFFFFFF,
        (hash_init[2] + c) & 0xFFFFFFFF,
        (hash_init[3] + d) & 0xFFFFFFFF,
        (hash_init[4] + e) & 0xFFFFFFFF,
        (hash_init[5] + f) & 0xFFFFFFFF,
        (hash_init[6] + g) & 0xFFFFFFFF,
        (hash_init[7] + h) & 0xFFFFFFFF,
    ]

    return hash_baru, detail_iterasi


# ============================================================
# Fungsi Utilitas untuk Tampilan
# ============================================================

def bits_ke_hex(bits):
    """Mengubah list bit menjadi string heksadesimal."""
    hex_str = ""
    for i in range(0, len(bits), 4):
        nibble = 0
        for j in range(4):
            if i + j < len(bits):
                nibble = (nibble << 1) | bits[i + j]
        hex_str += hex(nibble)[2:]
    return hex_str.upper()


def word_ke_hex(word):
    """Mengubah nilai word 32-bit ke format hex 8 digit."""
    return f"0x{word:08X}"


def word_ke_biner(word):
    """Mengubah nilai word 32-bit ke format biner 32 digit."""
    return f"{word:032b}"


# ============================================================
# Fungsi untuk Mendapatkan Detail Perhitungan W16 dan W17
# ============================================================

def get_detail_perhitungan_w16_w17(blok_512):
    """
    Fungsi utama untuk mendapatkan detail perhitungan W16 dan W17
    beserta seluruh informasi preprocessing.
    
    Returns:
        dict: Seluruh informasi untuk ditampilkan
    """
    return message_schedule(blok_512)


# ============================================================
# Fungsi Tampilan Detail Iterasi Compression Function
# ============================================================

def tampilkan_iterasi(detail, nomor_iterasi):
    """
    Menampilkan detail perhitungan satu iterasi compression function SHA-256.

    Menampilkan:
    - Nilai a,b,c,d,e,f,g,h sebelum iterasi
    - Perhitungan S1, ch, temp1
    - Perhitungan S0, maj, temp2
    - Update working variables
    - Nilai a,b,c,d,e,f,g,h sesudah iterasi
    """
    print(f"\n{'=' * 70}")
    print(f"ITERASI {nomor_iterasi} (i = {detail['i']})")
    print(f"{'=' * 70}")

    # State sebelum iterasi
    print(f"\n--- Sebelum Iterasi {nomor_iterasi} ---")
    for var in ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']:
        print(f"  {var} = {word_ke_hex(detail['sebelum'][var])}")

    # Perhitungan temp1
    print(f"\n--- Menghitung temp1 ---")
    print(f"  S1 = ROTR(e,6) XOR ROTR(e,11) XOR ROTR(e,25)")
    e_val = detail['sebelum']['e']
    r6  = rotr(e_val, 6)
    r11 = rotr(e_val, 11)
    r25 = rotr(e_val, 25)
    print(f"    ROTR(e, 6)  = {word_ke_hex(r6)}")
    print(f"    ROTR(e, 11) = {word_ke_hex(r11)}")
    print(f"    ROTR(e, 25) = {word_ke_hex(r25)}")
    print(f"    S1          = {word_ke_hex(detail['S1'])}")

    print(f"\n  ch = (e AND f) XOR ((NOT e) AND g)")
    print(f"    e           = {word_ke_hex(detail['sebelum']['e'])}")
    print(f"    f           = {word_ke_hex(detail['sebelum']['f'])}")
    print(f"    g           = {word_ke_hex(detail['sebelum']['g'])}")
    print(f"    e AND f     = {word_ke_hex(detail['sebelum']['e'] & detail['sebelum']['f'])}")
    not_e = (~detail['sebelum']['e']) & 0xFFFFFFFF
    print(f"    NOT e       = {word_ke_hex(not_e)}")
    print(f"    (NOT e) AND g = {word_ke_hex(not_e & detail['sebelum']['g'])}")
    print(f"    ch          = {word_ke_hex(detail['ch'])}")

    print(f"\n  temp1 = h + S1 + ch + K[{detail['i']}] + W[{detail['i']}]")
    print(f"    h           = {word_ke_hex(detail['sebelum']['h'])}")
    print(f"    S1          = {word_ke_hex(detail['S1'])}")
    print(f"    ch          = {word_ke_hex(detail['ch'])}")
    print(f"    K[{detail['i']:2d}]        = {word_ke_hex(detail['K'])}")
    print(f"    W[{detail['i']:2d}]        = {word_ke_hex(detail['W'])}")
    print(f"    {'-' * 45}")
    print(f"    temp1       = {word_ke_hex(detail['temp1'])}")

    # Perhitungan temp2
    print(f"\n--- Menghitung temp2 ---")
    print(f"  S0 = ROTR(a,2) XOR ROTR(a,13) XOR ROTR(a,22)")
    a_val = detail['sebelum']['a']
    r2  = rotr(a_val, 2)
    r13 = rotr(a_val, 13)
    r22 = rotr(a_val, 22)
    print(f"    ROTR(a, 2)  = {word_ke_hex(r2)}")
    print(f"    ROTR(a, 13) = {word_ke_hex(r13)}")
    print(f"    ROTR(a, 22) = {word_ke_hex(r22)}")
    print(f"    S0          = {word_ke_hex(detail['S0'])}")

    print(f"\n  maj = (a AND b) XOR (a AND c) XOR (b AND c)")
    print(f"    a           = {word_ke_hex(detail['sebelum']['a'])}")
    print(f"    b           = {word_ke_hex(detail['sebelum']['b'])}")
    print(f"    c           = {word_ke_hex(detail['sebelum']['c'])}")
    print(f"    a AND b     = {word_ke_hex(detail['sebelum']['a'] & detail['sebelum']['b'])}")
    print(f"    a AND c     = {word_ke_hex(detail['sebelum']['a'] & detail['sebelum']['c'])}")
    print(f"    b AND c     = {word_ke_hex(detail['sebelum']['b'] & detail['sebelum']['c'])}")
    print(f"    maj         = {word_ke_hex(detail['maj'])}")

    print(f"\n  temp2 = S0 + maj")
    print(f"    S0          = {word_ke_hex(detail['S0'])}")
    print(f"    maj         = {word_ke_hex(detail['maj'])}")
    print(f"    {'-' * 45}")
    print(f"    temp2       = {word_ke_hex(detail['temp2'])}")

    # Update working variables
    print(f"\n--- Update Working Variables ---")
    print(f"  h = g           = {word_ke_hex(detail['sesudah']['h'])}")
    print(f"  g = f           = {word_ke_hex(detail['sesudah']['g'])}")
    print(f"  f = e           = {word_ke_hex(detail['sesudah']['f'])}")
    d_plus_temp1 = (detail['sebelum']['d'] + detail['temp1']) & 0xFFFFFFFF
    print(f"  e = d + temp1   = {word_ke_hex(detail['sebelum']['d'])} + {word_ke_hex(detail['temp1'])} = {word_ke_hex(d_plus_temp1)}")
    print(f"  d = c           = {word_ke_hex(detail['sesudah']['d'])}")
    print(f"  c = b           = {word_ke_hex(detail['sesudah']['c'])}")
    print(f"  b = a           = {word_ke_hex(detail['sesudah']['b'])}")
    a_baru = (detail['temp1'] + detail['temp2']) & 0xFFFFFFFF
    print(f"  a = temp1+temp2 = {word_ke_hex(detail['temp1'])} + {word_ke_hex(detail['temp2'])} = {word_ke_hex(a_baru)}")

    print(f"\n--- Sesudah Iterasi {nomor_iterasi} ---")
    for var in ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']:
        print(f"  {var} = {word_ke_hex(detail['sesudah'][var])}")


# ============================================================
# Main - untuk testing langsung
# ============================================================

def _main():
    print("=" * 70)
    print("SHA-256 - PREPROCESSING & MESSAGE SCHEDULE")
    print("=" * 70)
    
    # Input contoh
    nama = input("\nMasukkan Nama Lengkap: ")
    nim = input("Masukkan NIM: ")
    input_string = nama + nim
    
    print(f"\nInput string: \"{input_string}\"")
    print(f"Panjang string: {len(input_string)} karakter")
    print()
    
    # ============================================================
    # STEP 1: Konversi string ke bit
    # ============================================================
    print("-" * 70)
    print("STEP 1: KONVERSI STRING KE BINER")
    print("-" * 70)
    
    bits, panjang_bit = string_ke_bits(input_string)
    print(f"Panjang pesan asli: {panjang_bit} bit = {panjang_bit // 8} bytes")
    print(f"\nRepresentasi biner ({len(bits)} bit):")
    
    # Tampilkan dalam format hex dan biner per byte
    bytes_data = input_string.encode('utf-8')
    print("\nByte breakdown:")
    print(f"{'Index':<8} {'Char':<8} {'Hex':<10} {'Binary':<35}")
    print("-" * 65)
    for i, byte in enumerate(bytes_data):
        char = chr(byte) if 32 <= byte <= 126 else '?'
        print(f"{i:<8} {char:<8} 0x{byte:02X}     {byte:08b}")
    
    print()
    
    # ============================================================
    # STEP 2: Padding SHA-256
    # ============================================================
    print("-" * 70)
    print("STEP 2: PADDING SHA-256")
    print("-" * 70)
    
    bits_padded, info_pad = sha256_padding(bits, panjang_bit)
    
    print(f"\nPanjang pesan asli: {panjang_bit} bit")
    print(f"Ditambahkan bit '1' : 1 bit")
    print(f"Ditambahkan bit '0' : {info_pad['jumlah_bit_zero']} bit")
    print(f"Ditambahkan panjang  : 64 bit")
    print(f"Total panjang setelah padding: {info_pad['panjang_padded_bit']} bit")
    print(f"Total panjang setelah padding: {info_pad['panjang_padded_bit'] // 8} bytes")
    print(f"Jumlah blok 512-bit : {info_pad['jumlah_blok']}")
    
    # Tampilkan bit padding dalam hex
    print(f"\nPesan setelah padding (dalam hex):")
    bit_str = ''.join(str(b) for b in bits_padded)
    hex_len = len(bit_str) // 4
    hex_str = bits_ke_hex(bits_padded)
    for i in range(0, len(hex_str), 64):
        print(f"  {i*4:4d} - {(i+64)*4:4d}: {hex_str[i:i+64]}")
    
    print()
    
    # ============================================================
    # STEP 3: Blok 512-bit
    # ============================================================
    print("-" * 70)
    print("STEP 3: BLOK 512-BIT")
    print("-" * 70)
    
    jumlah_blok = len(bits_padded) // 512
    for blok_ke in range(jumlah_blok):
        start = blok_ke * 512
        blok = bits_padded[start:start + 512]
        
        print(f"\nBlok ke-{blok_ke + 1} dari {jumlah_blok}:")
        bit_str_blok = ''.join(str(b) for b in blok)
        hex_blok = bits_ke_hex(blok)
        for i in range(0, len(hex_blok), 64):
            print(f"  {i*4:4d} - {(i+64)*4:4d}: {hex_blok[i:i+64]}")
    
    print()
    
    # ============================================================
    # STEP 4: Message Schedule (W0 - W15)
    # ============================================================
    print("-" * 70)
    print("STEP 4: MESSAGE SCHEDULE - W0 SAMPAI W15")
    print("-" * 70)
    
    if jumlah_blok > 0:
        blok = bits_padded[0:512]
        w, detail_w = message_schedule(blok)
        
        print(f"\nW0 - W15 (langsung dari blok 512-bit):")
        print("-" * 65)
        print(f"{'Word':<8} {'Hex':<12} {'Binary':<36}")
        print("-" * 65)
        for i in range(16):
            print(f"W[{i:<2}]   {word_ke_hex(w[i]):<12} {word_ke_biner(w[i])}")
    
    print()
    
    # ============================================================
    # STEP 5: Perhitungan W16 (Detail)
    # ============================================================
    print("-" * 70)
    print("STEP 5: PERHITUNGAN W16")
    print("-" * 70)
    
    if len(detail_w) >= 1:
        d = detail_w[0]  # W16 (index 0 dari detail, karena W16 adalah word ke-16 yang dihitung)
        
        print(f"\nRumus: {d['rumus']}")
        print()
        
        # Tampilkan nilai yang digunakan
        print("Nilai-nilai yang digunakan:")
        for key in ['w_t2', 'w_t7', 'w_t15', 'w_t16']:
            item = d[key]
            print(f"  {item['desk']:10} = {word_ke_hex(item['nilai']):12} = {word_ke_biner(item['nilai'])}")
        
        print()
        print("Perhitungan:")
        print(f"  sigma1({d['w_t2']['desk']:8}) = ROTR({word_ke_hex(d['w_t2']['nilai'])}, 17) XOR ROTR({word_ke_hex(d['w_t2']['nilai'])}, 19) XOR SHR({word_ke_hex(d['w_t2']['nilai'])}, 10)")
        
        # Detail sigma1
        rot17 = rotr(d['w_t2']['nilai'], 17)
        rot19 = rotr(d['w_t2']['nilai'], 19)
        shr10 = shr(d['w_t2']['nilai'], 10)
        print(f"    ROTR(..., 17) = {word_ke_hex(rot17)} = {word_ke_biner(rot17)}")
        print(f"    ROTR(..., 19) = {word_ke_hex(rot19)} = {word_ke_biner(rot19)}")
        print(f"    SHR( ..., 10) = {word_ke_hex(shr10)} = {word_ke_biner(shr10)}")
        print(f"    XOR ketiganya = {word_ke_hex(d['sigma1_w_t2']['nilai'])} = {word_ke_biner(d['sigma1_w_t2']['nilai'])}")
        
        print()
        print(f"  sigma0({d['w_t15']['desk']:7}) = ROTR({word_ke_hex(d['w_t15']['nilai'])}, 7) XOR ROTR({word_ke_hex(d['w_t15']['nilai'])}, 18) XOR SHR({word_ke_hex(d['w_t15']['nilai'])}, 3)")
        
        # Detail sigma0
        rot7  = rotr(d['w_t15']['nilai'], 7)
        rot18 = rotr(d['w_t15']['nilai'], 18)
        shr3  = shr(d['w_t15']['nilai'], 3)
        print(f"    ROTR(...,  7) = {word_ke_hex(rot7)} = {word_ke_biner(rot7)}")
        print(f"    ROTR(..., 18) = {word_ke_hex(rot18)} = {word_ke_biner(rot18)}")
        print(f"    SHR( ...,  3) = {word_ke_hex(shr3)} = {word_ke_biner(shr3)}")
        print(f"    XOR ketiganya = {word_ke_hex(d['sigma0_w_t15']['nilai'])} = {word_ke_biner(d['sigma0_w_t15']['nilai'])}")
        
        print()
        print("Penjumlahan (mod 2^32):")
        print(f"  sigma1(W14)  = {word_ke_hex(d['sigma1_w_t2']['nilai'])}")
        print(f"  W9           = {word_ke_hex(d['w_t7']['nilai'])}")
        print(f"  sigma0(W1)   = {word_ke_hex(d['sigma0_w_t15']['nilai'])}")
        print(f"  W0           = {word_ke_hex(d['w_t16']['nilai'])}")
        print(f"  {'-' * 45}")
        print(f"  W[16]        = {word_ke_hex(d['hasil'])} = {word_ke_biner(d['hasil'])}")
    
    print()
    
    # ============================================================
    # STEP 6: Perhitungan W17 (Detail)
    # ============================================================
    print("-" * 70)
    print("STEP 6: PERHITUNGAN W17")
    print("-" * 70)
    
    if len(detail_w) >= 2:
        d = detail_w[1]  # W17
        
        print(f"\nRumus: {d['rumus']}")
        print()
        
        print("Nilai-nilai yang digunakan:")
        for key in ['w_t2', 'w_t7', 'w_t15', 'w_t16']:
            item = d[key]
            print(f"  {item['desk']:10} = {word_ke_hex(item['nilai']):12} = {word_ke_biner(item['nilai'])}")
        
        print()
        print("Perhitungan:")
        print(f"  sigma1({d['w_t2']['desk']:8}) = ROTR({word_ke_hex(d['w_t2']['nilai'])}, 17) XOR ROTR({word_ke_hex(d['w_t2']['nilai'])}, 19) XOR SHR({word_ke_hex(d['w_t2']['nilai'])}, 10)")
        
        rot17 = rotr(d['w_t2']['nilai'], 17)
        rot19 = rotr(d['w_t2']['nilai'], 19)
        shr10 = shr(d['w_t2']['nilai'], 10)
        print(f"    ROTR(..., 17) = {word_ke_hex(rot17)} = {word_ke_biner(rot17)}")
        print(f"    ROTR(..., 19) = {word_ke_hex(rot19)} = {word_ke_biner(rot19)}")
        print(f"    SHR( ..., 10) = {word_ke_hex(shr10)} = {word_ke_biner(shr10)}")
        print(f"    XOR ketiganya = {word_ke_hex(d['sigma1_w_t2']['nilai'])} = {word_ke_biner(d['sigma1_w_t2']['nilai'])}")
        
        print()
        print(f"  sigma0({d['w_t15']['desk']:7}) = ROTR({word_ke_hex(d['w_t15']['nilai'])}, 7) XOR ROTR({word_ke_hex(d['w_t15']['nilai'])}, 18) XOR SHR({word_ke_hex(d['w_t15']['nilai'])}, 3)")
        
        rot7  = rotr(d['w_t15']['nilai'], 7)
        rot18 = rotr(d['w_t15']['nilai'], 18)
        shr3  = shr(d['w_t15']['nilai'], 3)
        print(f"    ROTR(...,  7) = {word_ke_hex(rot7)} = {word_ke_biner(rot7)}")
        print(f"    ROTR(..., 18) = {word_ke_hex(rot18)} = {word_ke_biner(rot18)}")
        print(f"    SHR( ...,  3) = {word_ke_hex(shr3)} = {word_ke_biner(shr3)}")
        print(f"    XOR ketiganya = {word_ke_hex(d['sigma0_w_t15']['nilai'])} = {word_ke_biner(d['sigma0_w_t15']['nilai'])}")
        
        print()
        print("Penjumlahan (mod 2^32):")
        print(f"  sigma1(W15)  = {word_ke_hex(d['sigma1_w_t2']['nilai'])}")
        print(f"  W10          = {word_ke_hex(d['w_t7']['nilai'])}")
        print(f"  sigma0(W2)   = {word_ke_hex(d['sigma0_w_t15']['nilai'])}")
        print(f"  W1           = {word_ke_hex(d['w_t16']['nilai'])}")
        print(f"  {'-' * 45}")
        print(f"  W[17]        = {word_ke_hex(d['hasil'])} = {word_ke_biner(d['hasil'])}")
    
    print()

    # ============================================================
    # STEP 7: COMPRESSION FUNCTION
    # ============================================================
    print("-" * 70)
    print("STEP 7: COMPRESSION FUNCTION SHA-256")
    print("-" * 70)

    hash_init = inisialisasi_hash()

    print(f"\n7.1 Inisialisasi 8 Register Awal (H0 - H7):")
    print("-" * 50)
    for i, label in enumerate(['H0', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'H7']):
        print(f"  {label} = {word_ke_hex(hash_init[i])}")

    print(f"\n7.2 Working Variables Awal (sama dengan H0 - H7):")
    print("-" * 50)
    for var, label in zip(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'],
                          ['H0', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'H7']):
        print(f"  {var} = {word_ke_hex(hash_init['abcdefgh'.index(var)])}  ({label})")

    # Jalankan compression function untuk blok pertama
    hash_baru, detail_iter = compression_function(w, hash_init)

    print(f"\n{'=' * 70}")
    print(f"7.3 Detail Iterasi 0 dan Iterasi 1")
    print(f"{'=' * 70}")

    # Helper untuk menampilkan state
    def cetak_state(judul, state):
        print(f"\n--- {judul} ---")
        for var in ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']:
            print(f"  {var} = {word_ke_hex(state[var])}")

    # Detail temp1
    def cetak_temp1(d):
        print(f"\n  Rumus: temp1 = h + S1 + ch + K[{d['i']}] + W[{d['i']}]")
        print(f"  S1   = ROTR(e,6) XOR ROTR(e,11) XOR ROTR(e,25)")
        e_val = d['sebelum']['e']
        r6  = rotr(e_val, 6)
        r11 = rotr(e_val, 11)
        r25 = rotr(e_val, 25)
        print(f"    ROTR(e, 6)  = {word_ke_hex(r6)}")
        print(f"    ROTR(e, 11) = {word_ke_hex(r11)}")
        print(f"    ROTR(e, 25) = {word_ke_hex(r25)}")
        print(f"    S1          = {word_ke_hex(d['S1'])}")

        print(f"\n  ch   = (e AND f) XOR ((NOT e) AND g)")
        print(f"    e           = {word_ke_hex(e_val)}")
        print(f"    f           = {word_ke_hex(d['sebelum']['f'])}")
        print(f"    g           = {word_ke_hex(d['sebelum']['g'])}")
        print(f"    e AND f     = {word_ke_hex(e_val & d['sebelum']['f'])}")
        not_e = (~e_val) & 0xFFFFFFFF
        print(f"    NOT e       = {word_ke_hex(not_e)}")
        print(f"    (NOT e) AND g = {word_ke_hex(not_e & d['sebelum']['g'])}")
        print(f"    ch          = {word_ke_hex(d['ch'])}")

        print(f"\n  temp1 = {word_ke_hex(d['sebelum']['h'])} + {word_ke_hex(d['S1'])} + {word_ke_hex(d['ch'])} + {word_ke_hex(d['K'])} + {word_ke_hex(d['W'])}")
        print(f"        = {word_ke_hex(d['temp1'])}")

    def cetak_temp2(d):
        print(f"\n  Rumus: temp2 = S0 + maj")
        print(f"  S0   = ROTR(a,2) XOR ROTR(a,13) XOR ROTR(a,22)")
        a_val = d['sebelum']['a']
        r2  = rotr(a_val, 2)
        r13 = rotr(a_val, 13)
        r22 = rotr(a_val, 22)
        print(f"    ROTR(a, 2)  = {word_ke_hex(r2)}")
        print(f"    ROTR(a, 13) = {word_ke_hex(r13)}")
        print(f"    ROTR(a, 22) = {word_ke_hex(r22)}")
        print(f"    S0          = {word_ke_hex(d['S0'])}")

        print(f"\n  maj  = (a AND b) XOR (a AND c) XOR (b AND c)")
        print(f"    a           = {word_ke_hex(a_val)}")
        print(f"    b           = {word_ke_hex(d['sebelum']['b'])}")
        print(f"    c           = {word_ke_hex(d['sebelum']['c'])}")
        print(f"    a AND b     = {word_ke_hex(a_val & d['sebelum']['b'])}")
        print(f"    a AND c     = {word_ke_hex(a_val & d['sebelum']['c'])}")
        print(f"    b AND c     = {word_ke_hex(d['sebelum']['b'] & d['sebelum']['c'])}")
        print(f"    maj         = {word_ke_hex(d['maj'])}")

        print(f"\n  temp2 = {word_ke_hex(d['S0'])} + {word_ke_hex(d['maj'])}")
        print(f"        = {word_ke_hex(d['temp2'])}")

    def cetak_update(d):
        print(f"\n  Update working variables:")
        print(f"    h = g           = {word_ke_hex(d['sesudah']['h'])}")
        print(f"    g = f           = {word_ke_hex(d['sesudah']['g'])}")
        print(f"    f = e           = {word_ke_hex(d['sesudah']['f'])}")
        e_new = (d['sebelum']['d'] + d['temp1']) & 0xFFFFFFFF
        print(f"    e = d + temp1   = {word_ke_hex(d['sebelum']['d'])} + {word_ke_hex(d['temp1'])} = {word_ke_hex(e_new)}")
        print(f"    d = c           = {word_ke_hex(d['sesudah']['d'])}")
        print(f"    c = b           = {word_ke_hex(d['sesudah']['c'])}")
        print(f"    b = a           = {word_ke_hex(d['sesudah']['b'])}")
        a_new = (d['temp1'] + d['temp2']) & 0xFFFFFFFF
        print(f"    a = temp1+temp2 = {word_ke_hex(d['temp1'])} + {word_ke_hex(d['temp2'])} = {word_ke_hex(a_new)}")

    # === ITERASI 0 ===
    print(f"\n" + "=" * 70)
    print("ITERASI 0")
    print("=" * 70)

    d0 = detail_iter[0]
    cetak_state("SEBELUM ITERASI 0", d0['sebelum'])
    cetak_temp1(d0)
    cetak_temp2(d0)
    cetak_update(d0)
    cetak_state("SESUDAH ITERASI 0", d0['sesudah'])

    # === ITERASI 1 ===
    print(f"\n" + "=" * 70)
    print("ITERASI 1")
    print("=" * 70)

    d1 = detail_iter[1]
    cetak_state("SEBELUM ITERASI 1", d1['sebelum'])
    cetak_temp1(d1)
    cetak_temp2(d1)
    cetak_update(d1)
    cetak_state("SESUDAH ITERASI 1", d1['sesudah'])

    print()
    print("=" * 70)
    print("SELESAI - Tahap Compression Function (Iterasi 0 & 1)")
    print("=" * 70)


if __name__ == "__main__":
    while True:
        _main()
        ulang = input("\nApakah ingin mencoba lagi? (y/n): ").strip().lower()
        if ulang != 'y':
            break
