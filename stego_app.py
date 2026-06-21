"""
stego_app.py
Aplikasi Steganography LSB pada Citra Digital
Tugas Kriptografi - Penyembunyian Pesan dalam Gambar

Metode:
- LSB (Least Significant Bit) pada channel warna Blue
- Embedding: menyisipkan bit pesan ke bit terakhir (LSB) channel Blue
- Extraction: membaca bit terakhir channel Blue untuk mengambil pesan

Library:
- streamlit  : UI web
- pillow     : manipulasi gambar
- numpy      : operasi array pixel
- math       : perhitungan PSNR
"""

import streamlit as st
import numpy as np
from PIL import Image
import math
import io


# ============================================================
# Fungsi Konversi Text <-> Binary
# ============================================================

def text_to_bits(teks):
    """
    Mengubah string menjadi list bit biner (ASCII 8-bit per karakter).
    Setiap karakter diubah ke ASCII code, lalu ke 8 bit.
    """
    bits = []
    for char in teks:
        ascii_code = ord(char)
        for i in range(7, -1, -1):
            bits.append((ascii_code >> i) & 1)
    return bits


def bits_to_text(bits):
    """
    Mengubah list bit biner kembali menjadi string.
    Setiap 8 bit dikonversi ke ASCII code, lalu ke karakter.
    Berhenti saat menemukan terminator (8 bit nol).
    """
    chars = []
    for i in range(0, len(bits), 8):
        if i + 8 > len(bits):
            break
        ascii_code = 0
        for j in range(8):
            ascii_code = (ascii_code << 1) | bits[i + j]
        if ascii_code == 0:
            break
        chars.append(chr(ascii_code))
    return ''.join(chars)


# ============================================================
# Fungsi Embedding (Penyisipan Pesan)
# ============================================================

def embed_message(image_array, message):
    """
    Menyisipkan pesan ke dalam gambar menggunakan metode LSB pada channel Blue.
    
    Proses:
    1. Tambahkan terminator (8 bit 0) di akhir bit pesan
    2. Untuk setiap bit pesan, sisipkan ke LSB channel Blue pixel berikutnya
    3. Jika pesan terlalu panjang untuk gambar, return None
    
    Args:
        image_array: numpy array dari gambar (height, width, 3)
        message: string pesan yang akan disembunyikan
    
    Returns:
        numpy array: gambar hasil penyisipan
        int: jumlah pixel yang dimodifikasi
    """
    # Salin array agar tidak mengubah gambar asli
    stego_array = image_array.copy()
    
    # Ubah pesan ke bit + terminator 8 bit nol
    message_bits = text_to_bits(message)
    message_bits.extend([0] * 8)  # terminator
    
    height, width, _ = stego_array.shape
    total_pixels = height * width
    
    # Cek kapasitas
    if len(message_bits) > total_pixels:
        raise ValueError(f"Pesan terlalu panjang! Maksimal {total_pixels // 8 - 1} karakter.")
    
    # Sisipkan bit ke LSB channel Blue
    bit_index = 0
    for row in range(height):
        for col in range(width):
            if bit_index >= len(message_bits):
                break
            # Ambil pixel channel Blue, ubah LSB-nya
            blue_channel = stego_array[row, col, 2]
            # Set LSB menjadi bit pesan
            stego_array[row, col, 2] = (blue_channel & 0xFE) | message_bits[bit_index]
            bit_index += 1
        if bit_index >= len(message_bits):
            break
    
    return stego_array, bit_index


# ============================================================
# Fungsi Extraction (Pengambilan Pesan)
# ============================================================

def extract_message(image_array):
    """
    Mengambil pesan tersembunyi dari gambar menggunakan metode LSB channel Blue.
    
    Proses:
    1. Baca LSB setiap channel Blue dari pixel
    2. Kumpulkan bit-bit tersebut
    3. Konversi kembali ke string
    4. Berhenti jika menemukan terminator (8 bit nol)
    
    Args:
        image_array: numpy array dari gambar (height, width, 3)
    
    Returns:
        str: pesan yang berhasil diekstrak
    """
    height, width, _ = image_array.shape
    
    # Kumpulkan semua LSB dari channel Blue
    bits = []
    for row in range(height):
        for col in range(width):
            blue_channel = image_array[row, col, 2]
            bits.append(blue_channel & 1)
    
    # Konversi ke teks, berhenti di terminator
    message = bits_to_text(bits)
    
    return message


# ============================================================
# Fungsi Perhitungan PSNR
# ============================================================

def hitung_psnr(original_array, stego_array):
    """
    Menghitung PSNR (Peak Signal to Noise Ratio) antara dua gambar.
    
    Rumus:
    MSE  = (1/(m*n)) * sum((I1 - I2)^2)
    PSNR = 20 * log10(255 / sqrt(MSE))
    
    Args:
        original_array: numpy array gambar asli
        stego_array: numpy array gambar hasil stego
    
    Returns:
        float: nilai PSNR dalam dB
    """
    # Konversi ke float untuk perhitungan
    original = original_array.astype(np.float64)
    stego = stego_array.astype(np.float64)
    
    # Hitung MSE (mean squared error) untuk semua channel
    mse = np.mean((original - stego) ** 2)
    
    if mse == 0:
        return float('inf')
    
    # Hitung PSNR
    max_pixel = 255.0
    psnr = 20 * math.log10(max_pixel / math.sqrt(mse))
    
    return psnr


# ============================================================
# Validasi Ukuran Gambar
# ============================================================

def validasi_ukuran(image):
    """
    Memvalidasi bahwa gambar minimal berukuran 250x250 pixel.
    """
    width, height = image.size
    if width < 250 or height < 250:
        return False, f"Gambar terlalu kecil! Ukuran: {width}x{height}. Minimal: 250x250."
    return True, f"Ukuran gambar: {width}x{height} OK."


# ============================================================
# Fungsi Image ke Bytes (untuk download)
# ============================================================

def image_to_bytes(image):
    """
    Mengubah PIL Image menjadi bytes untuk keperluan download.
    """
    buf = io.BytesIO()
    image.save(buf, format='PNG')
    buf.seek(0)
    return buf


# ============================================================
# Main Streamlit App
# ============================================================

def main():
    st.set_page_config(
        page_title="Steganography LSB",
        page_icon="🕵️",
        layout="wide"
    )
    
    # ============================================================
    # Header Aplikasi
    # ============================================================
    st.title("🕵️ Steganography LSB pada Citra Digital")
    st.markdown("""
    **Metode:** Least Significant Bit (LSB) pada **channel warna Blue**.
    Pesan rahasia disembunyikan dengan mengubah bit terakhir dari channel Blue setiap pixel.
    """)
    
    # ============================================================
    # Sidebar - Informasi
    # ============================================================
    st.sidebar.header("📋 Informasi")
    st.sidebar.info(
        """
        **Cara Kerja:**
        1. Upload gambar cover (min 250x250)
        2. Masukkan pesan rahasia
        3. Klik "Embed Message" untuk menyisipkan
        4. Download stego image
        5. Upload stego image untuk ekstraksi
        
        **PSNR:** Mengukur kualitas gambar stego.
        Semakin tinggi nilai PSNR (>30 dB), semakin mirip dengan asli.
        """
    )
    
    # ============================================================
    # Tab: Embed dan Extract
    # ============================================================
    tab_embed, tab_extract = st.tabs(["✏️ Embed Message", "🔍 Extract Message"])
    
    # ============================================================
    # TAB 1: EMBED MESSAGE
    # ============================================================
    with tab_embed:
        col1, col2 = st.columns([1, 1])
        
        with col1:
            st.subheader("📤 Upload Cover Image")
            uploaded_file = st.file_uploader(
                "Pilih gambar (PNG, JPG, JPEG)",
                type=['png', 'jpg', 'jpeg'],
                key="embed_upload"
            )
        
        with col2:
            st.subheader("✉️ Secret Message")
            secret_message = st.text_area(
                "Masukkan pesan rahasia:",
                height=100,
                placeholder="Tulis pesan rahasia di sini..."
            )
        
        # Tombol Embed
        embed_button = st.button("🔒 Embed Message", type="primary", use_container_width=True)
        
        if uploaded_file is not None:
            # Baca gambar
            cover_image = Image.open(uploaded_file).convert('RGB')
            cover_array = np.array(cover_image)
            
            # Validasi ukuran
            valid, pesan_valid = validasi_ukuran(cover_image)
            
            if not valid:
                st.error(pesan_valid)
            else:
                st.success(pesan_valid)
                
                # Tampilkan gambar asli
                col1, col2 = st.columns(2)
                with col1:
                    st.caption("Original Image")
                    st.image(cover_image, use_container_width=True)
                
                # Proses Embedding jika tombol ditekan
                if embed_button and secret_message:
                    if len(secret_message) == 0:
                        st.error("Pesan tidak boleh kosong!")
                    else:
                        with st.spinner("Proses embedding..."):
                            try:
                                # Lakukan embedding
                                stego_array, bits_used = embed_message(cover_array, secret_message)
                                stego_image = Image.fromarray(stego_array.astype('uint8'), 'RGB')
                                
                                # Hitung PSNR
                                psnr_value = hitung_psnr(cover_array, stego_array)
                                
                                # Tampilkan hasil
                                with col2:
                                    st.caption("Stego Image")
                                    st.image(stego_image, use_container_width=True)
                                
                                # Metrik
                                col_m1, col_m2, col_m3 = st.columns(3)
                                with col_m1:
                                    st.metric("PSNR", f"{psnr_value:.2f} dB")
                                with col_m2:
                                    char_count = len(secret_message)
                                    st.metric("Karakter", str(char_count))
                                with col_m3:
                                    st.metric("Bit Tersisip", str(bits_used - 8))  # -8 untuk terminator
                                
                                # Download stego image
                                stego_bytes = image_to_bytes(stego_image)
                                st.download_button(
                                    label="📥 Download Stego Image",
                                    data=stego_bytes,
                                    file_name="stego_image.png",
                                    mime="image/png",
                                    use_container_width=True
                                )
                                
                                # Simpan ke session state untuk tab extract
                                st.session_state['last_stego_array'] = stego_array
                                st.session_state['last_message'] = secret_message
                                
                            except ValueError as e:
                                st.error(str(e))
                
                elif embed_button and not secret_message:
                    st.warning("Silakan masukkan pesan rahasia terlebih dahulu!")
        
        else:
            st.info("Silakan upload gambar untuk memulai.")
    
    # ============================================================
    # TAB 2: EXTRACT MESSAGE
    # ============================================================
    with tab_extract:
        st.subheader("📤 Upload Stego Image untuk Ekstraksi")
        
        stego_upload = st.file_uploader(
            "Upload gambar stego (PNG):",
            type=['png', 'jpg', 'jpeg'],
            key="extract_upload"
        )
        
        extract_button = st.button("🔓 Extract Message", type="primary", use_container_width=True)
        
        if stego_upload is not None:
            # Baca gambar stego
            extract_image = Image.open(stego_upload).convert('RGB')
            extract_array = np.array(extract_image)
            
            # Tampilkan gambar stego
            col_ext1, col_ext2 = st.columns([1, 1])
            with col_ext1:
                st.caption("Stego Image yang Diupload")
                st.image(extract_image, use_container_width=True)
            
            # Proses ekstraksi
            if extract_button:
                with st.spinner("Proses ekstraksi..."):
                    extracted_message = extract_message(extract_array)
                
                with col_ext2:
                    st.caption("Hasil Ekstraksi")
                    
                    if len(extracted_message) > 0:
                        st.success("✅ Pesan berhasil diekstrak!")
                        st.text_area("Pesan Rahasia:", value=extracted_message, height=100)
                    else:
                        st.warning("Tidak ada pesan tersembunyi yang ditemukan.")
                
                # Bandingkan jika ada pesan sebelumnya
                if 'last_message' in st.session_state:
                    st.info(
                        f"**Pesan asli yang disisipkan:** \"{st.session_state['last_message']}\"\n\n"
                        f"**Pesan hasil ekstraksi:** \"{extracted_message}\"\n\n"
                        + (
                            "✅ Cocok!" if st.session_state['last_message'] == extracted_message
                            else "❌ Tidak cocok."
                        )
                    )
        
        else:
            st.info("Upload gambar stego untuk mengekstrak pesan.")
    
    # ============================================================
    # Footer
    # ============================================================
    st.markdown("---")
    st.caption(
        "Tugas Kriptografi - Steganography LSB pada Channel Blue | "
        "Dibuat dengan Streamlit, Pillow, NumPy"
    )


if __name__ == "__main__":
    main()
