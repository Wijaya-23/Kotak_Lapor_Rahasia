import io
import os

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from PIL import Image, PngImagePlugin

from klr import stego
from klr.errors import DecryptionError

CTX = "gambar-0001"
rng = np.random.default_rng(11)


@pytest.fixture(scope="module")
def admin_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _photo(w=320, h=240):
    """Gambar mirip foto: gradasi halus plus derau, bukan warna rata."""
    y, x = np.mgrid[0:h, 0:w]
    base = np.stack([x * 255 / w, y * 255 / h, (x + y) * 127 / (w + h)], axis=-1)
    return np.clip(base + rng.normal(0, 8, base.shape), 0, 255).astype(np.uint8)


@pytest.fixture
def cover(tmp_path):
    path = str(tmp_path / "penutup.png")
    Image.fromarray(_photo(), "RGB").save(path)
    return path


def _out(tmp_path, name="stego.png"):
    return str(tmp_path / name)


# ------------------------------------------------------------ sisip dan ekstrak
@pytest.mark.parametrize(
    "pesan",
    ["Bukti ada di lemari arsip lantai 3.", "", "Unicode \U0001f4f7 日本語 é", "x" * 5000],
    ids=["biasa", "kosong", "unicode", "5000-karakter"],
)
def test_round_trip(tmp_path, cover, admin_key, pesan):
    res = stego.embed(cover, _out(tmp_path), pesan, admin_key.public_key(), context=CTX)
    assert stego.extract(res.out_path, admin_key, context=CTX) == pesan


def test_hasil_png_dan_ukuran_sama(tmp_path, cover, admin_key):
    res = stego.embed(cover, _out(tmp_path), "pesan", admin_key.public_key(), context=CTX)
    with Image.open(res.out_path) as img:
        assert img.format == "PNG"
        assert img.size == (320, 240)
        assert img.mode == "RGB"


def test_perubahan_tiap_kanal_paling_banyak_satu(tmp_path, cover, admin_key):
    """Laporan 3.6.3: setiap kanal berubah paling banyak satu tingkat."""
    res = stego.embed(cover, _out(tmp_path), "x" * 2000, admin_key.public_key(), context=CTX)
    c = stego.compare(cover, res.out_path)
    assert c["max_diff"] <= 1
    assert c["psnr_db"] > 50


def test_payload_tersebar_acak_bukan_berurutan(tmp_path, cover, admin_key):
    """Selain header di awal, perubahan tersebar ke seluruh gambar."""
    res = stego.embed(cover, _out(tmp_path), "x" * 500, admin_key.public_key(), context=CTX)
    a = np.array(Image.open(cover)).reshape(-1).astype(int)
    b = np.array(Image.open(res.out_path)).reshape(-1).astype(int)
    changed = np.nonzero(a != b)[0]
    after_header = changed[changed >= stego.HEADER_BITS]
    half = a.size // 2
    assert (after_header < half).any() and (after_header >= half).any()


def test_dua_kali_sisip_berbeda(tmp_path, cover, admin_key):
    a = stego.embed(cover, _out(tmp_path, "a.png"), "sama", admin_key.public_key(), context=CTX)
    b = stego.embed(cover, _out(tmp_path, "b.png"), "sama", admin_key.public_key(), context=CTX)
    assert a.sha256 != b.sha256  # kunci, seed, dan nonce acak setiap kali


# ------------------------------------------------------------ kapasitas dan format
def test_kapasitas_sesuai_rumus_laporan():
    # 800 x 600 x 3 bit = 1.440.000 bit; dikurangi header 2048 bit, panjang, nonce, tag
    assert stego.capacity_bytes(800, 600) == (800 * 600 * 3 - 2048) // 8 - 4 - 12 - 16
    assert 178_000 < stego.capacity_bytes(800, 600) < 180_000  # "sekitar 179 KB"


def test_pesan_terlalu_panjang_ditolak(tmp_path, admin_key):
    path = str(tmp_path / "kecil.png")
    Image.fromarray(_photo(40, 30), "RGB").save(path)
    batas = stego.capacity_bytes(40, 30)
    stego.embed(path, _out(tmp_path, "pas.png"), "x" * batas, admin_key.public_key(), context=CTX)
    with pytest.raises(ValueError, match="terlalu panjang"):
        stego.embed(path, _out(tmp_path, "lebih.png"), "x" * (batas + 1), admin_key.public_key(), context=CTX)


def test_gambar_terlalu_kecil_ditolak(tmp_path, admin_key):
    path = str(tmp_path / "mini.png")
    Image.fromarray(_photo(20, 20), "RGB").save(path)  # 1200 kanal < 2048 bit header
    with pytest.raises(ValueError):
        stego.embed(path, _out(tmp_path), "x", admin_key.public_key(), context=CTX)


def test_penutup_jpeg_ditolak(tmp_path, admin_key):
    path = str(tmp_path / "foto.jpg")
    Image.fromarray(_photo(), "RGB").save(path, quality=95)
    with pytest.raises(ValueError, match="PNG atau BMP"):
        stego.embed(path, _out(tmp_path), "x", admin_key.public_key(), context=CTX)


def test_penutup_bmp_dan_rgba_diterima(tmp_path, admin_key):
    bmp = str(tmp_path / "p.bmp")
    Image.fromarray(_photo(), "RGB").save(bmp)
    rgba = str(tmp_path / "p.png")
    Image.fromarray(np.dstack([_photo(), np.full((240, 320), 128, np.uint8)]), "RGBA").save(rgba)
    for src in (bmp, rgba):
        res = stego.embed(src, _out(tmp_path, os.path.basename(src) + ".png"), "ok", admin_key.public_key(), context=CTX)
        assert stego.extract(res.out_path, admin_key, context=CTX) == "ok"


def test_metadata_penutup_dibuang(tmp_path, admin_key):
    """Lokasi, perangkat, dan waktu di metadata gambar tidak ikut ke hasil."""
    path = str(tmp_path / "dengan_meta.png")
    info = PngImagePlugin.PngInfo()
    info.add_text("GPS", "-7.7956, 110.3695")
    info.add_text("Software", "Kamera HP Evan")
    exif = Image.Exif()
    exif[0x0110] = "Model HP Rahasia"  # tag Model
    Image.fromarray(_photo(), "RGB").save(path, pnginfo=info, exif=exif.tobytes())
    with Image.open(path) as img:
        assert "GPS" in img.info and len(img.getexif()) > 0
    res = stego.embed(path, _out(tmp_path), "x", admin_key.public_key(), context=CTX)
    with Image.open(res.out_path) as img:
        assert "GPS" not in img.info and "Software" not in img.info
        assert len(img.getexif()) == 0
    raw = open(res.out_path, "rb").read()
    assert b"110.3695" not in raw and b"Model HP Rahasia" not in raw


# ------------------------------------------------------------ batas yang diketahui (skenario uji 6)
def test_disimpan_ulang_sebagai_jpeg_pesan_hilang(tmp_path, cover, admin_key):
    res = stego.embed(cover, _out(tmp_path), "pesan rahasia", admin_key.public_key(), context=CTX)
    jpg = str(tmp_path / "stego.jpg")
    Image.open(res.out_path).save(jpg, quality=95)
    with pytest.raises(DecryptionError):
        stego.extract(jpg, admin_key, context=CTX)


def test_diubah_ukurannya_pesan_hilang(tmp_path, cover, admin_key):
    res = stego.embed(cover, _out(tmp_path), "pesan rahasia", admin_key.public_key(), context=CTX)
    kecil = str(tmp_path / "kecil.png")
    Image.open(res.out_path).resize((300, 225)).save(kecil)
    with pytest.raises(DecryptionError):
        stego.extract(kecil, admin_key, context=CTX)


def test_lsb_payload_diubah_terdeteksi(tmp_path, cover, admin_key):
    """Semua LSB di luar header dibalik: header utuh, payload rusak, tag GCM gagal."""
    res = stego.embed(cover, _out(tmp_path), "pesan rahasia", admin_key.public_key(), context=CTX)
    a = np.array(Image.open(res.out_path)).reshape(-1)
    a[stego.HEADER_BITS :] ^= 1
    rusak = str(tmp_path / "rusak.png")
    Image.fromarray(a.reshape(240, 320, 3), "RGB").save(rusak)
    with pytest.raises(DecryptionError):
        stego.extract(rusak, admin_key, context=CTX)


def test_gambar_biasa_tanpa_pesan_ditolak(cover, admin_key):
    with pytest.raises(DecryptionError):
        stego.extract(cover, admin_key, context=CTX)


def test_bukan_gambar_ditolak(tmp_path, admin_key):
    path = str(tmp_path / "bukan.png")
    open(path, "wb").write(b"ini bukan gambar")
    with pytest.raises(DecryptionError):
        stego.extract(path, admin_key, context=CTX)


# ------------------------------------------------------------ kunci dan konteks
def test_kunci_admin_lain_ditolak(tmp_path, cover, admin_key, other_key):
    res = stego.embed(cover, _out(tmp_path), "rahasia", admin_key.public_key(), context=CTX)
    with pytest.raises(DecryptionError):
        stego.extract(res.out_path, other_key, context=CTX)


def test_konteks_lain_ditolak(tmp_path, cover, admin_key):
    res = stego.embed(cover, _out(tmp_path), "rahasia", admin_key.public_key(), context="gambar-A")
    with pytest.raises(DecryptionError):
        stego.extract(res.out_path, admin_key, context="gambar-B")


def test_pesan_tidak_terbaca_dari_lsb_mentah(tmp_path, cover, admin_key):
    pesan = "RAHASIA-SEKALI-" * 20
    res = stego.embed(cover, _out(tmp_path), pesan, admin_key.public_key(), context=CTX)
    lsb = np.array(Image.open(res.out_path)).reshape(-1) & 1
    assert pesan[:15].encode() not in np.packbits(lsb).tobytes()


# ------------------------------------------------------------ urutan posisi (Fisher-Yates)
def test_posisi_deterministik_unik_dan_bergantung_seed():
    def first(seed, n, k):
        g = stego._positions(seed, n)
        return [next(g) for _ in range(k)]

    a = first(b"\x01" * 16, 10_000, 2000)
    assert a == first(b"\x01" * 16, 10_000, 2000)  # seed sama -> urutan sama
    assert len(set(a)) == 2000  # tidak ada posisi ganda
    assert all(0 <= p < 10_000 for p in a)
    assert a != first(b"\x02" * 16, 10_000, 2000)  # seed lain -> urutan lain


def test_fisher_yates_lengkap_adalah_permutasi():
    full = list(stego._positions(b"\x07" * 16, 500))
    assert sorted(full) == list(range(500))
    assert full != list(range(500))


def test_gambar_besar_tetap_cepat(tmp_path, admin_key):
    import time

    path = str(tmp_path / "besar.png")
    Image.fromarray(_photo(1920, 1080), "RGB").save(path)
    t = time.perf_counter()
    res = stego.embed(path, _out(tmp_path, "besar_stego.png"), "x" * 3000, admin_key.public_key(), context=CTX)
    assert stego.extract(res.out_path, admin_key, context=CTX) == "x" * 3000
    assert time.perf_counter() - t < 20
