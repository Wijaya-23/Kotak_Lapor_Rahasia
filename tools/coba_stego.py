"""Demo skenario uji nomor 6 (laporan 4.3): steganografi LSB pada PNG.

Pemakaian (dari folder proyek, venv aktif):
    python tools/coba_stego.py --buat
    python tools/coba_stego.py "D:\\uji_klr\\gambar.png" --pesan "isi pesan rahasia"
    tambahkan --buka untuk langsung membuka gambar perbandingan

Yang ditunjukkan:
    1. Pesan terenkripsi disisipkan; gambar asli dan stego tampak sama (beda maks 1 tingkat per kanal).
    2. Metadata gambar (lokasi, perangkat) dibuang.
    3. Pesan terekstrak kembali dengan benar oleh pemegang kunci Admin.
    4. Batas yang diketahui: stego disimpan ulang sebagai JPEG -> pesan hilang.

Kunci Admin dibuat sementara di memori, hanya untuk demo. Hasil ada di data/coba_stego/
(dikosongkan setiap kali demo dijalankan). Gambar aslimu tidak diubah.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys

import numpy as np
from PIL import Image, ImageDraw, PngImagePlugin

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from klr import keys, stego  # noqa: E402
from klr.errors import DecryptionError  # noqa: E402

WORK = os.path.join("data", "coba_stego")
CONTEXT = "demo-gambar"
DEFAULT_MSG = "Bukti penyimpangan ada di gudang B, rak 4. Difoto 20 November 2026 pukul 16.10."


def make_sample(path: str) -> None:
    """Gambar contoh 800x600 mirip foto, dengan metadata lokasi palsu untuk menguji pembuangan metadata."""
    rng = np.random.default_rng(2026)
    y, x = np.mgrid[0:600, 0:800]
    sky = np.stack([90 + x * 0.1, 150 + y * 0.12, 230 - y * 0.1], axis=-1)
    img = np.clip(sky + rng.normal(0, 6, sky.shape), 0, 255).astype(np.uint8)
    pil = Image.fromarray(img, "RGB")
    d = ImageDraw.Draw(pil)
    d.rectangle([80, 330, 360, 560], fill=(150, 110, 80))
    d.rectangle([420, 260, 720, 560], fill=(190, 190, 175))
    d.ellipse([620, 50, 720, 150], fill=(250, 230, 140))
    info = PngImagePlugin.PngInfo()
    info.add_text("GPS", "-7.7629, 110.4083")
    info.add_text("Software", "Kamera HP Pelapor")
    pil.save(path, pnginfo=info)


def metadata_keys(path: str) -> list[str]:
    with Image.open(path) as img:
        keys_ = [k for k in img.info if k not in ("dpi",)]
        if len(img.getexif()):
            keys_.append("EXIF")
    return keys_


def side_by_side(cover: str, stego_path: str, out: str) -> None:
    a = np.array(Image.open(cover).convert("RGB"))
    b = np.array(Image.open(stego_path).convert("RGB"))
    diff = np.any(a != b, axis=-1)
    dmap = np.zeros_like(a)
    dmap[diff] = 255
    h, w, _ = a.shape
    canvas = Image.new("RGB", (w * 3 + 40, h + 40), (255, 255, 255))
    for i, (arr, label) in enumerate([(a, "Asli"), (b, "Stego (berisi pesan)"),
                                      (dmap, "Peta perbedaan: putih = piksel berubah 1 tingkat")]):
        canvas.paste(Image.fromarray(arr), (10 + i * (w + 10), 30))
        ImageDraw.Draw(canvas).text((10 + i * (w + 10), 10), label, fill=(0, 0, 0))
    canvas.save(out)


def main(argv=None) -> None:
    p = argparse.ArgumentParser()
    p.add_argument("gambar", nargs="?", help="gambar penutup PNG atau BMP")
    p.add_argument("--buat", action="store_true", help="buat gambar contoh 800x600")
    p.add_argument("--pesan", default=DEFAULT_MSG)
    p.add_argument("--buka", action="store_true", help="buka gambar perbandingan setelah selesai (Windows)")
    args = p.parse_args(argv)

    if args.gambar and os.path.abspath(args.gambar.strip('"')).startswith(os.path.abspath(WORK)):
        sys.exit("Pilih gambar di luar folder data/coba_stego (folder itu dikosongkan setiap demo).")
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    if args.buat:
        cover = os.path.join(WORK, "penutup_contoh.png")
        make_sample(cover)
    elif args.gambar:
        cover = args.gambar.strip('"')
    else:
        p.error("beri path gambar PNG/BMP atau --buat")

    print("Membuat kunci Admin sementara untuk demo...")
    admin = keys.generate_encryption_keypair()
    out = os.path.join(WORK, "stego.png")

    print("\n[1] Penyisipan")
    try:
        res = stego.embed(cover, out, args.pesan, admin.public_key(), context=CONTEXT)
    except (ValueError, OSError) as exc:
        sys.exit(f"Gagal: {exc}\nTip: buka gambar JPEG di Paint, lalu Save as PNG, dan pakai file PNG itu.")
    cap = stego.capacity_bytes(res.width, res.height)
    print(f"  gambar      : {res.width} x {res.height} piksel")
    print(f"  pesan       : {len(args.pesan.encode())} byte  (kapasitas maksimum {cap:,} byte)")
    print(f"  dipakai     : {2048 + res.payload_bits:,} dari {res.capacity_bits:,} bit LSB "
          f"({(2048 + res.payload_bits) / res.capacity_bits:.3%})")
    print(f"  hasil       : {res.out_path}")
    print(f"  SHA-256     : {res.sha256}   (yang nanti dicatat di blockchain)")

    print("\n[2] Perbedaan gambar asli dan stego")
    c = stego.compare(cover, out)
    print(f"  beda maksimum per kanal : {c['max_diff']} tingkat (dari 255)")
    print(f"  kanal yang berubah      : {c['changed_channels']:,} ({c['changed_fraction']:.3%})")
    print(f"  PSNR                    : {c['psnr_db']:.1f} dB  (di atas 40 dB umumnya tak terlihat mata)")
    banding = os.path.join(WORK, "banding.png")
    side_by_side(cover, out, banding)
    print(f"  gambar berdampingan     : {banding}")

    print("\n[3] Metadata")
    print(f"  pada gambar asli : {metadata_keys(cover) or 'tidak ada'}")
    print(f"  pada gambar stego: {metadata_keys(out) or 'tidak ada'}")

    print("\n[4] Ekstraksi oleh Admin")
    pesan = stego.extract(out, admin, context=CONTEXT)
    print(f"  pesan  : {pesan}")
    print(f"  sama dengan yang disisipkan? {'SAMA' if pesan == args.pesan else 'BEDA'}")

    print("\n[5] Percobaan yang harus gagal")
    jpg = os.path.join(WORK, "stego_disimpan_ulang.jpg")
    Image.open(out).save(jpg, quality=95)
    hasil = []
    for label, path, key in [
        ("stego disimpan ulang sebagai JPEG", jpg, admin),
        ("gambar asli (tanpa pesan)", cover, admin),
        ("diekstrak dengan kunci Admin lain", out, keys.generate_encryption_keypair()),
    ]:
        try:
            stego.extract(path, key, context=CONTEXT)
            print(f"  {label:<36} TEREKSTRAK  <- seharusnya gagal!")
            hasil.append(False)
        except DecryptionError:
            print(f"  {label:<36} GAGAL (sesuai harapan)")
            hasil.append(True)

    ok = pesan == args.pesan and c["max_diff"] <= 1 and all(hasil) and not metadata_keys(out)
    print(f"\nKESIMPULAN: {'SEMUA SESUAI HARAPAN' if ok else 'ADA YANG TIDAK SESUAI, kirim keluaran ini ke Claude'}")
    if args.buka and os.name == "nt":
        os.startfile(os.path.abspath(banding))  # noqa: S606


if __name__ == "__main__":
    main()
