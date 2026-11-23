"""Steganografi LSB pada PNG untuk pesan gambar (laporan subbab 3.6).

Penyisipan:
    1. Gambar penutup (PNG/BMP) dimuat ulang dari pikselnya saja -> EXIF dan metadata lain
       hilang, lalu dikonversi ke RGB. JPEG ditolak karena kompresinya merusak LSB.
    2. Pesan dienkripsi AES-256-GCM dengan K_img acak (AAD = konteks/id gambar).
    3. Header = RSA-OAEP( K_img (32 byte) || seed (16 byte) ) dengan kunci publik Admin = 256 byte.
    4. 2048 bit header disisipkan berurutan pada LSB kanal R, G, B piksel-piksel pertama.
    5. Payload = panjang (4 byte) || nonce (12) || ciphertext + tag, disisipkan pada LSB sisanya
       dengan urutan acak: Fisher-Yates yang digerakkan PRNG deterministik dari seed.
    6. Disimpan sebagai PNG (lossless).

Ekstraksi (Admin): baca 2048 LSB pertama -> buka header dengan kunci privat -> K_img dan seed
-> bangkitkan urutan posisi yang sama -> baca payload -> dekripsi AES-GCM.

PRNG: aliran kunci ChaCha20 dengan kunci HKDF(seed). Hanya pemegang seed (yaitu Admin,
karena seed ada di dalam header RSA) yang bisa membangkitkan urutan posisinya.
"""
from __future__ import annotations

import hashlib
import math
import os
from dataclasses import dataclass
from typing import Iterator

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from PIL import Image

from .aead import build_aad
from .errors import DecryptionError

KEY_LEN = 32
SEED_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
HEADER_BYTES = 256  # RSA-2048
HEADER_BITS = HEADER_BYTES * 8  # 2048 kanal pertama
LENGTH_BYTES = 4
ALLOWED_FORMATS = ("PNG", "BMP")

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_FAIL = "pesan tidak dapat diekstrak: gambar rusak, sudah dikompresi/diubah ukurannya, atau bukan untuk kunci ini"


@dataclass(frozen=True)
class StegoResult:
    out_path: str
    sha256: str  # hex, berkas PNG stego (dicatat di blockchain)
    width: int
    height: int
    payload_bits: int  # bit di posisi acak (tanpa header)
    capacity_bits: int  # seluruh LSB yang tersedia


# --------------------------------------------------------------------------
# PRNG dan Fisher-Yates
# --------------------------------------------------------------------------
class _ChaChaRng:
    """Bilangan acak deterministik dari seed: aliran kunci ChaCha20."""

    def __init__(self, seed: bytes):
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"klr-stego-perm-v1").derive(seed)
        self._enc = Cipher(algorithms.ChaCha20(key, bytes(16)), mode=None).encryptor()
        self._buf, self._pos = b"", 0

    def _u64(self) -> int:
        if self._pos + 8 > len(self._buf):
            self._buf, self._pos = self._enc.update(bytes(4096)), 0
        value = int.from_bytes(self._buf[self._pos : self._pos + 8], "big")
        self._pos += 8
        return value

    def below(self, n: int) -> int:
        """Bilangan bulat seragam di [0, n), tanpa bias (rejection sampling)."""
        limit = (1 << 64) - ((1 << 64) % n)
        while True:
            r = self._u64()
            if r < limit:
                return r % n


def _positions(seed: bytes, n: int) -> Iterator[int]:
    """Urutan acak indeks 0..n-1 dari Fisher-Yates, dihasilkan satu per satu.

    Hanya posisi yang benar-benar dipakai yang dihitung, dengan kamus untuk elemen yang
    sudah ditukar, sehingga gambar besar tetap cepat (tidak perlu mengacak jutaan elemen).
    """
    rng = _ChaChaRng(seed)
    swapped: dict[int, int] = {}
    for i in range(n):
        j = i + rng.below(n - i)
        vi, vj = swapped.get(i, i), swapped.get(j, j)
        swapped[j] = vi
        swapped.pop(i, None)
        yield vj


# --------------------------------------------------------------------------
# Bantuan bit dan gambar
# --------------------------------------------------------------------------
def _bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits.astype(np.uint8)).tobytes()


def _load_cover(path: str) -> np.ndarray:
    """Muat gambar penutup sebagai array RGB polos (tanpa metadata apa pun)."""
    with Image.open(path) as img:
        if img.format not in ALLOWED_FORMATS:
            raise ValueError(f"gambar penutup harus PNG atau BMP, bukan {img.format}. JPEG merusak LSB.")
        return np.array(img.convert("RGB"), dtype=np.uint8)


def capacity_bytes(width: int, height: int) -> int:
    """Panjang pesan maksimum (byte) untuk gambar berukuran ini."""
    free_bits = width * height * 3 - HEADER_BITS
    return max(0, free_bits // 8 - LENGTH_BYTES - NONCE_LEN - TAG_LEN)


def _sha256_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# --------------------------------------------------------------------------
# Sisip dan ekstrak
# --------------------------------------------------------------------------
def embed(cover_path: str, out_path: str, message: str, admin_public_key: rsa.RSAPublicKey,
          *, context: str) -> StegoResult:
    pixels = _load_cover(cover_path)
    h, w, _ = pixels.shape
    flat = pixels.reshape(-1).copy()
    if flat.size <= HEADER_BITS:
        raise ValueError("gambar terlalu kecil untuk menampung header")

    k_img, seed, nonce = os.urandom(KEY_LEN), os.urandom(SEED_LEN), os.urandom(NONCE_LEN)
    ct = AESGCM(k_img).encrypt(nonce, message.encode("utf-8"), build_aad("klr-stego", context))
    payload = len(ct).to_bytes(LENGTH_BYTES, "big") + nonce + ct
    header = admin_public_key.encrypt(k_img + seed, _OAEP)
    if len(header) != HEADER_BYTES:
        raise ValueError("kunci Admin harus RSA-2048")

    free = flat.size - HEADER_BITS
    payload_bits = _bits(payload)
    if payload_bits.size > free:
        raise ValueError(f"pesan terlalu panjang: maksimum {capacity_bytes(w, h)} byte untuk gambar {w}x{h}")

    # Header: berurutan di LSB kanal pertama
    flat[:HEADER_BITS] = (flat[:HEADER_BITS] & 0xFE) | _bits(header)
    # Payload: posisi acak, header dikecualikan
    gen = _positions(seed, free)
    idx = HEADER_BITS + np.fromiter((next(gen) for _ in range(payload_bits.size)), dtype=np.int64,
                                     count=payload_bits.size)
    flat[idx] = (flat[idx] & 0xFE) | payload_bits

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    Image.fromarray(flat.reshape(h, w, 3), "RGB").save(out_path, format="PNG")
    return StegoResult(out_path, _sha256_file(out_path), w, h, int(payload_bits.size), int(flat.size))


def extract(stego_path: str, admin_private_key: rsa.RSAPrivateKey, *, context: str) -> str:
    try:
        with Image.open(stego_path) as img:
            flat = np.array(img.convert("RGB"), dtype=np.uint8).reshape(-1)
    except (OSError, ValueError):
        raise DecryptionError(_FAIL) from None
    if flat.size <= HEADER_BITS:
        raise DecryptionError(_FAIL)
    lsb = flat & 1
    try:
        keys = admin_private_key.decrypt(_bytes(lsb[:HEADER_BITS]), _OAEP)
        if len(keys) != KEY_LEN + SEED_LEN:
            raise ValueError
        k_img, seed = keys[:KEY_LEN], keys[KEY_LEN:]
        free = flat.size - HEADER_BITS
        gen = _positions(seed, free)

        def read(nbytes: int) -> bytes:
            idx = HEADER_BITS + np.fromiter((next(gen) for _ in range(nbytes * 8)), dtype=np.int64, count=nbytes * 8)
            return _bytes(lsb[idx])

        ct_len = int.from_bytes(read(LENGTH_BYTES), "big")
        if not (TAG_LEN <= ct_len and (LENGTH_BYTES + NONCE_LEN + ct_len) * 8 <= free):
            raise ValueError
        nonce = read(NONCE_LEN)
        ct = read(ct_len)
        return AESGCM(k_img).decrypt(nonce, ct, build_aad("klr-stego", context)).decode("utf-8")
    except (ValueError, InvalidTag, RuntimeError):
        raise DecryptionError(_FAIL) from None


# --------------------------------------------------------------------------
# Perbandingan untuk demo dan pengujian
# --------------------------------------------------------------------------
def compare(cover_path: str, stego_path: str) -> dict:
    """Seberapa berbeda gambar asli dan stego: beda maksimum per kanal, porsi kanal berubah, PSNR."""
    with Image.open(cover_path) as a, Image.open(stego_path) as b:
        x = np.array(a.convert("RGB"), dtype=np.int16)
        y = np.array(b.convert("RGB"), dtype=np.int16)
    if x.shape != y.shape:
        raise ValueError("ukuran gambar berbeda")
    diff = np.abs(x - y)
    mse = float(np.mean(diff.astype(np.float64) ** 2))
    return {
        "max_diff": int(diff.max()),
        "changed_channels": int(np.count_nonzero(diff)),
        "changed_fraction": float(np.count_nonzero(diff) / diff.size),
        "psnr_db": math.inf if mse == 0 else 10 * math.log10(255**2 / mse),
    }
