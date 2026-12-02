"""Blockchain sederhana satu node untuk aset penting (laporan subbab 3.7).

Sifatnya TAMPER-EVIDENT: perubahan data lama terdeteksi, tetapi tidak dicegah.

Blok:  idx, timestamp (UTC), actor_id, action, asset_type, asset_hash, prev_hash, nonce, hash, signature
hash = SHA-256( idx || timestamp || actor_id || action || asset_type || asset_hash || prev_hash || nonce )
       (tiap bagian diawali panjangnya, supaya batas antarbagian tidak ambigu)
PoW  = hash harus diawali DIFFICULTY digit heksadesimal nol (bawaan 4: rata-rata 65.536 percobaan)
Tanda tangan = RSA-PSS (SHA-256) atas "klr-block-v1" || hash, dengan kunci penandatangan di dongle pelaku.

Yang dicatat (asumsi A4, laporan 3.7.1):
    kirim / laporan_teks  -> SHA-256 paket teks terenkripsi
    kirim / file          -> SHA-256 berkas .enc
    kirim / gambar        -> SHA-256 PNG stego
    buka / laporan        -> SHA-256 dari id laporan (pelakunya Admin)
    ubah_status / laporan -> SHA-256 dari id laporan, TANPA nilai status
    daftar / pengguna     -> SHA-256 dari id pengguna baru
"""
from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass, field
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .aead import build_aad
from .db import Block, Database, now_iso
from .errors import DecryptionError, KlrError

DIFFICULTY = 4
ZERO_HASH = "0" * 64
GENESIS_TIMESTAMP = "2026-11-11T00:00:00+00:00"
SYSTEM_ACTOR = "system"
BLOCK_CONTEXT = b"klr-block-v1\x00"  # beda dari konteks login: tanda tangan tidak bisa dipakai silang

ACTION_GENESIS = "genesis"
ACTION_SEND = "kirim"
ACTION_OPEN = "buka"
ACTION_STATUS = "ubah_status"
ACTION_REGISTER = "daftar"

ASSET_TEXT = "laporan_teks"
ASSET_FILE = "file"
ASSET_IMAGE = "gambar"
ASSET_REPORT = "laporan"
ASSET_USER = "pengguna"

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


class ChainError(KlrError):
    """Blok tidak bisa ditambahkan (misalnya tidak ada kunci penandatangan)."""


# --------------------------------------------------------------------------
# Hash, proof of work, tanda tangan
# --------------------------------------------------------------------------
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def ref_hash(kind: str, ref_id: str) -> str:
    """Hash rujukan untuk peristiwa yang menunjuk laporan atau pengguna, bukan isi berkas."""
    return sha256_hex(f"{kind}:{ref_id}".encode("utf-8"))


def _prefix(idx: int, timestamp: str, actor_id: str, action: str, asset_type: str,
            asset_hash: str, prev_hash: str) -> bytes:
    return build_aad(str(idx), timestamp, actor_id, action, asset_type, asset_hash, prev_hash)


def block_hash(idx: int, timestamp: str, actor_id: str, action: str, asset_type: str,
               asset_hash: str, prev_hash: str, nonce: int) -> str:
    return sha256_hex(_prefix(idx, timestamp, actor_id, action, asset_type, asset_hash, prev_hash)
                      + build_aad(str(nonce)))


def meets_pow(hash_hex: str, difficulty: int) -> bool:
    return hash_hex.startswith("0" * difficulty)


def mine(idx: int, timestamp: str, actor_id: str, action: str, asset_type: str, asset_hash: str,
         prev_hash: str, difficulty: int = DIFFICULTY) -> tuple[int, str]:
    """Cari nonce terkecil yang membuat hash diawali `difficulty` digit nol."""
    base = hashlib.sha256(_prefix(idx, timestamp, actor_id, action, asset_type, asset_hash, prev_hash))
    target = "0" * difficulty
    nonce = 0
    while True:
        h = base.copy()
        h.update(build_aad(str(nonce)))
        digest = h.hexdigest()
        if digest.startswith(target):
            return nonce, digest
        nonce += 1


def sign_block(signing_key: rsa.RSAPrivateKey, hash_hex: str) -> str:
    return base64.b64encode(signing_key.sign(BLOCK_CONTEXT + bytes.fromhex(hash_hex), _PSS, hashes.SHA256())).decode()


def verify_block_signature(public_key_pem: str, hash_hex: str, signature_b64: str) -> bool:
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
        key.verify(base64.b64decode(signature_b64, validate=True), BLOCK_CONTEXT + bytes.fromhex(hash_hex),
                   _PSS, hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# --------------------------------------------------------------------------
# Genesis dan penambahan blok
# --------------------------------------------------------------------------
def genesis_block(difficulty: int = DIFFICULTY) -> Block:
    """Blok pertama yang selalu sama (laporan 3.7.2: genesis bernilai tetap)."""
    fields = (0, GENESIS_TIMESTAMP, SYSTEM_ACTOR, ACTION_GENESIS, "-", ZERO_HASH, ZERO_HASH)
    nonce, h = mine(*fields, difficulty=difficulty)
    return Block(*fields, nonce=nonce, hash=h, signature="")


def ensure_genesis(db: Database, difficulty: int = DIFFICULTY) -> None:
    if db.last_block() is None:
        db.append_block(genesis_block(difficulty))


def append(db: Database, *, actor_id: str, signing_key: rsa.RSAPrivateKey | None, action: str,
           asset_type: str, asset_hash: str, difficulty: int = DIFFICULTY,
           clock: Callable[[], str] = now_iso) -> Block:
    """Tambah satu blok: hitung PoW, tandatangani dengan kunci dongle pelaku, simpan."""
    if signing_key is None:
        raise ChainError("tidak ada kunci penandatangan dongle; login dulu")
    ensure_genesis(db, difficulty)
    last = db.last_block()
    fields = (last.idx + 1, clock(), actor_id, action, asset_type, asset_hash, last.hash)
    nonce, h = mine(*fields, difficulty=difficulty)
    block = Block(*fields, nonce=nonce, hash=h, signature=sign_block(signing_key, h))
    db.append_block(block)
    return block


def record(db: Database, session, action: str, asset_type: str, asset_hash: str,
           difficulty: int = DIFFICULTY) -> Block:
    """Catat peristiwa atas nama pengguna yang sedang login (session dari auth.login)."""
    return append(db, actor_id=session.user.id, signing_key=session.signing_key, action=action,
                  asset_type=asset_type, asset_hash=asset_hash, difficulty=difficulty)


# --------------------------------------------------------------------------
# Validasi
# --------------------------------------------------------------------------
@dataclass
class ChainReport:
    blocks: int
    problems: list[tuple[int, str]] = field(default_factory=list)  # (idx, alasan)
    unrecorded_assets: list[str] = field(default_factory=list)  # aset tersimpan tanpa blok yang cocok
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems and not self.unrecorded_assets

    @property
    def first_bad(self) -> int | None:
        return min((i for i, _ in self.problems), default=None)


def _stored_assets(db: Database, dek: bytes | None) -> tuple[dict[str, set[str]], list[str]]:
    """SHA-256 aset yang benar-benar tersimpan sekarang, per jenis. Kolom yang dibaca di sini
    semuanya kolom terbuka, kecuali paket teks yang butuh DEK."""
    assets: dict[str, set[str]] = {ASSET_TEXT: set(), ASSET_FILE: set(), ASSET_IMAGE: set(),
                                   ASSET_REPORT: set(), ASSET_USER: set()}
    notes: list[str] = []
    for (rid,) in db.conn.execute("SELECT id FROM reports"):
        assets[ASSET_REPORT].add(ref_hash(ASSET_REPORT, rid))
    for (uid,) in db.conn.execute("SELECT id FROM users"):
        assets[ASSET_USER].add(ref_hash(ASSET_USER, uid))
    for kind, sql in ((ASSET_FILE, "SELECT enc_path FROM attachments"), (ASSET_IMAGE, "SELECT png_path FROM stego_images")):
        for (path,) in db.conn.execute(sql):
            if os.path.isfile(path):
                assets[kind].add(sha256_file(path))
            else:
                notes.append(f"{kind} {path} hilang dari disk")
    if dek is None:
        notes.append("paket teks tidak diperiksa (butuh DEK; login sebagai Admin)")
    else:
        try:
            for r in db.list_reports(dek):
                if r.body_pkg is not None:
                    assets[ASSET_TEXT].add(sha256_hex(r.body_pkg.encode("ascii")))
        except DecryptionError:
            notes.append("paket teks tidak bisa dibuka dengan DEK ini")
    return assets, notes


def validate_chain(db: Database, dek: bytes | None = None, difficulty: int = DIFFICULTY) -> ChainReport:
    """Lima pemeriksaan per blok (laporan 3.7.3), ditambah urutan idx dan genesis."""
    chain = db.get_chain()
    report = ChainReport(blocks=len(chain))
    if not chain:
        report.problems.append((0, "rantai kosong: blok genesis tidak ada"))
        return report

    pubkeys = {uid: pem for uid, pem in db.conn.execute("SELECT id, sign_pubkey FROM users")}
    assets, notes = _stored_assets(db, dek)
    report.notes.extend(notes)
    seen_send: dict[str, set[str]] = {ASSET_TEXT: set(), ASSET_FILE: set(), ASSET_IMAGE: set()}
    genesis = genesis_block(difficulty)

    for pos, b in enumerate(chain):
        def bad(reason: str) -> None:
            report.problems.append((b.idx, reason))

        if b.idx != pos:
            bad(f"nomor blok melompat (seharusnya {pos}): ada blok yang dihapus")
        if pos == 0:
            if b != genesis:
                bad("blok genesis berbeda dari nilai tetapnya")
            continue
        # 1. hash dihitung ulang
        if block_hash(b.idx, b.timestamp, b.actor_id, b.action, b.asset_type, b.asset_hash,
                      b.prev_hash, b.nonce) != b.hash:
            bad("hash tidak cocok dengan isi blok: isi blok diubah")
        # 2. rantai
        if b.prev_hash != chain[pos - 1].hash:
            bad("prev_hash tidak sama dengan hash blok sebelumnya")
        # 3. proof of work
        if not meets_pow(b.hash, difficulty):
            bad(f"hash tidak memenuhi proof of work ({difficulty} digit nol)")
        # 4. tanda tangan pelaku
        pem = pubkeys.get(b.actor_id)
        if pem is None:
            bad("pelaku tidak terdaftar")
        elif not verify_block_signature(pem, b.hash, b.signature):
            bad("tanda tangan tidak valid untuk pelaku ini")
        # 5. aset cocok dengan yang tersimpan
        if b.action == ACTION_SEND and b.asset_type in seen_send:
            seen_send[b.asset_type].add(b.asset_hash)
            if b.asset_type == ASSET_TEXT and dek is None:
                continue
            if b.asset_hash not in assets[b.asset_type]:
                bad("aset tercatat tidak cocok dengan yang tersimpan: berkas/paket diubah atau hilang")
        elif b.action in (ACTION_OPEN, ACTION_STATUS) and b.asset_hash not in assets[ASSET_REPORT]:
            bad("laporan yang dirujuk tidak ada")
        elif b.action == ACTION_REGISTER and b.asset_hash not in assets[ASSET_USER]:
            bad("pengguna yang dirujuk tidak ada")

    for kind in (ASSET_FILE, ASSET_IMAGE) + ((ASSET_TEXT,) if dek is not None else ()):
        for h in sorted(assets[kind] - seen_send[kind]):
            report.unrecorded_assets.append(f"{kind}: {h[:16]}... tidak tercatat di rantai")
    return report


def verify_receipt(db: Database, idx: int, hash_hex: str, difficulty: int = DIFFICULTY) -> bool:
    """Tanda terima Pelapor (laporan 3.7.4): blok idx masih ada dengan hash yang sama, dan
    rantai sampai blok itu sah. Mendeteksi ujung rantai yang dipotong atau dibangun ulang."""
    chain = db.get_chain()
    if idx <= 0 or idx >= len(chain) or chain[idx].hash != hash_hex.strip().lower():
        return False
    report = validate_chain(db, None, difficulty)
    return all(i > idx for i, _ in report.problems)
