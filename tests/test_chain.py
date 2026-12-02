import base64
import os

import numpy as np
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from klr import auth, chain
from klr import db as dbm
from klr import dongle as dg
from klr.db import Database, UserRecord
from klr.kdf import Argon2Params

D = 2  # kesulitan rendah supaya tes cepat; satu tes memakai 4 (bawaan laporan)
DEK = bytes(range(32))


@pytest.fixture(scope="module")
def kunci():
    return {n: rsa.generate_private_key(public_exponent=65537, key_size=2048) for n in ("admin", "pelapor", "luar")}


def _pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


@pytest.fixture
def env(tmp_path, kunci):
    path = str(tmp_path / "klr.db")
    db = Database(path)
    users = {}
    for name, role in (("admin", "admin"), ("pelapor", "pelapor")):
        u = UserRecord(id=dbm.new_id(), username=name, role=role, pw_hash="h", kek_salt=bytes(16),
                       dongle_id=dbm.new_id(), dongle_serial=None, sign_pubkey=_pem(kunci[name]),
                       face_template_enc="t")
        db.add_user(u)
        users[name] = u
    chain.ensure_genesis(db, D)
    yield db, users, tmp_path, path
    db.close()


def _add(db, users, kunci, who="pelapor", action=chain.ACTION_REGISTER, asset_type=chain.ASSET_USER, asset_hash=None):
    """Blok umum yang lolos kelima pemeriksaan (merujuk pengguna yang memang ada)."""
    return chain.append(db, actor_id=users[who].id, signing_key=kunci[who], action=action, asset_type=asset_type,
                        asset_hash=asset_hash or chain.ref_hash(chain.ASSET_USER, users["pelapor"].id), difficulty=D)


def _sql(path, query, params=()):
    import sqlite3

    conn = sqlite3.connect(path)
    with conn:
        conn.execute(query, params)
    conn.close()


def _file_block(db, users, kunci, tmp_path, name="a.enc", content=b"isi berkas terenkripsi"):
    """Lampiran sungguhan di basis data + blok kirim untuknya."""
    rid, aid = dbm.new_id(), dbm.new_id()
    path = str(tmp_path / name)
    open(path, "wb").write(content)
    db.add_report(DEK, report_id=rid, reporter_id=users["pelapor"].id, kind="file", body_pkg=None)
    db.add_attachment(DEK, attachment_id=aid, report_id=rid, enc_path=path, size=len(content), filename="x.pdf")
    return _add(db, users, kunci, action=chain.ACTION_SEND, asset_type=chain.ASSET_FILE,
                asset_hash=chain.sha256_file(path)), path, rid


# ------------------------------------------------------------ genesis dan struktur
def test_genesis_tetap_dan_hanya_sekali(env):
    db, *_ = env
    g = db.get_chain()[0]
    assert g == chain.genesis_block(D)
    assert (g.idx, g.prev_hash, g.action) == (0, chain.ZERO_HASH, "genesis")
    chain.ensure_genesis(db, D)
    assert len(db.get_chain()) == 1


def test_blok_tersambung_pow_dan_tanda_tangan(env, kunci):
    db, users, *_ = env
    b1 = _add(db, users, kunci)
    b2 = _add(db, users, kunci, who="admin", action=chain.ACTION_OPEN, asset_type=chain.ASSET_REPORT)
    assert (b1.idx, b2.idx) == (1, 2)
    assert b1.prev_hash == db.get_chain()[0].hash and b2.prev_hash == b1.hash
    assert chain.meets_pow(b1.hash, D) and chain.meets_pow(b2.hash, D)
    assert chain.verify_block_signature(users["pelapor"].sign_pubkey, b1.hash, b1.signature)
    assert b1.hash == chain.block_hash(b1.idx, b1.timestamp, b1.actor_id, b1.action, b1.asset_type,
                                       b1.asset_hash, b1.prev_hash, b1.nonce)


def test_kesulitan_bawaan_empat_digit_nol(tmp_path, kunci):
    with Database(str(tmp_path / "x.db")) as db:
        u = UserRecord(id="u1", username="a", role="admin", pw_hash="h", kek_salt=bytes(16), dongle_id="d1",
                       dongle_serial=None, sign_pubkey=_pem(kunci["admin"]), face_template_enc="t")
        db.add_user(u)
        b = chain.append(db, actor_id="u1", signing_key=kunci["admin"], action=chain.ACTION_REGISTER,
                         asset_type=chain.ASSET_USER, asset_hash=chain.ref_hash("pengguna", "u1"))
        assert b.hash.startswith("0000")
        assert chain.validate_chain(db).ok


def test_rantai_bersih_valid(env, kunci, tmp_path):
    db, users, *_ = env
    _file_block(db, users, kunci, tmp_path)
    r = chain.validate_chain(db, DEK, D)
    assert r.ok, r.problems
    assert r.blocks == 2


def test_hash_tidak_ambigu_antar_field():
    a = chain.block_hash(1, "t", "ab", "c", "x", "y", "z", 0)
    b = chain.block_hash(1, "t", "a", "bc", "x", "y", "z", 0)
    assert a != b


# ------------------------------------------------------------ manipulasi (skenario uji nomor 7)
def test_nilai_blok_diubah_terdeteksi_mulai_blok_itu(env, kunci):
    db, users, _, path = env
    for _ in range(4):
        _add(db, users, kunci)
    _sql(path, "UPDATE chain SET asset_hash = ? WHERE idx = 2", ("f" * 64,))
    r = chain.validate_chain(db, None, D)
    assert not r.ok
    assert r.first_bad == 2
    assert any("hash tidak cocok" in why for i, why in r.problems if i == 2)


def test_penyerang_menghitung_ulang_hash_tetap_ketahuan(env, kunci):
    """Isi diubah lalu hash dan PoW dihitung ulang: tanda tangan lama tidak cocok, blok berikutnya putus."""
    db, users, _, path = env
    blocks = [_add(db, users, kunci) for _ in range(3)]
    b = blocks[1]
    nonce, h = chain.mine(b.idx, b.timestamp, b.actor_id, b.action, b.asset_type, "e" * 64, b.prev_hash, D)
    _sql(path, "UPDATE chain SET asset_hash = ?, nonce = ?, hash = ? WHERE idx = ?", ("e" * 64, nonce, h, b.idx))
    r = chain.validate_chain(db, None, D)
    reasons = {}
    for i, why in r.problems:
        reasons.setdefault(i, []).append(why)
    assert r.first_bad == b.idx
    assert any("tanda tangan" in why for why in reasons[b.idx])
    assert any("prev_hash" in why for why in reasons[b.idx + 1])


def test_blok_atas_nama_orang_lain_ditolak(env, kunci):
    """Pelaku 'admin' tetapi ditandatangani kunci pelapor."""
    db, users, *_ = env
    chain.append(db, actor_id=users["admin"].id, signing_key=kunci["pelapor"], action=chain.ACTION_REGISTER,
                 asset_type=chain.ASSET_USER, asset_hash=chain.ref_hash("pengguna", users["pelapor"].id), difficulty=D)
    r = chain.validate_chain(db, None, D)
    assert r.first_bad == 1 and "tanda tangan" in r.problems[0][1]


def test_pelaku_tidak_terdaftar(env, kunci):
    db, users, *_ = env
    chain.append(db, actor_id="orang-luar", signing_key=kunci["luar"], action=chain.ACTION_SEND,
                 asset_type=chain.ASSET_FILE, asset_hash="a" * 64, difficulty=D)
    assert any("tidak terdaftar" in why for _, why in chain.validate_chain(db, None, D).problems)


def test_blok_tengah_dihapus_terdeteksi(env, kunci):
    db, users, _, path = env
    for _ in range(4):
        _add(db, users, kunci)
    _sql(path, "DELETE FROM chain WHERE idx = 2")
    r = chain.validate_chain(db, None, D)
    assert r.first_bad == 3
    assert any("melompat" in why for _, why in r.problems)


def test_genesis_diubah_terdeteksi(env):
    db, _, _, path = env
    _sql(path, "UPDATE chain SET timestamp = '2020-01-01T00:00:00+00:00' WHERE idx = 0")
    assert chain.validate_chain(db, None, D).first_bad == 0


def test_tanda_tangan_login_tidak_berlaku_untuk_blok(env, kunci):
    db, users, *_ = env
    b = _add(db, users, kunci)
    sig_login = kunci["pelapor"].sign(dg.LOGIN_CONTEXT + bytes.fromhex(b.hash), chain._PSS, hashes.SHA256())
    assert not chain.verify_block_signature(users["pelapor"].sign_pubkey, b.hash, base64.b64encode(sig_login).decode())


# ------------------------------------------------------------ tanda terima dan batas jaminan
def test_tanda_terima_valid(env, kunci):
    db, users, *_ = env
    b = _add(db, users, kunci)
    assert chain.verify_receipt(db, b.idx, b.hash, D)
    assert not chain.verify_receipt(db, b.idx, "0" * 64, D)
    assert not chain.verify_receipt(db, 99, b.hash, D)


def test_ujung_rantai_dipotong_hanya_ketahuan_lewat_tanda_terima(env, kunci):
    """Laporan 3.7.5: memotong ujung rantai tidak terdeteksi oleh validasi saja."""
    db, users, _, path = env
    blocks = [_add(db, users, kunci) for _ in range(4)]
    _sql(path, "DELETE FROM chain WHERE idx >= 3")
    assert chain.validate_chain(db, None, D).ok  # rantai yang tersisa tetap sah
    assert not chain.verify_receipt(db, blocks[2].idx, blocks[2].hash, D)  # tanda terima Pelapor membongkarnya
    assert chain.verify_receipt(db, blocks[0].idx, blocks[0].hash, D)


def test_tanda_terima_gagal_jika_blok_sebelumnya_rusak(env, kunci):
    db, users, _, path = env
    blocks = [_add(db, users, kunci) for _ in range(3)]
    _sql(path, "UPDATE chain SET actor_id = 'x' WHERE idx = 1")
    assert not chain.verify_receipt(db, blocks[2].idx, blocks[2].hash, D)


# ------------------------------------------------------------ aset (pemeriksaan ke-5)
def test_berkas_enc_diubah_terdeteksi(env, kunci, tmp_path):
    db, users, *_ = env
    b, path, _ = _file_block(db, users, kunci, tmp_path)
    with open(path, "ab") as fh:
        fh.write(b"tambahan")
    r = chain.validate_chain(db, DEK, D)
    assert r.first_bad == b.idx and "aset" in r.problems[0][1]
    assert r.unrecorded_assets  # berkas versi baru tidak punya catatan di rantai


def test_berkas_enc_hilang_terdeteksi(env, kunci, tmp_path):
    db, users, *_ = env
    b, path, _ = _file_block(db, users, kunci, tmp_path)
    os.remove(path)
    r = chain.validate_chain(db, DEK, D)
    assert r.first_bad == b.idx
    assert any("hilang" in n for n in r.notes)


def test_paket_teks_diperiksa_hanya_dengan_dek(env, kunci):
    db, users, *_ = env
    rid = dbm.new_id()
    pkg = base64.b64encode(os.urandom(300)).decode()
    db.add_report(DEK, report_id=rid, reporter_id=users["pelapor"].id, kind="teks", body_pkg=pkg)
    _add(db, users, kunci, action=chain.ACTION_SEND, asset_type=chain.ASSET_TEXT,
         asset_hash=chain.sha256_hex(pkg.encode()))
    assert chain.validate_chain(db, DEK, D).ok
    tanpa = chain.validate_chain(db, None, D)
    assert tanpa.ok and any("butuh DEK" in n for n in tanpa.notes)
    # laporan teks lain tanpa catatan di rantai
    db.add_report(DEK, report_id=dbm.new_id(), reporter_id=users["pelapor"].id, kind="teks", body_pkg="PAKET-LAIN")
    assert chain.validate_chain(db, DEK, D).unrecorded_assets


def test_rujukan_laporan_yang_tidak_ada(env, kunci):
    db, users, *_ = env
    _add(db, users, kunci, who="admin", action=chain.ACTION_OPEN, asset_type=chain.ASSET_REPORT,
         asset_hash=chain.ref_hash("laporan", "tidak-ada"))
    assert any("tidak ada" in why for _, why in chain.validate_chain(db, None, D).problems)


def test_ubah_status_tidak_membocorkan_nilai_status(env, kunci, tmp_path):
    db, users, *_ = env
    _, _, rid = _file_block(db, users, kunci, tmp_path)
    db.update_status(DEK, rid, "selesai")
    b = _add(db, users, kunci, who="admin", action=chain.ACTION_STATUS, asset_type=chain.ASSET_REPORT,
             asset_hash=chain.ref_hash("laporan", rid))
    assert "selesai" not in repr(b)
    assert chain.validate_chain(db, DEK, D).ok


# ------------------------------------------------------------ dengan sesi login sungguhan
def test_catat_lewat_sesi_login(tmp_path):
    rng = np.random.default_rng(0)
    wajah = rng.normal(size=128)
    wajah /= np.linalg.norm(wajah)
    fast = Argon2Params(memory_kib=1024, time_cost=1, parallelism=1)
    fd = tmp_path / "fd"
    fd.mkdir()
    with Database(str(tmp_path / "k.db")) as db:
        admin = auth.initialize_admin(db, username="admin", password="Admin#2026", dongle_root=str(fd),
                                      face_samples=[wajah + rng.normal(scale=.02, size=128) for _ in range(5)],
                                      params=fast)
        s = auth.login(db, password="Admin#2026", capture_face=lambda: wajah, dongle_roots=[str(fd)], params=fast)
        assert s.signing_key is not None
        b = chain.record(db, s, chain.ACTION_REGISTER, chain.ASSET_USER, chain.ref_hash("pengguna", admin.id), D)
        assert chain.verify_block_signature(admin.sign_pubkey, b.hash, b.signature)
        assert chain.validate_chain(db, s.dek, D).ok
        s.logout()
        with pytest.raises(chain.ChainError):
            chain.record(db, s, chain.ACTION_REGISTER, chain.ASSET_USER, "a" * 64, D)


def test_blok_tanpa_proof_of_work_ditolak(env, kunci):
    """Pengguna sah membuat blok bertanda tangan benar tetapi melewati proof of work."""
    db, users, *_ = env
    last = db.last_block()
    fields = (last.idx + 1, dbm.now_iso(), users["pelapor"].id, chain.ACTION_REGISTER, chain.ASSET_USER,
              chain.ref_hash(chain.ASSET_USER, users["pelapor"].id), last.hash)
    nonce = next(n for n in range(1000) if not chain.block_hash(*fields, n).startswith("0"))
    h = chain.block_hash(*fields, nonce)
    db.append_block(dbm.Block(*fields, nonce=nonce, hash=h, signature=chain.sign_block(kunci["pelapor"], h)))
    r = chain.validate_chain(db, None, D)
    assert r.problems == [(fields[0], "hash tidak memenuhi proof of work (2 digit nol)")]
