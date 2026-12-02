"""KLR versi terminal: ketujuh persyaratan tugas dalam satu program.

Login tiga faktor (dongle + password + wajah), laporan teks (super enkripsi), file
(ChaCha20-Poly1305), gambar (steganografi), basis data terenkripsi, dan blockchain
yang mencatat setiap peristiwa penting. Memakai flashdisk dan webcam asli.

Pemakaian (dari folder proyek, venv aktif):
    python tools/coba_login.py
    python tools/coba_login.py --root D:\\dongle_pelapor   (dongle di folder, untuk uji tanpa flashdisk kedua)

Data: data/klr.db, data/files/ (.enc), data/stego/ (PNG), data/unduhan/ (lampiran yang dibuka Admin).
Folder data/ ada di .gitignore. Untuk mulai dari nol, hapus data/klr.db beserta semua dongle.key.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime
from getpass import getpass

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from klr import auth, camera, chain, face, filecrypto, keys, stego, textcrypto  # noqa: E402
from klr import dongle as dg  # noqa: E402
from klr.db import STATUSES, Database, new_id  # noqa: E402
from klr.errors import KlrError  # noqa: E402

FILES_DIR = os.path.join("data", "files")
DOWNLOAD_DIR = os.path.join("data", "unduhan")
STEGO_DIR = os.path.join("data", "stego")


# --------------------------------------------------------------------------
# Bantuan
# --------------------------------------------------------------------------
def local_time(iso: str) -> str:
    """Waktu disimpan dalam UTC; tampilkan dalam zona waktu komputer (WIB)."""
    return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")


def ask_password(confirm: bool) -> str:
    pw = getpass("Password: ")
    if confirm and getpass("Ulangi password: ") != pw:
        raise ValueError("password tidak sama")
    return pw


def read_lines(prompt: str) -> str:
    print(f"{prompt} Akhiri dengan baris kosong.")
    lines = []
    while (line := input()) != "":
        lines.append(line)
    return "\n".join(lines)


def pick(items: list, label) -> object | None:
    if not items:
        print("Tidak ada data.")
        return None
    for i, item in enumerate(items, 1):
        print(f"  {i}) {label(item)}")
    choice = input("Nomor: ").strip()
    if not choice.isdigit() or not 1 <= int(choice) <= len(items):
        print("Nomor tidak valid.")
        return None
    return items[int(choice) - 1]


def pick_dongle_root(fixed: str | None, purpose: str) -> str:
    if fixed:
        return fixed
    drives = dg.list_removable_drives()
    if len(drives) != 1:
        raise ValueError(f"tancapkan tepat satu flashdisk untuk {purpose} (terdeteksi: {drives or 'tidak ada'})")
    return drives[0]


def receipt(block) -> None:
    print(f"  TANDA TERIMA blockchain: blok #{block.idx}")
    print(f"    hash {block.hash}")
    print("    Simpan dua nilai ini; bisa dicek kapan saja lewat menu 'Cek tanda terima'.")


def record(db: Database, session: auth.Session, action: str, asset_type: str, asset_hash: str):
    print("  Mencatat ke blockchain (proof of work)...")
    return chain.record(db, session, action, asset_type, asset_hash)


def report_label(db: Database):
    return lambda r: (f"{local_time(r.created_at)}  {r.kind:<6}  dari {db.get_user(r.reporter_id).username:<12}"
                      f"  status: {r.status:<8}  id {r.id[:8]}")


def print_chain_status(report: chain.ChainReport) -> None:
    if report.ok:
        print(f"Rantai blockchain: {report.blocks} blok, VALID.")
    else:
        if report.problems:
            print(f"PERINGATAN: rantai blockchain RUSAK mulai blok #{report.first_bad}.")
        else:
            print(f"PERINGATAN: rantai {report.blocks} blok utuh, tetapi ada aset tersimpan yang tidak tercatat.")
        for idx, why in report.problems:
            print(f"  blok #{idx}: {why}")
        for line in report.unrecorded_assets:
            print(f"  {line}")
    for note in report.notes:
        print(f"  catatan: {note}")


# --------------------------------------------------------------------------
# Inisialisasi, login, pendaftaran
# --------------------------------------------------------------------------
def setup_admin(db: Database, args) -> None:
    print("\n=== Sistem belum diinisialisasi: membuat Admin pertama ===")
    username = input("Username Admin: ").strip()
    password = ask_password(confirm=True)
    root = pick_dongle_root(args.root, "dongle Admin")
    if input(f"Tulis dongle.key Admin ke {root}? (y/n) ").strip().lower() != "y":
        sys.exit("Dibatalkan.")
    print("Jendela kamera akan terbuka. Ambil 5 sampel wajah Admin.")
    samples = camera.capture_embeddings(face.ENROLL_SAMPLES, "Daftar wajah Admin")
    print("Membuat kunci (beberapa detik)...")
    user = auth.initialize_admin(db, username=username, password=password, dongle_root=root, face_samples=samples)
    signing_key = dg.load_dongle(os.path.join(root, dg.DONGLE_FILENAME)).signing_key
    chain.append(db, actor_id=user.id, signing_key=signing_key, action=chain.ACTION_REGISTER,
                 asset_type=chain.ASSET_USER, asset_hash=chain.ref_hash(chain.ASSET_USER, user.id))
    print(f"Admin '{user.username}' dibuat dan dicatat di blockchain.")


def do_login(db: Database, args) -> auth.Session | None:
    password = getpass("Password: ")
    try:
        session = auth.login(db, password=password, capture_face=lambda: camera.capture_one("Login wajah"),
                             dongle_roots=[args.root] if args.root else None, threshold=args.ambang)
    except auth.AuthError as exc:
        print(f"DITOLAK pada langkah [{exc.step}]: {exc}")
        return None
    print(f"LOLOS. Selamat datang, {session.user.username} ({session.user.role}).")
    print("  DEK terbuka di memori." + ("  Kunci privat enkripsi Admin terbuka." if session.is_admin else ""))
    return session


def register(db: Database, session: auth.Session) -> None:
    username = input("Username Pelapor baru: ").strip()
    password = ask_password(confirm=True)
    loc = input("Lokasi dongle Pelapor (Enter = flashdisk; atau path folder): ").strip()
    if not loc:
        input("Cabut flashdisk Admin, tancapkan flashdisk KOSONG untuk Pelapor, lalu tekan Enter...")
    root = pick_dongle_root(loc or None, "dongle Pelapor")
    print("Jendela kamera akan terbuka. Ambil 5 sampel wajah Pelapor.")
    samples = camera.capture_embeddings(face.ENROLL_SAMPLES, f"Daftar wajah {username}")
    user = auth.register_pelapor(db, session, username=username, password=password, dongle_root=root,
                                 face_samples=samples)
    print(f"Pelapor '{user.username}' terdaftar, dongle di {root}.")
    record(db, session, chain.ACTION_REGISTER, chain.ASSET_USER, chain.ref_hash(chain.ASSET_USER, user.id))


# --------------------------------------------------------------------------
# Pelapor
# --------------------------------------------------------------------------
def admin_public_key(db: Database):
    return keys.load_encryption_public_key(db.get_admin().enc_pubkey)


def send_report(db: Database, session: auth.Session) -> None:
    text = read_lines("Tulis laporan.")
    if not text:
        print("Laporan kosong, dibatalkan.")
        return
    report_id = new_id()
    pkg = textcrypto.encrypt_text(text, admin_public_key(db), report_id, session.user.id)
    db.add_report(session.dek, report_id=report_id, reporter_id=session.user.id, kind="teks", body_pkg=pkg)
    print(f"Terkirim. id laporan: {report_id}")
    print(f"  paket hybrid (awal): {pkg[:60]}...")
    receipt(record(db, session, chain.ACTION_SEND, chain.ASSET_TEXT, chain.sha256_hex(pkg.encode("ascii"))))


def send_file_report(db: Database, session: auth.Session) -> None:
    path = input("Path file (boleh hasil 'Copy as path'): ").strip().strip('"')
    note = input("Keterangan singkat (boleh kosong): ").strip()
    pub = admin_public_key(db)
    report_id, attachment_id = new_id(), new_id()
    print("Mengenkripsi file...")
    ef = filecrypto.encrypt_file(path, FILES_DIR, pub, context=attachment_id)
    try:
        pkg = textcrypto.encrypt_text(note, pub, report_id, session.user.id) if note else None
        db.add_report(session.dek, report_id=report_id, reporter_id=session.user.id, kind="file", body_pkg=pkg)
        db.add_attachment(session.dek, attachment_id=attachment_id, report_id=report_id, enc_path=ef.enc_path,
                          size=ef.enc_size, filename=ef.meta.name)
    except BaseException:
        os.remove(ef.enc_path)
        raise
    print(f"Terkirim. id laporan: {report_id}")
    print(f"  disimpan sebagai : {ef.enc_path}  ({ef.enc_size:,} byte)")
    print(f"  SHA-256 asli     : {ef.meta.sha256}")
    print(f"  SHA-256 .enc     : {ef.enc_sha256}")
    if pkg:
        record(db, session, chain.ACTION_SEND, chain.ASSET_TEXT, chain.sha256_hex(pkg.encode("ascii")))
    receipt(record(db, session, chain.ACTION_SEND, chain.ASSET_FILE, ef.enc_sha256))


def send_image_report(db: Database, session: auth.Session) -> None:
    cover = input("Path gambar penutup PNG/BMP: ").strip().strip('"')
    message = read_lines("Tulis pesan rahasia yang disembunyikan di gambar.")
    if not message:
        print("Pesan kosong, dibatalkan.")
        return
    report_id, image_id = new_id(), new_id()
    out = os.path.join(STEGO_DIR, image_id + ".png")
    res = stego.embed(cover, out, message, admin_public_key(db), context=image_id)
    try:
        db.add_report(session.dek, report_id=report_id, reporter_id=session.user.id, kind="gambar", body_pkg=None)
        db.add_stego_image(image_id=image_id, report_id=report_id, png_path=out)
    except BaseException:
        os.remove(out)
        raise
    c = stego.compare(cover, out)
    print(f"Terkirim. id laporan: {report_id}")
    print(f"  gambar stego : {out}")
    print(f"  beda maksimum per kanal {c['max_diff']}, PSNR {c['psnr_db']:.1f} dB, metadata dibuang")
    print(f"  SHA-256      : {res.sha256}")
    receipt(record(db, session, chain.ACTION_SEND, chain.ASSET_IMAGE, res.sha256))


def my_reports(db: Database, session: auth.Session) -> None:
    reports = db.list_reports(session.dek, session.user.id)
    print(f"{len(reports)} laporan. Isi hanya bisa dibaca Admin; kamu hanya melihat status.")
    for r in reports:
        print(f"  {local_time(r.created_at)}  {r.id[:8]}  {r.kind:<6}  status: {r.status}")


def check_receipt(db: Database, session: auth.Session) -> None:
    idx = input("Nomor blok di tanda terima: ").strip().lstrip("#")
    h = input("Hash blok di tanda terima: ").strip()
    if not idx.isdigit():
        print("Nomor blok harus angka.")
        return
    if chain.verify_receipt(db, int(idx), h):
        print(f"SAH: blok #{idx} masih ada dengan hash yang sama, dan rantai sampai blok itu utuh.")
    else:
        print(f"TIDAK SAH: blok #{idx} hilang, hash-nya berbeda, atau rantai sebelum blok itu rusak.")


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
def open_report(db: Database, session: auth.Session) -> None:
    r = pick(db.list_reports(session.dek), report_label(db))
    if r is None:
        return
    print(f"\n[{local_time(r.created_at)}] dari {db.get_user(r.reporter_id).username}  status: {r.status}  id: {r.id}")
    if r.body_pkg:
        for line in textcrypto.decrypt_text(r.body_pkg, session.admin_private_key, r.id, r.reporter_id).splitlines():
            print(f"    {line}")
    for a in db.list_attachments(session.dek, r.id):
        print(f"    lampiran: {a.filename}  ({a.size:,} byte terenkripsi; simpan lewat menu 7)")
    for g in db.list_stego_images(r.id):
        print(f"    gambar stego: {g.png_path}  (ekstrak lewat menu 8)")
    record(db, session, chain.ACTION_OPEN, chain.ASSET_REPORT, chain.ref_hash(chain.ASSET_REPORT, r.id))


def change_status(db: Database, session: auth.Session) -> None:
    r = pick(db.list_reports(session.dek), report_label(db))
    if r is None:
        return
    status = pick(list(STATUSES), lambda s: s)
    if status is None:
        return
    db.update_status(session.dek, r.id, status)
    print(f"Status laporan {r.id[:8]} menjadi '{status}'. Blok hanya mencatat id laporan, bukan nilai statusnya.")
    record(db, session, chain.ACTION_STATUS, chain.ASSET_REPORT, chain.ref_hash(chain.ASSET_REPORT, r.id))


def verify_chain(db: Database, session: auth.Session) -> None:
    names = {u.id: u.username for u in db.list_users()}
    print(f"{'#':>3}  {'waktu':<16}  {'pelaku':<12}  {'aksi':<11}  {'jenis':<12}  hash")
    for b in db.get_chain():
        waktu = "(genesis)" if b.idx == 0 else local_time(b.timestamp)
        print(f"{b.idx:>3}  {waktu:<16}  {names.get(b.actor_id, b.actor_id)[:12]:<12}  {b.action:<11}  "
              f"{b.asset_type:<12}  {b.hash[:20]}...")
    print()
    print_chain_status(chain.validate_chain(db, session.dek))


def extract_image(db: Database, session: auth.Session) -> None:
    items = [(r, g) for r in db.list_reports(session.dek) for g in db.list_stego_images(r.id)]
    chosen = pick(items, lambda x: f"{x[1].png_path}  dari {db.get_user(x[0].reporter_id).username}, "
                                   f"{local_time(x[0].created_at)}")
    if chosen is None:
        return
    r, g = chosen
    message = stego.extract(g.png_path, session.admin_private_key, context=g.id)
    print("Pesan tersembunyi:")
    for line in message.splitlines():
        print(f"    {line}")
    record(db, session, chain.ACTION_OPEN, chain.ASSET_REPORT, chain.ref_hash(chain.ASSET_REPORT, r.id))


def save_attachment(db: Database, session: auth.Session) -> None:
    items = [a for r in db.list_reports(session.dek) for a in db.list_attachments(session.dek, r.id)]
    a = pick(items, lambda a: f"{a.filename}  ({a.size:,} byte terenkripsi)")
    if a is None:
        return
    out, meta = filecrypto.decrypt_file(a.enc_path, session.admin_private_key, DOWNLOAD_DIR, context=a.id)
    print(f"Tersimpan: {out}")
    print(f"  ukuran {meta.size:,} byte, SHA-256 {meta.sha256} (cocok dengan metadata)")
    record(db, session, chain.ACTION_OPEN, chain.ASSET_REPORT, chain.ref_hash(chain.ASSET_REPORT, a.report_id))


# --------------------------------------------------------------------------
# Menu
# --------------------------------------------------------------------------
MENU_GUEST = {"1": ("Login", None), "0": ("Keluar", None)}
MENU_ADMIN = {
    "2": ("Daftarkan Pelapor", register),
    "4": ("Buka laporan", open_report),
    "5": ("Ubah status", change_status),
    "6": ("Verifikasi rantai", verify_chain),
    "7": ("Simpan lampiran", save_attachment),
    "8": ("Ekstrak pesan gambar", extract_image),
    "9": ("Logout", None),
    "0": ("Keluar", None),
}
MENU_PELAPOR = {
    "3": ("Kirim laporan teks", send_report),
    "4": ("Cek tanda terima", check_receipt),
    "5": ("Status laporan saya", my_reports),
    "6": ("Kirim laporan file", send_file_report),
    "8": ("Kirim laporan gambar", send_image_report),
    "9": ("Logout", None),
    "0": ("Keluar", None),
}


def main(argv=None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=os.path.join("data", "klr.db"))
    parser.add_argument("--root", help="cari dongle di folder ini, bukan di flashdisk")
    parser.add_argument("--ambang", type=float, default=face.DEFAULT_THRESHOLD)
    args = parser.parse_args(argv)

    os.makedirs(os.path.dirname(args.db) or ".", exist_ok=True)
    with Database(args.db) as db:
        chain.ensure_genesis(db)
        if not db.is_initialized():
            try:
                setup_admin(db, args)
            except (KlrError, ValueError) as exc:
                sys.exit(f"Gagal: {exc}")
        print_chain_status(chain.validate_chain(db))  # laporan 3.7.3: diperiksa saat aplikasi dibuka

        session: auth.Session | None = None
        while True:
            print()
            menu = MENU_GUEST if session is None else MENU_ADMIN if session.is_admin else MENU_PELAPOR
            who = f"[{session.user.username}]" if session else "[belum login]"
            print(who, "  ".join(f"{k}) {label}" for k, (label, _) in menu.items()))
            choice = input("> ").strip()
            if choice not in menu:
                continue
            try:
                if choice == "0":
                    break
                if choice == "1":
                    session = do_login(db, args)
                elif choice == "9":
                    session.logout()
                    session = None
                    print("Logout. Kunci di memori sudah dihapus.")
                else:
                    menu[choice][1](db, session)
            except (KlrError, ValueError, OSError) as exc:
                print(f"Gagal: {exc}")
        if session:
            session.logout()


if __name__ == "__main__":
    main()
