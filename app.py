"""Sistem Rental Mobil - Flask + SQLite dengan security control dasar."""
import logging
import os
import secrets
import sqlite3
import time
from datetime import date, datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

MAX_FAILED = 5          # percobaan login gagal sebelum dikunci
LOCK_SECONDS = 300      # lama penguncian (detik)
MIN_PASSWORD = 10       # panjang minimal password akun

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','user')),
    session_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cars (
    id INTEGER PRIMARY KEY,
    plate TEXT NOT NULL UNIQUE,
    brand TEXT NOT NULL,
    model TEXT NOT NULL,
    year INTEGER NOT NULL,
    daily_rate INTEGER NOT NULL CHECK (daily_rate > 0),
    status TEXT NOT NULL DEFAULT 'tersedia'
        CHECK (status IN ('tersedia','disewa','servis'))
);
CREATE TABLE IF NOT EXISTS rentals (
    id INTEGER PRIMARY KEY,
    car_id INTEGER NOT NULL REFERENCES cars(id) ON DELETE RESTRICT,
    customer_name TEXT NOT NULL,
    customer_phone TEXT NOT NULL,
    start_date TEXT NOT NULL,
    days INTEGER NOT NULL CHECK (days BETWEEN 1 AND 90),
    total INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'aktif' CHECK (status IN ('aktif','selesai'))
);
CREATE TABLE IF NOT EXISTS login_attempts (
    key TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    last_failure REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""

SAMPLE_CARS = [
    ("B 1234 RNT", "Toyota", "Avanza", 2023, 350000),
    ("B 5678 RNT", "Honda", "Brio", 2022, 300000),
    ("D 9012 RNT", "Mitsubishi", "Xpander", 2024, 450000),
]


def require_env(name):
    """Secret wajib berasal dari environment variable, tanpa nilai default."""
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"Environment variable {name} belum diisi. Lihat README.md")
    return value


def connect(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = connect(path)
    with conn:
        conn.executescript(SCHEMA)
        for prefix, default_name, role in (("ADMIN", "admin", "admin"),
                                           ("USER", "user", "user")):
            username = os.environ.get(f"{prefix}_USERNAME", default_name)
            if conn.execute("SELECT 1 FROM users WHERE username = ?",
                            (username,)).fetchone():
                continue
            password = require_env(f"{prefix}_PASSWORD")
            if len(password) < MIN_PASSWORD:
                raise RuntimeError(
                    f"{prefix}_PASSWORD minimal {MIN_PASSWORD} karakter")
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?,?,?)",
                (username, generate_password_hash(password), role))
        if not conn.execute("SELECT 1 FROM cars").fetchone():
            conn.executemany(
                "INSERT INTO cars (plate, brand, model, year, daily_rate) "
                "VALUES (?,?,?,?,?)", SAMPLE_CARS)
    conn.close()


def create_app():
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=require_env("SECRET_KEY"),
        DATABASE=os.environ.get("DATABASE_PATH", "data/rental.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Set COOKIE_SECURE=1 jika aplikasi diakses lewat HTTPS
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    init_db(app.config["DATABASE"])
    register(app)
    return app


def db():
    if "db" not in g:
        g.db = connect(g.db_path)
    return g.db


def audit(action, detail="", username=None):
    """Catat aktivitas ke database dan log container (docker logs)."""
    username = username or (g.user["username"] if g.get("user") else "-")
    ip = request.remote_addr or "-"
    with db():
        db().execute(
            "INSERT INTO audit_logs (created_at, username, ip, action, detail) "
            "VALUES (?,?,?,?,?)",
            (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
             username, ip, action, detail))
    logging.info("AUDIT user=%r ip=%s action=%s detail=%r",
                 username, ip, action, detail)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            audit("ACCESS_DENIED", f"{request.method} {request.path}")
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def text_field(name, label, max_len=60):
    value = request.form.get(name, "").strip()
    if not value or len(value) > max_len:
        raise ValueError(f"{label} wajib diisi (maksimal {max_len} karakter).")
    return value


def int_field(name, label, low, high):
    try:
        value = int(request.form.get(name, ""))
    except ValueError:
        raise ValueError(f"{label} harus berupa angka.") from None
    if not low <= value <= high:
        raise ValueError(f"{label} harus antara {low} dan {high}.")
    return value


def car_form():
    return (
        text_field("plate", "Nomor polisi", 15).upper(),
        text_field("brand", "Merek"),
        text_field("model", "Model"),
        int_field("year", "Tahun", 1990, date.today().year + 1),
        int_field("daily_rate", "Tarif per hari", 1, 100_000_000),
    )


def register(app):
    @app.before_request
    def load_user_and_check_csrf():
        g.db_path = app.config["DATABASE"]
        g.user = None
        # Zero Trust: identitas dan role diverifikasi ulang dari database
        # pada setiap request, bukan dipercaya dari cookie.
        if "user_id" in session:
            row = db().execute(
                "SELECT id, username, role, session_version FROM users WHERE id = ?",
                (session["user_id"],)).fetchone()
            if row and row["session_version"] == session.get("version"):
                g.user = row
            else:
                session.clear()
        if request.method == "POST":
            expected = session.get("csrf_token", "")
            sent = request.form.get("csrf_token", "")
            if not expected or not secrets.compare_digest(expected.encode(),
                                                          sent.encode()):
                abort(400, "Token CSRF tidak valid. Muat ulang halaman.")

    @app.teardown_appcontext
    def close_db(_error):
        conn = g.pop("db", None)
        if conn:
            conn.close()

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
            "base-uri 'none'")
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def helpers():
        def csrf_token():
            if "csrf_token" not in session:
                session["csrf_token"] = secrets.token_urlsafe(32)
            return session["csrf_token"]
        return {"csrf_token": csrf_token}

    @app.template_filter("rupiah")
    def rupiah(value):
        return "Rp " + f"{value:,}".replace(",", ".")

    # ---------- Authentication ----------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html")

        username = request.form.get("username", "").strip()[:60]
        password = request.form.get("password", "")[:200]
        key = f"{request.remote_addr}|{username.lower()}"
        attempt = db().execute("SELECT * FROM login_attempts WHERE key = ?",
                               (key,)).fetchone()
        if attempt and time.time() - attempt["last_failure"] >= LOCK_SECONDS:
            attempt = None
        if attempt and attempt["failures"] >= MAX_FAILED:
            audit("LOGIN_LOCKED", username=username)
            flash("Terlalu banyak percobaan gagal. Coba lagi dalam 5 menit.", "error")
            return render_template("login.html"), 429

        user = db().execute("SELECT * FROM users WHERE username = ?",
                            (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            with db():
                db().execute("DELETE FROM login_attempts WHERE key = ?", (key,))
            session.clear()     # cegah session fixation
            session.permanent = True
            session["user_id"] = user["id"]
            session["version"] = user["session_version"]
            audit("LOGIN_SUCCESS", username=username)
            return redirect(url_for("dashboard"))

        failures = (attempt["failures"] if attempt else 0) + 1
        with db():
            db().execute("INSERT OR REPLACE INTO login_attempts VALUES (?,?,?)",
                         (key, failures, time.time()))
        audit("LOGIN_FAILED", username=username or "-")
        flash("Username atau password salah.", "error")
        return render_template("login.html"), 401

    @app.post("/logout")
    @login_required
    def logout():
        audit("LOGOUT")
        with db():   # cookie lama ikut tidak berlaku
            db().execute("UPDATE users SET session_version = session_version + 1 "
                         "WHERE id = ?", (g.user["id"],))
        session.clear()
        return redirect(url_for("login"))

    # ---------- Read (admin dan user) ----------
    @app.get("/")
    @login_required
    def dashboard():
        counts = dict(db().execute(
            "SELECT status, COUNT(*) FROM cars GROUP BY status").fetchall())
        return render_template("dashboard.html", counts=counts,
                               total=sum(counts.values()))

    @app.get("/cars")
    @login_required
    def cars():
        q = request.args.get("q", "").strip()[:60]
        like = f"%{q}%"
        rows = db().execute(   # parameterized query: aman dari SQL injection
            "SELECT * FROM cars WHERE brand LIKE ? OR model LIKE ? OR plate LIKE ? "
            "ORDER BY brand, model", (like, like, like)).fetchall()
        return render_template("cars.html", cars=rows, q=q)

    # ---------- Admin: kelola mobil ----------
    @app.get("/admin")
    @admin_required
    def admin():
        logs = db().execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50").fetchall()
        return render_template("admin.html", logs=logs)

    @app.route("/cars/new", methods=["GET", "POST"])
    @admin_required
    def car_new():
        if request.method == "POST":
            try:
                values = car_form()
                with db():
                    db().execute(
                        "INSERT INTO cars (plate, brand, model, year, daily_rate) "
                        "VALUES (?,?,?,?,?)", values)
                audit("CAR_CREATE", values[0])
                flash("Mobil ditambahkan.", "ok")
                return redirect(url_for("cars"))
            except ValueError as error:
                flash(str(error), "error")
            except sqlite3.IntegrityError:
                flash("Nomor polisi sudah terdaftar.", "error")
        return render_template("car_form.html", car=None, form=request.form)

    @app.route("/cars/<int:car_id>/edit", methods=["GET", "POST"])
    @admin_required
    def car_edit(car_id):
        car = db().execute("SELECT * FROM cars WHERE id = ?", (car_id,)).fetchone()
        if not car:
            abort(404)
        if request.method == "POST":
            try:
                values = car_form()
                status = request.form.get("status", "")
                with db():
                    db().execute(
                        "UPDATE cars SET plate=?, brand=?, model=?, year=?, "
                        "daily_rate=? WHERE id=?", (*values, car_id))
                    # Status 'disewa' hanya diatur oleh transaksi sewa
                    if status in ("tersedia", "servis"):
                        db().execute("UPDATE cars SET status=? WHERE id=? "
                                     "AND status != 'disewa'", (status, car_id))
                audit("CAR_UPDATE", values[0])
                flash("Data mobil diperbarui.", "ok")
                return redirect(url_for("cars"))
            except ValueError as error:
                flash(str(error), "error")
            except sqlite3.IntegrityError:
                flash("Nomor polisi sudah terdaftar.", "error")
        return render_template("car_form.html", car=car,
                               form=request.form if request.method == "POST" else car)

    @app.post("/cars/<int:car_id>/delete")
    @admin_required
    def car_delete(car_id):
        try:
            with db():
                deleted = db().execute("DELETE FROM cars WHERE id = ?",
                                       (car_id,)).rowcount
        except sqlite3.IntegrityError:
            flash("Mobil punya riwayat sewa, hapus riwayatnya lebih dulu.", "error")
        else:
            if not deleted:
                abort(404)
            audit("CAR_DELETE", f"id={car_id}")
            flash("Mobil dihapus.", "ok")
        return redirect(url_for("cars"))

    # ---------- Admin: transaksi sewa (berisi data pribadi pelanggan) ----------
    @app.get("/rentals")
    @admin_required
    def rentals():
        rows = db().execute(
            "SELECT r.*, c.plate, c.brand, c.model FROM rentals r "
            "JOIN cars c ON c.id = r.car_id ORDER BY r.id DESC").fetchall()
        available = db().execute(
            "SELECT * FROM cars WHERE status='tersedia' ORDER BY brand").fetchall()
        return render_template("rentals.html", rentals=rows, cars=available,
                               today=date.today().isoformat())

    @app.post("/rentals/new")
    @admin_required
    def rental_new():
        try:
            car_id = int_field("car_id", "Mobil", 1, 10**12)
            name = text_field("customer_name", "Nama pelanggan")
            phone = text_field("customer_phone", "Nomor telepon", 20)
            if not phone.lstrip("+").replace("-", "").replace(" ", "").isdigit():
                raise ValueError("Nomor telepon hanya boleh berisi angka.")
            try:
                start = date.fromisoformat(request.form.get("start_date", ""))
            except ValueError:
                raise ValueError("Tanggal mulai tidak valid.") from None
            days = int_field("days", "Lama sewa (hari)", 1, 90)
            with db():   # satu transaksi: cegah mobil disewa dua kali
                taken = db().execute(
                    "UPDATE cars SET status='disewa' WHERE id=? AND status='tersedia'",
                    (car_id,)).rowcount
                if not taken:
                    raise ValueError("Mobil tidak tersedia.")
                db().execute(   # total dihitung server, bukan dari form
                    "INSERT INTO rentals (car_id, customer_name, customer_phone, "
                    "start_date, days, total) SELECT id, ?, ?, ?, ?, daily_rate * ? "
                    "FROM cars WHERE id=?",
                    (name, phone, start.isoformat(), days, days, car_id))
            audit("RENTAL_CREATE", f"car_id={car_id}")
            flash("Transaksi sewa dibuat.", "ok")
        except ValueError as error:
            flash(str(error), "error")
        return redirect(url_for("rentals"))

    @app.post("/rentals/<int:rental_id>/return")
    @admin_required
    def rental_return(rental_id):
        with db():
            done = db().execute(
                "UPDATE rentals SET status='selesai' WHERE id=? AND status='aktif'",
                (rental_id,)).rowcount
            if done:
                db().execute(
                    "UPDATE cars SET status='tersedia' WHERE id="
                    "(SELECT car_id FROM rentals WHERE id=?)", (rental_id,))
        if done:
            audit("RENTAL_RETURN", f"id={rental_id}")
            flash("Mobil sudah dikembalikan.", "ok")
        return redirect(url_for("rentals"))

    @app.post("/rentals/<int:rental_id>/delete")
    @admin_required
    def rental_delete(rental_id):
        with db():
            deleted = db().execute(
                "DELETE FROM rentals WHERE id=? AND status='selesai'",
                (rental_id,)).rowcount
        if deleted:
            audit("RENTAL_DELETE", f"id={rental_id}")
            flash("Riwayat sewa dihapus.", "ok")
        return redirect(url_for("rentals"))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def error_page(error):
        return render_template("error.html", error=error), error.code


if __name__ == "__main__":
    # Hanya untuk pengembangan lokal; di container dipakai Gunicorn.
    from dotenv import load_dotenv
    load_dotenv()
    create_app().run(host="127.0.0.1", port=5000, debug=False)
