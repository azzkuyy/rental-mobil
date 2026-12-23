import os
import re
import secrets
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASSWORDS = {"admin": secrets.token_urlsafe(12), "user": secrets.token_urlsafe(12)}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("ADMIN_PASSWORD", PASSWORDS["admin"])
    monkeypatch.setenv("USER_PASSWORD", PASSWORDS["user"])
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("USER_USERNAME", "user")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "test.db"))
    from app import create_app
    return create_app().test_client()


def token(client, url="/login"):
    client.get(url)
    with client.session_transaction() as s:
        return s["csrf_token"]


def post(client, url, **data):
    data["csrf_token"] = token(client, "/")
    return client.post(url, data=data)


def login(client, username, password=None):
    return client.post("/login", data={
        "csrf_token": token(client), "username": username,
        "password": password or PASSWORDS[username]})


CAR = dict(plate="F 1 AB", brand="Daihatsu", model="Xenia", year="2022",
           daily_rate="300000")


def test_1_login_benar(client):
    assert login(client, "admin").status_code == 302
    assert b"Dashboard" in client.get("/").data


def test_2_password_salah(client):
    assert login(client, "admin", "salah-sekali").status_code == 401
    assert client.get("/").status_code == 302


def test_3_user_ditolak_di_fungsi_admin(client):
    login(client, "user")
    assert client.get("/cars").status_code == 200
    for url in ("/admin", "/cars/new", "/cars/1/edit", "/rentals"):
        assert client.get(url).status_code == 403, url
    for url in ("/cars/new", "/cars/1/edit", "/cars/1/delete", "/rentals/new",
                "/rentals/1/return", "/rentals/1/delete"):
        assert post(client, url, **CAR).status_code == 403, url


def test_4_tidak_ada_secret_di_source():
    source = (ROOT / "app.py").read_text() + (ROOT / "Dockerfile").read_text()
    pattern = r"""(?i)(password|secret_key)\s*=\s*["'][^"']+["']"""
    assert not re.search(pattern, source)


def test_5_dockerfile_non_root():
    lines = (ROOT / "Dockerfile").read_text().splitlines()
    assert "USER app" in lines


def test_crud_mobil_dan_sewa(client):
    login(client, "admin")
    assert post(client, "/cars/new", **CAR).status_code == 302
    assert b"Xenia" in client.get("/cars").data
    post(client, "/cars/4/edit", **{**CAR, "model": "Sigra"}, status="tersedia")
    assert b"Sigra" in client.get("/cars").data
    rental = dict(car_id="4", customer_name="Budi", customer_phone="0812345678",
                  start_date="2026-12-23", days="3")
    post(client, "/rentals/new", **rental)
    assert b"Rp 900.000" in client.get("/rentals").data
    post(client, "/rentals/new", **rental)          # tidak boleh dobel
    assert client.get("/rentals").data.count(b"0812345678") == 1
    post(client, "/cars/4/delete")                  # masih ada riwayat
    assert b"Sigra" in client.get("/cars").data
    post(client, "/rentals/1/return")
    post(client, "/rentals/1/delete")
    post(client, "/cars/4/delete")
    assert b"Sigra" not in client.get("/cars").data


def test_csrf_ditolak(client):
    login(client, "admin")
    assert client.post("/cars/1/delete").status_code == 400


def test_lockout(client):
    for _ in range(5):
        assert login(client, "user", "salah-sekali").status_code == 401
    assert login(client, "user").status_code == 429


def test_cookie_lama_tidak_berlaku_setelah_logout(client):
    login(client, "admin")
    old = client.get_cookie("session").value
    post(client, "/logout")
    client.set_cookie("session", old)
    assert client.get("/").status_code == 302


def test_sql_injection_dan_xss(client):
    assert login(client, "' OR 1=1 --", "apa-saja-123").status_code == 401
    login(client, "admin")
    post(client, "/cars/new", **{**CAR, "brand": "<script>x</script>"})
    assert b"<script>x" not in client.get("/cars").data


def test_header_keamanan(client):
    headers = client.get("/login").headers
    assert headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in headers["Content-Security-Policy"]
