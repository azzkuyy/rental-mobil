"""Membuat file .env berisi secret acak. File .env tidak ikut Git maupun image."""
import pathlib
import secrets

path = pathlib.Path(__file__).with_name(".env")
if path.exists():
    raise SystemExit(".env sudah ada, tidak ditimpa.")
path.write_text(
    f"SECRET_KEY={secrets.token_hex(32)}\n"
    "ADMIN_USERNAME=admin\n"
    f"ADMIN_PASSWORD={secrets.token_urlsafe(12)}\n"
    "USER_USERNAME=user\n"
    f"USER_PASSWORD={secrets.token_urlsafe(12)}\n",
    encoding="utf-8")
print("File .env dibuat. Buka file tersebut untuk melihat password login.")
