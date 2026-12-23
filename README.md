# Sistem Rental Mobil (Secure Containerized Application)

Python + Flask + SQLite, dijalankan dengan Docker.

## Fitur

| Fitur | ADMIN | USER |
|---|---|---|
| Login / logout, dashboard | Ya | Ya |
| Lihat dan cari mobil | Ya | Ya |
| Tambah, ubah, hapus mobil | Ya | Tidak |
| Transaksi sewa, pengembalian, hapus riwayat | Ya | Tidak |
| Audit log (`/admin`) | Ya | Tidak |

## Struktur

```
app.py            aplikasi (route, database, security)
templates/        halaman HTML
static/           CSS
Dockerfile        resep image
.dockerignore     file yang tidak boleh masuk image
buat_env.py       membuat .env berisi secret acak
tests/            pengujian otomatis
docs/KEAMANAN.md  security assessment, matriks, Zero Trust, jawaban analisis
screenshots/      tampilan aplikasi
```

## Menjalankan dengan Docker

Buka Docker Desktop, lalu di terminal VS Code (folder proyek):

```bash
python buat_env.py          # membuat .env; password login ada di file ini
docker build -t rental-mobil .
docker run -d --name rental -p 127.0.0.1:5000:5000 --env-file .env -v rental-data:/app/data --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges rental-mobil
```

Buka http://localhost:5000

| Opsi | Fungsi |
|---|---|
| `127.0.0.1:5000:5000` | hanya bisa diakses dari komputer sendiri |
| `--env-file .env` | secret diberikan saat container dijalankan, tidak disimpan di image |
| `-v rental-data:/app/data` | database tetap ada walau container dihapus |
| `--read-only --tmpfs /tmp` | filesystem container tidak bisa diubah (kecuali data dan /tmp) |
| `--cap-drop ALL` | mencabut semua Linux capability |
| `--security-opt no-new-privileges` | proses tidak bisa menaikkan hak akses |

Hentikan dan hapus container: `docker rm -f rental`

Password akun hanya dibaca saat akun pertama kali dibuat. Untuk mengganti password,
hapus data lama: `docker rm -f rental` lalu `docker volume rm rental-data`
(seluruh data ikut terhapus).

## Menjalankan tanpa Docker (pengembangan)

```bash
pip install -r requirements.txt
python buat_env.py
python app.py
```

## Pengujian otomatis

```bash
pip install -r requirements.txt pytest
python -m pytest -v
```

## Perintah untuk screenshot wajib

```bash
docker images                                  # hasil docker images
docker ps                                      # hasil docker ps
docker logs rental                             # monitoring/logging
docker exec rental whoami                      # harus: app (bukan root)
docker exec rental id
docker exec rental ls -a /app                  # tidak ada file .env
docker exec rental touch /app/coba             # harus gagal (read-only)
docker inspect rental --format "{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}"
docker scout cves rental-mobil                 # vulnerability scanning (perlu login Docker)
```
