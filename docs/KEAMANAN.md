# Dokumen Keamanan Sistem Rental Mobil

## 1. Arsitektur dan flow

```
Browser -> Docker (port 5000) -> Gunicorn -> Flask
   Authentication -> Authorization (RBAC) -> Least Privilege -> Application -> SQLite (volume)
```

Database: `users`, `cars`, `rentals`, `login_attempts`, `audit_logs`.

## 2. Security assessment

| No | Temuan (jika tanpa kontrol) | Risiko |
|---|---|---|
| 1 | Tidak ada authentication | Pengguna tidak teridentifikasi |
| 2 | Semua user punya akses sama | Excessive privilege |
| 3 | Password/secret key di source code | Credential leakage |
| 4 | Container berjalan sebagai root | Privilege escalation |
| 5 | Tidak ada batas percobaan login | Brute force |
| 6 | Form tanpa token CSRF | Aksi dilakukan tanpa sepengetahuan admin |
| 7 | Input tidak divalidasi | SQL injection, XSS, data rusak |

## 3. Security audit matrix

| No | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|---|---|---|---|---|---|---|
| 1 | Akun user | Credential theft, brute force | Password lemah, login tanpa batas | High | Password minimal 10 karakter, hash scrypt, kunci 5 menit setelah 5 kali gagal | Fixed (tanpa MFA) |
| 2 | Database | Unauthorized access | Tidak ada authorization | High | RBAC di server, database tidak membuka port | Fixed |
| 3 | Source code / image | Secret leakage | Secret hard-code | High | Environment variable, .dockerignore, .gitignore | Fixed |
| 4 | Container | Privilege escalation | Root user | Medium | User non-root, cap-drop ALL, read-only, no-new-privileges | Fixed |
| 5 | Route admin | Unauthorized operation | Access control lemah | High | `admin_required` di setiap route admin | Fixed |
| 6 | Sesi login | Session hijacking / fixation | Cookie tidak aman | High | HttpOnly, SameSite, kedaluwarsa 30 menit, sesi dibatalkan saat logout | Partial (belum HTTPS) |
| 7 | Data pelanggan | CSRF, XSS, SQL injection | Input dipercaya begitu saja | High | Token CSRF, auto-escape Jinja, CSP, parameterized query, validasi input | Fixed |

## 4. Pengujian

| Test | Skenario | Cara | Hasil yang diharapkan | Tes otomatis |
|---|---|---|---|---|
| 1 | Login benar | Login admin dengan password dari .env | Masuk dashboard | `test_1_login_benar` |
| 2 | Password salah | Username benar, password salah | Ditolak (401) | `test_2_password_salah` |
| 3 | USER membuka /admin | Login user, ketik /admin di URL | 403 ACCESS DENIED | `test_3_user_ditolak_di_fungsi_admin` |
| 4 | Secret | `git grep -n -i password` dan `docker exec rental ls -a /app` | Tidak ada nilai password; .env tidak ada di image | `test_4_tidak_ada_secret_di_source` |
| 5 | Container | `docker exec rental whoami` | `app` | `test_5_dockerfile_non_root` |
| 6 | Brute force | 5 kali password salah, lalu coba lagi | Dikunci (429) | `test_lockout` |
| 7 | CSRF | POST tanpa token | Ditolak (400) | `test_csrf_ditolak` |

## 5. Zero Trust mini analysis

Prinsipnya "never trust, always verify".

- **Authentication:** semua halaman data mewajibkan login. Password disimpan sebagai hash.
- **Authorization:** setiap route admin memeriksa role di server. Menyembunyikan tombol saja tidak dianggap pengamanan.
- **Least privilege:** USER hanya melihat data mobil. Data pribadi pelanggan hanya untuk ADMIN. Proses di container berjalan sebagai user biasa.
- **Verification:** user dan role dibaca ulang dari database pada setiap request, token CSRF dicek pada setiap POST, dan input divalidasi di server.
- **Monitoring/logging:** login berhasil, login gagal, akses ditolak, dan perubahan data dicatat di tabel `audit_logs` dan `docker logs`.

## 6. Pertanyaan analisis

**1. Perbedaan authentication dan authorization?**
Authentication memastikan siapa pengguna (login username dan password). Authorization menentukan apa yang boleh dilakukan setelah login (ADMIN mengelola data, USER hanya melihat).

**2. Mengapa butuh RBAC?**
Tugas pengguna berbeda. Tanpa RBAC, akun yang hanya perlu melihat daftar mobil bisa menghapus mobil atau membaca data pelanggan.

**3. Risiko jika semua user admin?**
Salah hapus, manipulasi transaksi, kebocoran data pelanggan, dan satu akun yang dibobol berarti seluruh sistem dikuasai.

**4. Risiko password database di source code?**
Siapa pun yang membaca repository atau image mendapat password, password tetap ada di riwayat Git, dan menggantinya harus mengubah kode. SQLite tidak memakai password; risiko yang sama berlaku untuk SECRET_KEY dan password akun awal.

**5. Risiko container sebagai root?**
Jika aplikasi dibobol, penyerang langsung punya hak root di container, bisa mengubah file aplikasi, dan dampaknya lebih besar bila ada celah container escape atau volume host.

**6. Asset paling penting?**
Data pelanggan (nama, telepon), data transaksi, akun admin, SECRET_KEY, dan database.

**7. Tiga threat?**
Brute force pada login, akses tanpa izin ke fungsi admin, dan pencurian secret. Lainnya: SQL injection, XSS, CSRF.

**8. Tiga vulnerability?**
Sesuai assessment bagian 2: password/secret hard-code, container berjalan sebagai root, dan tidak ada pembatasan akses. Yang masih tersisa: belum ada HTTPS dan MFA.

**9. Bagaimana control mengurangi risiko?**
Hash dan lockout memperlambat pembobolan akun, RBAC membatasi dampak akun biasa, environment variable menjauhkan secret dari kode, dan non-root serta read-only membatasi apa yang bisa dilakukan penyerang di container.

**10. Penerapan Zero Trust?**
Lihat bagian 5.

## 7. Keterbatasan dan pengembangan selanjutnya

- Belum memakai HTTPS. Di server sungguhan, pasang reverse proxy TLS dan set `COOKIE_SECURE=1`.
- Belum ada MFA, fitur ganti password, dan pengelolaan akun lewat web.
- Environment variable masih terlihat lewat `docker inspect`; produksi sebaiknya memakai secret manager.
- Lockout berdasarkan IP dan username, sehingga bisa dielakkan dari banyak IP.
- SQLite cocok untuk skala kecil.
