# FROM: image dasar. Varian "slim" lebih kecil sehingga attack surface berkurang.
FROM python:3.13-slim

# ENV: tidak membuat file .pyc dan log langsung tampil di "docker logs".
# Tidak ada secret di sini.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/app/data/rental.db

# WORKDIR: folder kerja di dalam container.
WORKDIR /app

# RUN: buat user biasa (bukan root) untuk menjalankan aplikasi.
RUN groupadd --system app && useradd --system --gid app --no-create-home app

# COPY + RUN: pasang dependency lebih dulu agar layer-nya bisa di-cache.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# COPY: hanya file aplikasi. Source code milik root sehingga tidak bisa diubah user app.
COPY app.py .
COPY templates/ templates/
COPY static/ static/

# Hanya folder database yang boleh ditulis user app.
RUN mkdir data && chown app:app data

# USER: proses berjalan sebagai non-root (least privilege).
USER app

# EXPOSE: dokumentasi port yang dipakai aplikasi.
EXPOSE 5000

# HEALTHCHECK: Docker memeriksa apakah aplikasi masih merespons.
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/login')"

# CMD: perintah saat container dijalankan (server WSGI, bukan server debug Flask).
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--preload", "--worker-tmp-dir", "/dev/shm", "--no-control-socket", "--access-logfile", "-", "app:create_app()"]
