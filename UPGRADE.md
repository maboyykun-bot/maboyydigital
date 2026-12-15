# Upgrade dan rollback MaboyyDigital v17.71

Paket ini menggunakan struktur direktori, skema, dependensi dan konfigurasi v17.70. Versi rilis ada pada nama ZIP dan CHANGELOG.md. Pemeriksaan versi internal di main.py mengharuskan bot dan tujuh modul memakai angka yang sama, termasuk KlikQRIS. Karena itu angka internal dan banner startup tetap 17.70. Catat identitas rilis melalui checksum ZIP atau commit yang dipasang.

## Sebelum mengganti kode

1. Simpan salinan lengkap source v17.70, identitas commit atau deployment, dan konfigurasi hosting secara aman. Cadangkan variabel rahasia di tempat terproteksi, terpisah dari repositori dan ZIP. Catat lokasi volume, DB_PATH yang benar dan akun Payinaja yang aktif.
2. Ekstrak paket ke direktori terpisah. Verifikasi Python 3.12 dan dependensi sesuai requirements.txt. Dari root hasil ekstraksi jalankan `python -m compileall -q .` dan `python -m unittest discover -s tests -v`. Gunakan lingkungan uji terpisah tanpa kredensial produksi.
3. Catat invoice pending dan pembayaran yang sedang diproses. Jadwalkan jeda singkat, hentikan proses bot lama secara normal, dan pastikan tidak ada proses lain yang menulis ke database. Pembayaran di provider tetap bisa berlangsung selama jeda.
4. Buat backup konsisten dengan SQLite Online Backup API atau perintah `.backup` SQLite pada database yang benar. Simpan di luar direktori aplikasi dan volume yang akan diganti. Jalankan `PRAGMA integrity_check;` pada salinan dan pastikan hasilnya `ok`. Hindari menyalin hanya file utama saat transaksi masih ada di WAL.

## Pemasangan dan verifikasi

1. Pasang source paket di root aplikasi dengan struktur yang sama. Untuk instalasi persis v17.70, hanya bot.py dan payinaja_gateway.py yang berubah pada runtime. Pertahankan .env, volume, database beserta file pendamping, backup, token bot, merchant, server, endpoint dan pengaturan provider. Jangan menyalin .env.example ke .env atau membuat database kosong. Tidak ada migrasi baru.
2. Pastikan DB_PATH menunjuk file lama sebelum restart. Jalankan satu instance melalui perintah hosting existing `python main.py`. Periksa log launcher, STARTUP READY, kesehatan /health, akses SQLite dan status Payinaja. Periksa apakah ada error impor, otorisasi, polling ganda atau penguncian berulang. Jika data lama tidak tampak, hentikan proses dan periksa kembali volume serta DB_PATH.
3. Buka ⭐ Rating Toko. Cocokkan statistik dan lima ulasan awal. Jika ada lebih dari lima komentar, uji navigasi maju, mundur, Segarkan Rating dan Kembali ke /start.
4. Di lingkungan uji, gunakan simulasi pada tests/test_v1771.py untuk memeriksa top-up, pemulihan setelah restart dan checkout produk. Di produksi, pantau transaksi sah berikutnya tanpa membuat pembayaran uji. Pastikan QRIS muncul otomatis dan pembukaan kembali memakai invoice asal. Setelah restart, pengguna harus meminta pembukaan invoice lama untuk menampilkan QR kembali. Polling pembayaran tetap berjalan.
5. Cocokkan transaksi berhasil dengan Payinaja dan riwayat bot. Periksa topups.status completed, gateway SETTLED, satu wallet_ledger bertipe TOPUP per referensi dan pengguna, saldo bertambah sesuai nominal tanpa biaya, serta satu struk. Untuk produk, periksa voucher, pengiriman, stok, struk dan permintaan rating. Status REVIEW perlu pemeriksaan owner sesuai prosedur lama. Jangan memaksa kredit atau membuat tagihan pengganti ketika status belum pasti.

## Rollback tanpa kehilangan transaksi baru

1. Catat invoice yang berubah sejak upgrade. Hentikan instance v17.71 dengan tertib dan buat backup konsisten baru dari database terkini, termasuk seluruh transaksi setelah upgrade. Simpan juga log yang telah disamarkan untuk diagnosis.
2. Kembalikan source atau commit v17.70 dari backup. Pertahankan database terkini, volume dan konfigurasi semula. Jangan memulihkan snapshot database pra-upgrade di atas data berjalan. Tidak ada migrasi yang perlu dibalik.
3. Mulai satu instance v17.70. Periksa log, polling dan invoice yang masih terbuka. Cocokkan status Payinaja, saldo, ledger, struk, pengiriman dan stok dengan catatan sebelum rollback. Bila terjadi selisih, pertahankan kedua backup dan lakukan rekonsiliasi per invoice sebelum koreksi apa pun. Keterbatasan pemulihan QR top-up lama dapat muncul kembali di v17.70. Untuk tombol pagination dari v17.71, buka ulang Rating Toko lewat menu lama.
