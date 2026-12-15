# MaboyyDigital v17.71

Baseline tunggal berupa MaboyyDigital_v17.70.zip. Lihat [UPGRADE.md](UPGRADE.md) untuk pemasangan dan rollback.

## Added

* Navigasi ⬅️ Halaman Sebelumnya dan Halaman Berikutnya ➡️ pada Rating Toko existing, di atas Segarkan Rating.
* Pagination maksimal lima ulasan tertulis per halaman, urut created_at DESC lalu id DESC. Tombol hanya muncul ketika tersedia halaman tujuan.

## Fixed

* Perbaikan QRIS otomatis Payinaja untuk top-up saldo yang masih pending dari sesi sebelumnya. Pada v17.70, setelah restart dan permintaan ulang oleh pemilik, show_prior_hold hanya membuka QR pesanan. Permintaan top-up tidak tercatat untuk retry dan can_auto_deliver menolak top-up lama. Simulasi menunjukkan tidak ada edit media meski status sudah PENDING dan QR valid. Invoice top-up baru dengan respons provider valid berhasil pada baseline.
* Pemulihan memakai invoice dan pesan asal. Setelah permintaan pembeli, worker media yang ada dapat mencoba lagi ketika gambar tersedia. Restart saja tidak memicu pengiriman massal. Pembayaran yang terdeteksi tetap diproses melalui verifikasi dan settlement existing.
* Uji tambahan mendeteksi QR lama dapat dibuka lewat Cek Status ketika refresh timeout, atau lewat Tetap lanjutkan pembayaran setelah transaksi dibayar di provider. Pemulihan top-up lama sekarang menunggu pemeriksaan yang sesuai. Pada pengujian perbaikan, menu lain sempat tertinggal pada loading ketika kartu asal diperbarui. Jalur resume kini menghindari loading tersebut.

### Rincian perubahan runtime

| File dan fungsi | Alasan dan tindakan |
| --- | --- |
| bot.py · public_store_rating | Callback store:rating tetap halaman pertama. Validasi store:rating:page:N dengan callback_positive_numbers, batasi hingga halaman terakhir. Gunakan summary["with_comment"] yang sudah menghitung tepat komentar valid pada reviews. Baca ringkasan dan LIMIT/OFFSET terparameterisasi dalam satu transaksi baca. |
| payinaja_gateway.py · buyer_guard dan topup | Cari invoice top-up yang dapat dilanjutkan setelah pemeriksaan akses. Hindari menimpa menu lain dengan loading saat invoice sudah punya kartu sendiri. |
| payinaja_gateway.py · prior_checkout dan show_prior_hold | Hindari memakai status lokal lama ketika SQLite gagal. Catat permintaan pembeli dan buka QR pending yang memenuhi syarat melalui show_payment. |
| payinaja_gateway.py · show_payment dan can_auto_deliver | Izinkan retry invoice lama yang diminta secara eksplisit di sesi berjalan. Tahan gambar top-up lama ketika verifikasi bermasalah. |
| payinaja_gateway.py · show_status dan keep_payment | Ingat permintaan selama jeda retry gambar dan periksa ulang status top-up lama ketika pembeli memilih melanjutkan pembayaran. |

File baru berupa tests/test_v1771.py, CHANGELOG.md dan UPGRADE.md. Seluruh 20 file baseline lainnya identik, termasuk automatic_qris.py, payment_receipts.py, klikqris_gateway.py, main.py, requirements.txt dan railway.json.

## Preserved

* Nama, tampilan, statistik, distribusi bintang, format ulasan dan tombol lama Rating Toko. Halaman owner dan pemberian rating tidak diubah.
* Tampilan QRIS, format struk, QRIS Payinaja pembelian produk, KlikQRIS dan pemilihan provider.
* Skema database, data, konfigurasi, dependensi, mekanisme verifikasi, verify_topup_atomic, settlement, ledger, pengarsipan dan kebijakan pembayaran terlambat. Tidak ada migrasi.
* Kode fitur lain di luar lingkup. Nomor versi internal tetap 17.70 sesuai pemeriksaan lintas modul di main.py. Paket dan dokumentasi rilis menggunakan 17.71.

## Testing

Python 3.12.14 dengan versi dependensi dari requirements.txt. SQLite sementara dengan init_db asli. Mock Telegram dan respons HTTP Payinaja di batas Client.request, termasuk simulasi kegagalan unduh gambar. Tidak ada pembayaran nyata, kredensial produksi, akses database produksi atau deployment.

* PASS — `python -m compileall -q .`.
* PASS — `python -m unittest discover -s tests -v` menjalankan 32 tes. FAIL 0, ERROR 0, SKIP 0. Peringatan timeout, gambar, Telegram dan ketidakcocokan data berasal dari simulasi kegagalan.
* Pembanding v17.70 dengan suite yang sama menghasilkan 16 kegagalan asersi termasuk subtes, tanpa error. Ini mencakup ekspektasi pagination yang belum tersedia serta kasus pemulihan QR. Uji pembuatan baru, pengkreditan normal dan pembelian produk lulus pada kedua versi.

### Cakupan regresi dan smoke test

* Rating dengan 0, 1, 5, 6, 10, 11 dan 301 ulasan, waktu sama, komentar kosong, whitespace, rating tidak valid, HTML dan teks panjang. Navigasi dua arah, halaman ekstrem, perubahan jumlah data, refresh, tombol kembali, edit pesan dan urutan tanpa duplikasi. Teks halaman pertama identik dibanding baseline pada tujuh jumlah data tersebut dan satu variasi HTML panjang.
* Alur menu top-up, dispatch Aiogram, provider asal, QR baru tanpa Cek Status, gambar lambat, retry gambar dan edit Telegram, ID pesan, invoice pending, restart gateway, tiga invoice lama tanpa kirim massal, timeout create dan status, recovery melalui riwayat, polling bersama pemeriksaan manual serta settlement berulang.
* Verifikasi referensi, ID, nominal, total, net, fee, metode, akun, origin dan kepemilikan. Pembatalan, pembayaran saat pembatalan menunggu konfirmasi, kedaluwarsa, lock SQLite, restart setelah verifikasi dan setelah kredit. Top-up Rp10.000 dengan tagihan Rp10.100 menghasilkan satu kredit Rp10.000, satu entri ledger dan status SETTLED. Struk, percobaan ulang, pencegahan duplikasi dan arsip diuji.
* Pembelian produk dengan voucher, pemulihan, polling, pengiriman satu kali, stok, struk dan prompt rating. Caption, keyboard dan byte gambar QR pada fixture pembelian dan top-up baru identik dengan baseline.
* Impor, self-test launcher, dependensi runtime, inisialisasi ulang dan integritas SQLite, validasi skema serta filter callback. Dua filter lama cocok dengan topupmethod:auto: pada baseline. Uji dispatch membuktikan Aiogram menjalankan automatic_qris_topup lebih dulu dan tidak memanggil topup_entry KlikQRIS. Tidak ada handler tambahan untuk pembayaran.

### Batas pengujian dan risiko tersisa

* Hasil ini membuktikan kasus yang direproduksi secara lokal. Penyebab setiap kejadian di hosting belum bisa dipastikan tanpa log terkait. Belum diuji langsung terhadap Payinaja, Telegram, Railway, gangguan jaringan nyata, restart proses OS, beban produksi atau seluruh fitur di luar lingkup. Restart disimulasikan dengan Gateway baru di atas database yang sama. Validasi HTML lokal tidak menggantikan parser Telegram.
* Mekanisme lama menghindari pengiriman ulang secara buta ketika hasil pengiriman Telegram tanpa ID pesan tidak pasti. Setelah restart, pengguna perlu meminta pembukaan kembali invoice lama. Kartu asal dapat berada di bagian percakapan sebelumnya.
* Pagination menggunakan OFFSET. Jika ada perubahan ulasan di antara klik, isi halaman dapat bergeser. Nomor halaman yang sudah tidak tersedia diarahkan ke halaman terakhir.
