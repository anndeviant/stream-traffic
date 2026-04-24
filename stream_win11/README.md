# Streaming QUIC Capture + LightGBM

Folder ini adalah workflow final yang disederhanakan untuk capture + prediksi real-time.

## Alur Utama

1. `stream_capture_integrated.py` menangkap flow QUIC.
2. Saat flow selesai (timeout), fitur diekstrak otomatis.
3. Fitur diproses dengan scaler training.
4. Model LightGBM memprediksi kategori.
5. Hasil ditulis ke file output raw flow dan output prediksi.

## Struktur Penting

- `stream_capture_integrated.py`: capture + inference terintegrasi.
- `dashboard_control.py`: dashboard Streamlit untuk start/stop proses, ubah timeout, lihat log, dan pantau prediksi.
- `predict_service.py`: service prediksi per flow.
- `feature_extraction.py`: feature extraction + feature selection (24 fitur final sesuai training).
- `artifact_loader.py`: loader model/scaler/label mapping.
- `artifacts/lightgbm_model.pkl`: model LightGBM.
- `artifacts/scaler_params.pkl`: scaler dari training.
- `data/label_mapping.csv`: mapping label numerik ke nama kategori.
- `data/servicemap.csv`: rule mapping SNI/domain.

## Menjalankan Capture Langsung

```bash
python streaming/stream_capture_integrated.py --idle-timeout 30 --active-timeout 300
```

Output default:

- Raw flow: `streaming/output/capture_quic_flows.jsonl`
- Prediksi: `streaming/output/predictions.jsonl`
- Runtime log (jika dari dashboard): `streaming/output/capture_runtime.log`

## Menjalankan Dashboard Kontrol

```bash
streamlit run streaming/dashboard_control.py
```

Fitur dashboard:

- Tombol `Start Capture` dan `Stop Capture`
- Input `IDLE_TIMEOUT_SECONDS` dan `ACTIVE_TIMEOUT_SECONDS`
- Indikator status proses (`RUNNING` / `STOPPED`)
- Panel runtime log proses
- Monitoring live predictions

## Catatan

- Inference default memakai scaler yang sama dengan training.
- Jika artefak model/scaler tidak ditemukan atau gagal load, capture tetap berjalan tetapi prediksi dinonaktifkan.
