from __future__ import annotations

import json
import importlib
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd
import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

RUNTIME_LOG = OUTPUT_DIR / "capture_runtime.log"
PREDICTIONS_FILE = OUTPUT_DIR / "predictions.jsonl"
PID_FILE = OUTPUT_DIR / "capture.pid"


def _read_pid() -> int | None:
    if not PID_FILE.exists():
        return None
    try:
        return int(PID_FILE.read_text(encoding="utf-8").strip())
    except Exception:
        return None


def _write_pid(pid: int) -> None:
    PID_FILE.write_text(str(pid), encoding="utf-8")


def _clear_pid() -> None:
    if PID_FILE.exists():
        PID_FILE.unlink(missing_ok=True)


def _is_process_running(pid: int) -> bool:
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}"],
            capture_output=True,
            text=True,
            check=False,
        )
        output = (result.stdout or "") + (result.stderr or "")
        return str(pid) in output and "No tasks are running" not in output
    except Exception:
        return False


def _start_capture(idle_timeout: float, active_timeout: float) -> tuple[bool, str]:
    existing_pid = _read_pid()
    if existing_pid and _is_process_running(existing_pid):
        return False, f"Capture sudah berjalan (PID {existing_pid})"

    command = [
        sys.executable,
        str(BASE_DIR / "stream_capture_integrated.py"),
        "--idle-timeout",
        str(idle_timeout),
        "--active-timeout",
        str(active_timeout),
    ]

    with RUNTIME_LOG.open("a", encoding="utf-8") as log_file:
        log_file.write("\n=== Start Capture ===\n")
        process = subprocess.Popen(
            command,
            cwd=str(BASE_DIR),
            stdout=log_file,
            stderr=log_file,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )

    _write_pid(process.pid)
    return True, f"Capture dijalankan (PID {process.pid})"


def _stop_capture() -> tuple[bool, str]:
    pid = _read_pid()
    if not pid:
        return False, "PID capture tidak ditemukan"

    if not _is_process_running(pid):
        _clear_pid()
        return False, "Capture tidak berjalan"

    result = subprocess.run(
        ["taskkill", "/PID", str(pid), "/T", "/F"],
        capture_output=True,
        text=True,
        check=False,
    )

    _clear_pid()
    if result.returncode == 0:
        return True, f"Capture dihentikan (PID {pid})"

    message = (result.stdout or "") + (result.stderr or "")
    return False, f"Gagal menghentikan capture: {message.strip()}"


def _tail_lines(path: Path, n: int = 80) -> list[str]:
    if not path.exists():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        return lines[-n:]
    except Exception:
        return []


def _load_prediction_rows(limit: int = 5000) -> list[dict]:
    if not PREDICTIONS_FILE.exists():
        return []

    rows: list[dict] = []
    with PREDICTIONS_FILE.open("r", encoding="utf-8", errors="ignore") as file_obj:
        for line in file_obj:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return rows[-limit:]


def _load_predictions_df(limit: int = 5000) -> pd.DataFrame:
    rows = _load_prediction_rows(limit=limit)
    if not rows:
        return pd.DataFrame()
    return pd.DataFrame(rows)


def _get_altair_module():
    try:
        return importlib.import_module("altair")
    except Exception:
        return None


def main() -> None:
    st.set_page_config(page_title="Streaming QUIC Control", layout="wide")
    st.title("QUIC Stream Capture + LightGBM Inference")

    col_a, col_b, col_c = st.columns([1.2, 1.2, 1.6])

    with col_a:
        idle_timeout = st.number_input(
            "IDLE_TIMEOUT_SECONDS",
            min_value=1,
            max_value=600,
            value=10,
            step=1,
        )

    with col_b:
        active_timeout = st.number_input(
            "ACTIVE_TIMEOUT_SECONDS",
            min_value=1,
            max_value=3600,
            value=60,
            step=1,
        )

    with col_c:
        pid = _read_pid()
        running = bool(pid and _is_process_running(pid))
        st.metric("Status", "RUNNING" if running else "STOPPED")
        if pid:
            st.caption(f"PID: {pid}")

    live_1, live_2 = st.columns([1, 1])
    with live_1:
        refresh_interval = st.number_input(
            "Auto-refresh interval (seconds)",
            min_value=1,
            max_value=30,
            value=2,
            step=1,
            help="Dashboard akan refresh otomatis saat status RUNNING.",
        )
    with live_2:
        top_n_ip = st.number_input(
            "Top N IP to visualize",
            min_value=5,
            max_value=50,
            value=15,
            step=1,
        )

    c1, c2 = st.columns([1, 1])
    with c1:
        if st.button("Start Capture", use_container_width=True):
            ok, msg = _start_capture(float(idle_timeout), float(active_timeout))
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)

    with c2:
        if st.button("Stop Capture", use_container_width=True):
            ok, msg = _stop_capture()
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)

    if running:
        st.success("Status: RUNNING")
        st.caption(
            "Capture sedang berjalan. Flow diproses dan diprediksi secara langsung."
        )
    else:
        st.warning("Status: STOPPED")

    st.subheader("Runtime Logs")
    log_lines = _tail_lines(RUNTIME_LOG, n=180)
    st.text_area("Log output", value="\n".join(log_lines), height=280)

    st.subheader("Live Predictions")
    pred_df = _load_predictions_df(limit=5000)
    if pred_df.empty:
        st.info("Belum ada data prediksi.")
    else:
        m1, m2, m3 = st.columns(3)
        m1.metric("Total predictions", int(len(pred_df)))

        class_col = (
            "predicted_category" if "predicted_category" in pred_df.columns else None
        )
        if class_col is not None:
            m2.metric("Unique classes", int(pred_df[class_col].nunique()))
        else:
            m2.metric("Unique classes", 0)

        if "confidence" in pred_df.columns:
            m3.metric(
                "Avg confidence", f"{pred_df['confidence'].astype(float).mean():.3f}"
            )
        else:
            m3.metric("Avg confidence", "N/A")

        if class_col is not None:
            st.write("Distribusi prediksi kategori")
            dist = (
                pred_df[class_col]
                .value_counts()
                .rename_axis("category")
                .to_frame("count")
            )
            st.bar_chart(dist)

        st.write("Tren prediksi per waktu")
        time_col = None
        if "time_predicted" in pred_df.columns:
            time_col = "time_predicted"
        elif "prediction_time_utc" in pred_df.columns:
            time_col = "prediction_time_utc"

        if time_col is not None and class_col is not None:
            timeline_df = pred_df.copy()
            timeline_df[time_col] = pd.to_datetime(
                timeline_df[time_col], errors="coerce", utc=True
            )
            timeline_df = timeline_df.dropna(subset=[time_col])
            if not timeline_df.empty:
                per_bucket = (
                    timeline_df.set_index(time_col)
                    .groupby(class_col)
                    .resample("10s")
                    .size()
                    .rename("count")
                    .reset_index()
                )
                trend = per_bucket.pivot_table(
                    index=time_col,
                    columns=class_col,
                    values="count",
                    fill_value=0,
                )
                st.line_chart(trend)
            else:
                st.caption("Timestamp prediksi belum valid untuk membuat grafik tren.")
        else:
            st.caption("Kolom waktu/kategori belum tersedia untuk membuat grafik tren.")

        st.write("Visualisasi IP (skalabel untuk banyak IP)")
        ip_col = (
            "dst_ip"
            if "dst_ip" in pred_df.columns
            else "src_ip" if "src_ip" in pred_df.columns else None
        )
        if ip_col is not None and class_col is not None:
            ip_df = pred_df[[ip_col, class_col]].copy()
            ip_df[ip_col] = ip_df[ip_col].fillna("unknown")
            ip_rank = ip_df[ip_col].value_counts().head(int(top_n_ip))
            top_ips = set(ip_rank.index.tolist())
            ip_df["ip_bucket"] = ip_df[ip_col].where(
                ip_df[ip_col].isin(top_ips), "OTHERS"
            )

            group_df = (
                ip_df.groupby(["ip_bucket", class_col], as_index=False)
                .size()
                .rename(columns={"size": "count"})
            )

            st.caption(
                "Top IP ditampilkan individual, sisanya digabung ke bucket OTHERS agar chart tetap terbaca."
            )

            alt = _get_altair_module()
            if alt is not None:
                order = (
                    group_df.groupby("ip_bucket")["count"]
                    .sum()
                    .sort_values(ascending=False)
                    .index.tolist()
                )
                chart = (
                    alt.Chart(group_df)
                    .mark_bar()
                    .encode(
                        x=alt.X("count:Q", title="Jumlah prediksi"),
                        y=alt.Y("ip_bucket:N", sort=order, title="IP"),
                        color=alt.Color(f"{class_col}:N", title="Kategori prediksi"),
                        tooltip=["ip_bucket:N", f"{class_col}:N", "count:Q"],
                    )
                    .properties(height=420)
                )
                st.altair_chart(chart, use_container_width=True)
            else:
                pivot_ip = group_df.pivot_table(
                    index="ip_bucket",
                    columns=class_col,
                    values="count",
                    fill_value=0,
                )
                st.dataframe(pivot_ip, use_container_width=True)

            st.write("Top IP berdasarkan total volume")
            st.bar_chart(ip_rank.rename_axis(ip_col).to_frame("count"))
        else:
            st.caption(
                "Kolom IP atau kategori prediksi belum tersedia untuk visualisasi lanjutan."
            )

        show_cols = [
            "time_predicted",
            "prediction_time_utc",
            "flow",
            "src_ip",
            "dst_ip",
            "sni",
            "rule_category",
            "category",
            "predicted_category",
            "confidence",
        ]
        show_cols = [c for c in show_cols if c in pred_df.columns]
        if show_cols:
            st.dataframe(pred_df[show_cols].tail(300), use_container_width=True)
        else:
            st.dataframe(pred_df.tail(300), use_container_width=True)

    if running:
        st.caption(f"Live mode aktif: auto-refresh tiap {int(refresh_interval)} detik.")
        time.sleep(int(refresh_interval))
        st.rerun()


if __name__ == "__main__":
    main()
