from __future__ import annotations

import csv
import io
import os
import secrets
import threading
import traceback
from dataclasses import dataclass, field
from urllib.parse import quote
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Flask, abort, jsonify, redirect, render_template, request, send_from_directory, url_for
from werkzeug.utils import secure_filename

from scanner import ScanConfig, ScanError, load_domains_from_text, run_scan

BASE_DIR = Path(__file__).resolve().parent
RUNS_DIR = BASE_DIR / "runs"
UPLOADS_DIR = BASE_DIR / "uploads"
MAX_LOG_LINES = 2000

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

RUNS_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)


@dataclass
class JobState:
    job_id: str
    created_at: str
    status: str = "queued"
    message: str = ""
    run_dir: Path | None = None
    logs: list[dict[str, Any]] = field(default_factory=list)
    result: dict[str, Any] | None = None
    error: str | None = None
    domain_preview: list[str] = field(default_factory=list)
    display_name: str = ""
    progress: dict[str, Any] = field(default_factory=lambda: {
        "percent": 0,
        "current": 0,
        "total": 0,
        "phase": "queued",
        "current_domain": "",
        "detail": "Waiting to start",
    })

    def add_log(self, level: str, message: str) -> None:
        self.logs.append({
            "ts": datetime.now().strftime("%H:%M:%S"),
            "level": level,
            "message": message,
        })
        if len(self.logs) > MAX_LOG_LINES:
            self.logs = self.logs[-MAX_LOG_LINES:]


jobs: dict[str, JobState] = {}
jobs_lock = threading.Lock()


def get_token() -> str:
    return os.environ.get("GITHUB_TOKEN", "").strip()


def create_job() -> JobState:
    job_id = secrets.token_hex(8)
    job = JobState(job_id=job_id, created_at=datetime.now().isoformat(timespec="seconds"))
    with jobs_lock:
        jobs[job_id] = job
    return job


def get_job_or_404(job_id: str) -> JobState:
    with jobs_lock:
        job = jobs.get(job_id)
    if not job:
        abort(404)
    return job


def parse_domains_from_request() -> tuple[list[str], str | None, str]:
    single_domain = (request.form.get("domain") or "").strip()
    file_text = None
    source_name = single_domain
    upload = request.files.get("domains_file")
    if upload and upload.filename:
        source_name = secure_filename(upload.filename) or upload.filename
        data = upload.read()
        try:
            file_text = data.decode("utf-8", errors="replace")
        except Exception:
            file_text = None
    domains = load_domains_from_text(single_domain=single_domain, file_text=file_text)
    if not source_name:
        source_name = domains[0] if len(domains) == 1 else f"{len(domains)} domains"
    return domains, file_text, source_name


def worker(job_id: str, config: ScanConfig) -> None:
    job = get_job_or_404(job_id)
    job.status = "running"
    job.progress.update({
        "percent": 1,
        "current": 0,
        "total": len(config.domains),
        "phase": "starting",
        "current_domain": "",
        "detail": "Initializing scan",
    })

    def log(level: str, message: str) -> None:
        job.add_log(level, message)

    def progress_update(payload: dict[str, Any]) -> None:
        job.progress.update(payload)

    try:
        result = run_scan(config, log, progress_update)
        job.result = {
            "total_written": result["total_written"],
            "domains": [
                {
                    "domain": item["domain"],
                    "csv": item["csv"].name,
                    "summary": item["summary"].name,
                    "findings": item["findings"],
                    "stats": item["stats"].__dict__,
                }
                for item in result["domains"]
            ],
        }
        job.status = "finished"
        job.message = "Scan finished"
        job.progress.update({
            "percent": 100,
            "current": len(config.domains),
            "total": len(config.domains),
            "phase": "finished",
            "detail": "Completed",
        })
    except ScanError as exc:
        job.status = "failed"
        job.error = str(exc)
        job.add_log("error", f"[!] {exc}")
    except Exception as exc:
        job.status = "failed"
        job.error = f"{exc}\n\n{traceback.format_exc()}"
        job.add_log("error", f"[!] Unhandled error: {exc}")


@app.route("/", methods=["GET"])
def index():
    recent_jobs = sorted(jobs.values(), key=lambda j: j.created_at, reverse=True)[:10]
    return render_template("index.html", recent_jobs=recent_jobs)


@app.route("/start", methods=["POST"])
def start():
    token = get_token()
    if not token:
        return render_template("index.html", recent_jobs=sorted(jobs.values(), key=lambda j: j.created_at, reverse=True)[:10], error="GITHUB_TOKEN is not set in the environment."), 400

    domains, _, source_name = parse_domains_from_request()
    if not domains:
        return render_template("index.html", recent_jobs=sorted(jobs.values(), key=lambda j: j.created_at, reverse=True)[:10], error="Provide a domain or upload a text file with domains."), 400

    job = create_job()
    run_dir = RUNS_DIR / job.job_id
    run_dir.mkdir(parents=True, exist_ok=True)
    job.run_dir = run_dir
    job.domain_preview = domains[:25]
    job.display_name = source_name

    pages = max(1, min(int(request.form.get("pages", 5) or 5), 20))
    per_page = max(1, min(int(request.form.get("per_page", 100) or 100), 100))
    delay = max(0.0, float(request.form.get("delay", 1.5) or 1.5))
    max_blob_bytes = max(1024, int(request.form.get("max_blob_bytes", 4096) or 4096))
    history_commits = max(0, int(request.form.get("history_commits", 15) or 15))
    history_max_repos = max(1, int(request.form.get("history_max_repos", 40) or 40))
    history_max_files_per_commit = max(1, int(request.form.get("history_max_files_per_commit", 300) or 300))
    no_history = request.form.get("no_history") == "on"
    include_debug_columns = request.form.get("include_debug_columns") == "on"

    config = ScanConfig(
        token=token,
        domains=domains,
        out_dir=run_dir,
        pages=pages,
        per_page=per_page,
        delay=delay,
        max_blob_bytes=max_blob_bytes,
        history_commits=history_commits,
        history_max_repos=history_max_repos,
        history_max_files_per_commit=history_max_files_per_commit,
        no_history=no_history,
        include_debug_columns=include_debug_columns,
    )

    job.add_log("success", f"[*] Job created: {job.display_name or job.job_id}")
    job.add_log("info", f"[*] Domains queued: {len(domains)}")

    thread = threading.Thread(target=worker, args=(job.job_id, config), daemon=True)
    thread.start()
    return redirect(url_for("job_view", job_id=job.job_id))


@app.route("/job/<job_id>", methods=["GET"])
def job_view(job_id: str):
    job = get_job_or_404(job_id)
    preview_rows = []
    preview_columns: list[str] = []
    hidden_preview_columns = {"path", "commit_sha", "matched_ref", "owner_type", "archived", "notes"}
    if job.status == "finished" and job.result and job.run_dir:
        first_csv = None
        domains = job.result.get("domains") or []
        if domains:
            first_csv = domains[0].get("csv")
        if first_csv:
            csv_path = job.run_dir / first_csv
            if csv_path.exists():
                with open(csv_path, "r", encoding="utf-8", newline="") as f:
                    reader = csv.DictReader(f)
                    preview_columns = [c for c in (reader.fieldnames or []) if c not in hidden_preview_columns]
                    for idx, row in enumerate(reader):
                        preview_rows.append({k: row.get(k, "") for k in preview_columns})
                        if idx >= 19:
                            break
    return render_template("job.html", job=job, preview_rows=preview_rows, preview_columns=preview_columns)


@app.route("/job/<job_id>/status", methods=["GET"])
def job_status(job_id: str):
    job = get_job_or_404(job_id)
    return jsonify({
        "job_id": job.job_id,
        "created_at": job.created_at,
        "status": job.status,
        "message": job.message,
        "error": job.error,
        "logs": job.logs,
        "result": job.result,
        "domain_preview": job.domain_preview,
        "display_name": job.display_name,
        "progress": job.progress,
    })


@app.route("/job/<job_id>/download/<path:filename>", methods=["GET"])
def download_file(job_id: str, filename: str):
    job = get_job_or_404(job_id)
    if not job.run_dir:
        abort(404)
    safe_name = secure_filename(filename)
    target = job.run_dir / safe_name
    if not target.exists() or not target.is_file():
        abort(404)
    return send_from_directory(job.run_dir, safe_name, as_attachment=True)


@app.route("/job/<job_id>/logs.txt", methods=["GET"])
def download_logs(job_id: str):
    job = get_job_or_404(job_id)
    buf = io.StringIO()
    for line in job.logs:
        buf.write(f"[{line['ts']}] [{line['level'].upper()}] {line['message']}\n")
    payload = io.BytesIO(buf.getvalue().encode("utf-8"))
    return app.response_class(
        payload.getvalue(),
        mimetype="text/plain; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={job.job_id}_logs.txt"},
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
