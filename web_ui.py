"""On-demand lokal FastAPI web arayüzü sunucusu (Zero-Background Footprint).

127.0.0.1 üzerinde boş bir portta başlar, varsayılan tarayıcıyı açar ve
tarayıcı sekmesi kapatıldığında (heartbeat kesilmesi veya unload sinyaliyle)
Python sürecini os._exit(0) ile otomatik olarak sonlandırır.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any
import webbrowser

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from send2trash import send2trash
import uvicorn

from ai_analyzer import (
    DEFAULT_MODEL,
    DEFAULT_PROVIDER,
    FALLBACK_MODELS,
    PROVIDER_CATALOG,
    analyze_candidates,
    build_heuristic_report,
    sanitize_error_text,
)
from scanner import (
    get_default_scan_roots,
    is_protected_path,
    is_reparse_or_symlink,
    scan_storage,
)

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

_UI_HTML_PATH = Path(__file__).resolve().parent / "ui" / "index.html"
_INVALID_WINDOWS_NAME_CHARS = set('<>:"/\\|?*')


def _normalize_key(raw_path: str) -> str:
    return os.path.normcase(os.path.normpath(raw_path.strip()))


def _ensure_stdio_for_windowless_python() -> None:
    """pythonw.exe ile başlatıldığında None olan stdout/stderr akışlarını güvene alır."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class _LifecycleState:
    started_at: float = field(default_factory=time.monotonic)
    last_heartbeat: float = field(default_factory=time.monotonic)
    has_connected: bool = False
    shutdown_requested_at: float | None = None
    immediate_shutdown_at: float | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class _JobState:
    status: str = "idle"  # idle | running | completed | error
    progress: int = 0
    message: str = "Hazır"
    error: str = ""
    summary: str = ""
    provider_used: str = ""
    model_used: str = ""
    warnings: list[str] = field(default_factory=list)
    scan_stats: dict[str, Any] = field(default_factory=dict)
    items: list[dict[str, Any]] = field(default_factory=list)
    allowed_items: dict[str, dict[str, Any]] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)


class ScanStartRequest(BaseModel):
    paths: list[str] | None = None
    stale_days: int = Field(default=30, ge=0, le=3650)
    max_depth: int | None = Field(default=None, ge=0, le=20)
    max_items: int | None = Field(default=None, ge=1, le=500)
    use_ai: bool = True
    provider: str = DEFAULT_PROVIDER
    model: str = DEFAULT_MODEL
    base_url: str | None = None


class PathsBatchRequest(BaseModel):
    paths: list[str] = Field(default_factory=list)


class PermanentDeleteRequest(BaseModel):
    paths: list[str] = Field(default_factory=list)
    confirm_token: str = ""


class RenameRequest(BaseModel):
    path: str
    new_name: str


class RevealRequest(BaseModel):
    path: str


def _validate_filename(new_name: str) -> str:
    cleaned = new_name.strip()
    if not cleaned or cleaned in {".", ".."}:
        raise HTTPException(status_code=400, detail="Geçersiz dosya veya dizin adı.")
    if any(ord(ch) < 32 for ch in cleaned):
        raise HTTPException(status_code=400, detail="Dosya adında kontrol karakteri bulunamaz.")
    if any(ch in _INVALID_WINDOWS_NAME_CHARS for ch in cleaned):
        raise HTTPException(
            status_code=400,
            detail="Dosya adında <>:\"/\\|?* karakterleri kullanılamaz.",
        )
    if os.path.sep in cleaned or (os.path.altsep and os.path.altsep in cleaned):
        raise HTTPException(status_code=400, detail="Yalnızca yeni dosya/dizin adını girin.")
    return cleaned


def _start_watchdog(
    lifecycle: _LifecycleState,
    heartbeat_timeout: float = 3.0,
    startup_timeout: float = 30.0,
) -> None:
    """Tarayıcı sekmesi kapandığında veya heartbeat kesildiğinde süreci sonlandırır."""

    def _watch() -> None:
        while True:
            time.sleep(0.4)
            now = time.monotonic()
            with lifecycle.lock:
                if (
                    lifecycle.immediate_shutdown_at is not None
                    and now >= lifecycle.immediate_shutdown_at
                ):
                    os._exit(0)

                if (
                    lifecycle.shutdown_requested_at is not None
                    and (now - lifecycle.shutdown_requested_at) >= 1.5
                ):
                    os._exit(0)

                if (
                    lifecycle.has_connected
                    and (now - lifecycle.last_heartbeat) > heartbeat_timeout
                ):
                    os._exit(0)

                if (
                    not lifecycle.has_connected
                    and (now - lifecycle.started_at) > startup_timeout
                ):
                    os._exit(0)

    thread = threading.Thread(target=_watch, name="ui-shutdown-watchdog", daemon=True)
    thread.start()


def create_app(
    lifecycle: _LifecycleState,
    default_provider: str = DEFAULT_PROVIDER,
    default_model: str = DEFAULT_MODEL,
    default_base_url: str | None = None,
    default_stale_days: int = 30,
    default_max_depth: int = 4,
    default_max_items: int = 100,
) -> FastAPI:
    """FastAPI uygulamasını tüm endpoint'leriyle oluşturur."""
    app = FastAPI(title="AI Destekli Depolama Asistanı", docs_url=None, redoc_url=None)
    job_state = _JobState()

    @app.get("/", response_class=HTMLResponse)
    def serve_index() -> HTMLResponse:
        if not _UI_HTML_PATH.exists():
            raise HTTPException(status_code=500, detail="UI şablonu (ui/index.html) bulunamadı.")
        with lifecycle.lock:
            lifecycle.last_heartbeat = time.monotonic()
            lifecycle.has_connected = True
            lifecycle.shutdown_requested_at = None
        return HTMLResponse(_UI_HTML_PATH.read_text(encoding="utf-8"))

    @app.get("/api/config")
    def get_config() -> dict[str, Any]:
        if load_dotenv is not None:
            load_dotenv()

        env_provider = (os.environ.get("AI_PROVIDER") or default_provider or DEFAULT_PROVIDER).strip().lower()
        if env_provider not in PROVIDER_CATALOG:
            env_provider = DEFAULT_PROVIDER

        env_keys_present: dict[str, bool] = {}
        for pid, meta in PROVIDER_CATALOG.items():
            env_key_name = str(meta.get("env_key") or "")
            env_keys_present[pid] = bool(
                env_key_name and (os.environ.get(env_key_name) or "").strip()
            )

        provider_meta = PROVIDER_CATALOG[env_provider]
        env_model = (
            (os.environ.get("GEMINI_MODEL") if env_provider == "gemini" else None)
            or os.environ.get("AI_MODEL")
            or (default_model if default_model else "")
            or str(provider_meta["default_model"])
        ).strip()
        resolved_default_base_url = (
            (default_base_url or "").strip()
            or (os.environ.get("CUSTOM_AI_BASE_URL") or "").strip()
            or str(provider_meta.get("default_base_url") or "")
        )

        return {
            "default_roots": [str(p) for p in get_default_scan_roots()],
            "default_provider": env_provider,
            "default_model": env_model,
            "default_base_url": resolved_default_base_url,
            "providers": PROVIDER_CATALOG,
            "env_keys_present": env_keys_present,
            "fallback_models": list(FALLBACK_MODELS),
            "has_api_key": env_keys_present.get(env_provider, False),
            "default_stale_days": default_stale_days,
            "default_max_depth": default_max_depth,
            "default_max_items": default_max_items,
        }

    @app.post("/api/heartbeat")
    def heartbeat() -> dict[str, str]:
        with lifecycle.lock:
            lifecycle.last_heartbeat = time.monotonic()
            lifecycle.has_connected = True
            lifecycle.shutdown_requested_at = None
        return {"status": "ok"}

    @app.post("/api/shutdown")
    def shutdown(immediate: bool = Query(default=False)) -> dict[str, str]:
        now = time.monotonic()
        with lifecycle.lock:
            if immediate:
                lifecycle.immediate_shutdown_at = now + 0.15
            elif lifecycle.shutdown_requested_at is None:
                lifecycle.shutdown_requested_at = now
        return {"status": "shutting_down"}

    @app.post("/api/scan/start")
    def start_scan(
        req: ScanStartRequest,
        x_ai_api_key: str | None = Header(default=None, alias="X-AI-API-Key"),
    ) -> dict[str, str]:
        with job_state.lock:
            if job_state.status == "running":
                raise HTTPException(status_code=409, detail="Zaten devam eden bir tarama var.")
            job_state.status = "running"
            job_state.progress = 10
            job_state.message = "Kullanıcı dizinleri salt-okunur taranıyor..."
            job_state.error = ""
            job_state.warnings = []

        eff_depth = req.max_depth if req.max_depth is not None else default_max_depth
        eff_items = req.max_items if req.max_items is not None else default_max_items
        # BYOK anahtarı yalnızca bellek içinde tutulur; diske yazılmaz veya yanıtlara eklenmez.
        runtime_api_key = (x_ai_api_key or "").strip() or None

        def _run_job() -> None:
            try:
                scan_result = scan_storage(
                    paths=req.paths if req.paths else None,
                    stale_days=req.stale_days,
                    max_depth=eff_depth,
                    max_candidates=eff_items,
                )

                with job_state.lock:
                    job_state.progress = 40
                    job_state.message = (
                        f"Tarama bitti ({len(scan_result.candidates)} aday). "
                        + (
                            "AI analizi hazırlanıyor..."
                            if req.use_ai
                            else "Yerel sezgisel rapor hazırlanıyor..."
                        )
                    )

                def _on_progress(pct: int, msg: str) -> None:
                    with job_state.lock:
                        job_state.progress = pct
                        job_state.message = msg

                if req.use_ai and scan_result.candidates:
                    report = analyze_candidates(
                        candidates=scan_result.candidates,
                        provider=req.provider,
                        model=req.model,
                        base_url=req.base_url,
                        api_key=runtime_api_key,
                        allow_heuristic_fallback=True,
                        progress_callback=_on_progress,
                    )
                else:
                    report = build_heuristic_report(
                        scan_result.candidates,
                        notice=(
                            "Yalnızca Yerel Sezgisel Tarama modu seçildi; API çağrısı yapılmadı."
                            if scan_result.candidates
                            else "Taranan dizinlerde şüpheli veya artık dosya adayı bulunamadı."
                        ),
                    )

                rec_map = {_normalize_key(r.path): r for r in report.recommendations}
                merged_items: list[dict[str, Any]] = []
                allowed_map: dict[str, dict[str, Any]] = {}

                for cand in scan_result.candidates:
                    key = _normalize_key(cand.path)
                    rec = rec_map.get(key)
                    entry = {
                        "path": cand.path,
                        "item_type": cand.item_type,
                        "category_hint": cand.category_hint,
                        "category": rec.category if rec else cand.category_hint,
                        "size_bytes": cand.size_bytes,
                        "last_modified": cand.last_modified,
                        "last_accessed": cand.last_accessed,
                        "age_days": cand.age_days,
                        "reason_hint": cand.reason_hint,
                        "child_summary": cand.child_summary,
                        "risk_level": rec.risk_level if rec else "medium",
                        "recommended_action": (
                            rec.recommended_action if rec else "review_before_delete"
                        ),
                        "justification": rec.justification if rec else cand.reason_hint,
                    }
                    merged_items.append(entry)
                    allowed_map[key] = entry

                with job_state.lock:
                    job_state.status = "completed"
                    job_state.progress = 100
                    job_state.message = "Tarama ve analiz tamamlandı."
                    job_state.summary = report.summary
                    job_state.provider_used = report.provider_used or (
                        req.provider if req.use_ai else "local"
                    )
                    job_state.model_used = report.model_used or (
                        req.model if req.use_ai else "heuristic-local"
                    )
                    job_state.warnings = list(report.warnings)
                    job_state.scan_stats = {
                        "scanned_roots": scan_result.scanned_roots,
                        "files_inspected": scan_result.files_inspected,
                        "dirs_inspected": scan_result.dirs_inspected,
                        "skipped_paths_count": scan_result.skipped_paths_count,
                        "total_candidate_bytes": scan_result.total_candidate_bytes,
                        "duration_seconds": scan_result.duration_seconds,
                    }
                    job_state.items = merged_items
                    job_state.allowed_items = allowed_map
            except Exception as exc:
                safe_err = sanitize_error_text(str(exc), runtime_api_key or "")
                with job_state.lock:
                    job_state.status = "error"
                    job_state.progress = 0
                    job_state.error = safe_err
                    job_state.message = f"Hata: {safe_err}"

        worker = threading.Thread(target=_run_job, name="scan-ai-worker", daemon=True)
        worker.start()
        return {"status": "started"}

    @app.get("/api/scan/status")
    def scan_status() -> dict[str, Any]:
        with job_state.lock:
            return {
                "status": job_state.status,
                "progress": job_state.progress,
                "message": job_state.message,
                "error": job_state.error,
                "summary": job_state.summary,
                "provider_used": job_state.provider_used,
                "model_used": job_state.model_used,
                "warnings": list(job_state.warnings),
                "scan_stats": dict(job_state.scan_stats),
                "items": list(job_state.items),
            }

    def _remove_items(paths: list[str], permanent: bool) -> dict[str, Any]:
        if not paths:
            raise HTTPException(status_code=400, detail="İşlem yapılacak yol belirtilmedi.")

        succeeded: list[str] = []
        failed: list[dict[str, str]] = []
        reclaimed_bytes = 0

        with job_state.lock:
            allowed_snapshot = dict(job_state.allowed_items)

        removed_keys: set[str] = set()
        for raw_path in paths:
            key = _normalize_key(raw_path)
            entry = allowed_snapshot.get(key)
            if entry is None:
                failed.append({"path": raw_path, "error": "Öğe aktif tarama listesinde bulunamadı."})
                continue

            target = Path(entry["path"])
            if not target.exists():
                failed.append({"path": entry["path"], "error": "Öğe diskte bulunamadı."})
                continue
            if is_reparse_or_symlink(target) or is_protected_path(target):
                failed.append(
                    {
                        "path": entry["path"],
                        "error": "Güvenlik engeli: korunan yol veya bağlantı/junction.",
                    }
                )
                continue

            try:
                if permanent:
                    if entry["item_type"] == "directory" or target.is_dir():
                        shutil.rmtree(target)
                    else:
                        os.remove(target)
                else:
                    send2trash(str(target))

                succeeded.append(entry["path"])
                removed_keys.add(key)
                reclaimed_bytes += int(entry.get("size_bytes", 0))
            except Exception as exc:
                failed.append({"path": entry["path"], "error": str(exc)})

        if removed_keys:
            with job_state.lock:
                job_state.items = [
                    it for it in job_state.items if _normalize_key(it["path"]) not in removed_keys
                ]
                for rk in removed_keys:
                    job_state.allowed_items.pop(rk, None)

        return {
            "succeeded": succeeded,
            "failed": failed,
            "reclaimed_bytes": reclaimed_bytes,
        }

    @app.post("/api/files/trash")
    def trash_files(req: PathsBatchRequest) -> dict[str, Any]:
        return _remove_items(req.paths, permanent=False)

    @app.post("/api/files/delete")
    def delete_files_permanently(req: PermanentDeleteRequest) -> dict[str, Any]:
        if req.confirm_token != "KALICI_SIL":
            raise HTTPException(
                status_code=400,
                detail="Kalıcı silme için geçerli onay belirteci (KALICI_SIL) gerekli.",
            )
        return _remove_items(req.paths, permanent=True)

    @app.post("/api/files/rename")
    def rename_file(req: RenameRequest) -> dict[str, str]:
        validated_name = _validate_filename(req.new_name)
        old_key = _normalize_key(req.path)

        with job_state.lock:
            entry = job_state.allowed_items.get(old_key)

        if entry is None:
            raise HTTPException(status_code=404, detail="Öğe aktif tarama listesinde bulunamadı.")

        target = Path(entry["path"])
        if not target.exists():
            raise HTTPException(status_code=404, detail="Öğe artık diskte bulunmuyor.")
        if is_reparse_or_symlink(target) or is_protected_path(target):
            raise HTTPException(status_code=403, detail="Korunan veya bağlantılı öğe yeniden adlandırılamaz.")

        new_target = target.with_name(validated_name)
        if new_target.exists():
            raise HTTPException(status_code=409, detail="Aynı isimde bir dosya veya dizin zaten mevcut.")

        try:
            target.rename(new_target)
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"Yeniden adlandırılamadı: {exc}") from exc

        new_path_str = str(new_target)
        new_key = _normalize_key(new_path_str)
        with job_state.lock:
            entry["path"] = new_path_str
            job_state.allowed_items.pop(old_key, None)
            job_state.allowed_items[new_key] = entry

        return {
            "old_path": req.path,
            "new_path": new_path_str,
            "new_name": validated_name,
        }

    @app.post("/api/files/reveal")
    def reveal_file(req: RevealRequest) -> dict[str, str]:
        key = _normalize_key(req.path)
        with job_state.lock:
            entry = job_state.allowed_items.get(key)
        if entry is None:
            raise HTTPException(status_code=404, detail="Öğe aktif tarama listesinde bulunamadı.")

        target = Path(entry["path"])
        if not target.exists():
            raise HTTPException(status_code=404, detail="Öğe artık diskte bulunmuyor.")

        try:
            if os.name == "nt":
                subprocess.Popen(["explorer", "/select,", str(target)])
            elif sys.platform == "darwin":
                subprocess.Popen(["open", "-R", str(target)])
            else:
                subprocess.Popen(["xdg-open", str(target.parent)])
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"Dosya gezgini açılamadı: {exc}") from exc

        return {"status": "opened"}

    return app


def _open_browser_when_ready(port: int) -> None:
    url = f"http://127.0.0.1:{port}"
    for _ in range(30):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                break
        except OSError:
            time.sleep(0.1)
    webbrowser.open(url, new=1)


def launch_web_ui(
    provider: str = DEFAULT_PROVIDER,
    model: str = DEFAULT_MODEL,
    base_url: str | None = None,
    stale_days: int = 30,
    max_depth: int = 4,
    max_items: int = 100,
    open_browser: bool = True,
    heartbeat_timeout: float = 3.0,
    auto_shutdown: bool = True,
) -> int:
    """127.0.0.1 üzerinde boş portta FastAPI sunucusunu başlatır ve tarayıcı kapanınca sonlanır."""
    _ensure_stdio_for_windowless_python()
    if load_dotenv is not None:
        load_dotenv()

    port = _find_free_port()
    lifecycle = _LifecycleState()

    app = create_app(
        lifecycle=lifecycle,
        default_provider=provider,
        default_model=model,
        default_base_url=base_url,
        default_stale_days=stale_days,
        default_max_depth=max_depth,
        default_max_items=max_items,
    )

    if auto_shutdown:
        _start_watchdog(lifecycle=lifecycle, heartbeat_timeout=heartbeat_timeout)

    if open_browser:
        threading.Thread(
            target=_open_browser_when_ready,
            args=(port,),
            name="ui-browser-opener",
            daemon=True,
        ).start()

    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        log_config=None,
        access_log=False,
    )
    return 0


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-depolama-ui",
        description="AI Destekli Depolama Asistanı lokal web arayüzünü başlatır.",
    )
    parser.add_argument(
        "--provider",
        choices=list(PROVIDER_CATALOG.keys()),
        default=DEFAULT_PROVIDER,
        help="Varsayılan AI sağlayıcısı (varsayılan: gemini).",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Varsayılan AI modeli.")
    parser.add_argument("--base-url", default=None, help="Özel OpenAI uyumlu Base URL.")
    parser.add_argument("--stale-days", type=int, default=30, help="Varsayılan gün eşiği.")
    parser.add_argument("--max-depth", type=int, default=4, help="Maksimum tarama derinliği.")
    parser.add_argument("--max-items", type=int, default=100, help="Maksimum aday öğe sayısı.")
    parser.add_argument("--no-browser", action="store_true", help="Tarayıcıyı otomatik açma.")
    parser.add_argument(
        "--heartbeat-timeout",
        type=float,
        default=3.0,
        help="Sinyal kesildiğinde kapanma süresi (saniye, varsayılan: 3.0).",
    )
    parser.add_argument(
        "--no-auto-shutdown",
        action="store_true",
        help="Otomatik kapanma bekçisini devre dışı bırakır (geliştirme amaçlı).",
    )
    return parser


if __name__ == "__main__":
    cli_args = _build_cli_parser().parse_args()
    raise SystemExit(
        launch_web_ui(
            provider=cli_args.provider,
            model=cli_args.model,
            base_url=cli_args.base_url,
            stale_days=cli_args.stale_days,
            max_depth=cli_args.max_depth,
            max_items=cli_args.max_items,
            open_browser=not cli_args.no_browser,
            heartbeat_timeout=cli_args.heartbeat_timeout,
            auto_shutdown=not cli_args.no_auto_shutdown,
        )
    )
