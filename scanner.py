"""Salt-okunur (read-only) bilgisayar depolama tarayıcısı.

Kullanıcı dizinlerini os ve pathlib kullanarak güvenli şekilde tarar;
geçici dosyaları, yarım kalmış indirmeleri, çökme dökümlerini, eski
kurulum/yedek/günlük dosyalarını ve boş veya yetim kalmış dizinleri
tespit eder. Hiçbir dosyayı silmez, değiştirmez veya içeriğini okumaz.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from typing import Iterable, Sequence

# Windows yeniden ayrıştırma noktası (junction / symlink) özniteliği
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

# Korunan sistem ve hassas dizin adları (küçük harf, normalize edilmiş)
_PROTECTED_WINDOWS_ROOT_PARTS = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "perflogs",
    }
)

_PROTECTED_POSIX_PREFIXES = (
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/var",
    "/sys",
    "/proc",
    "/dev",
    "/boot",
    "/lib",
    "/lib64",
)

_PROTECTED_SEGMENT_NAMES = frozenset(
    {
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "windowsapps",
        "packages",
    }
)

_PROTECTED_SUBPATHS = (
    ("microsoft", "windows"),
    ("google", "chrome", "user data"),
    ("mozilla", "firefox", "profiles"),
)

# Uzantı ve desen grupları
_TEMP_EXTENSIONS = frozenset({".tmp", ".temp", ".chk", ".gid"})
_INCOMPLETE_DOWNLOAD_EXTENSIONS = frozenset(
    {".crdownload", ".part", ".partial", ".download", ".opdownload"}
)
_CRASH_DUMP_EXTENSIONS = frozenset({".dmp", ".mdmp", ".hdmp"})
_BACKUP_JUNK_EXTENSIONS = frozenset({".bak", ".old", ".orig", ".swp", ".swo"})
_BACKUP_JUNK_FILENAMES = frozenset({"thumbs.db", ".ds_store"})
_INSTALLER_EXTENSIONS = frozenset({".exe", ".msi", ".msix", ".msp", ".dmg", ".pkg"})
_INSTALLER_NAME_KEYWORDS = ("setup", "install", "installer", "update", "updater")
_CACHE_DIR_NAMES = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})

_ORPHAN_DIR_JUNK_EXTENSIONS = frozenset({".log", ".tmp", ".temp", ".bak", ".dmp", ".mdmp"})
_ORPHAN_DIR_JUNK_FILENAMES = frozenset({"unins000.dat", "unins000.msg", "install.log"})

_CATEGORY_PRIORITY = {
    "crash_dump": 1,
    "incomplete_download": 2,
    "temp_artifact": 3,
    "empty_or_orphan_dir": 4,
    "cache_leftover": 5,
    "stale_installer": 6,
    "old_log": 7,
    "backup_or_junk_file": 8,
}


@dataclass(slots=True)
class CandidateItem:
    """Temizlik adayı olarak tespit edilen dosya veya dizin kaydı."""

    path: str
    item_type: str  # "file" | "directory"
    category_hint: str
    size_bytes: int
    last_modified: str
    last_accessed: str
    age_days: int
    reason_hint: str
    child_summary: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(slots=True)
class ScanResult:
    """Depolama taraması özet ve aday listesi sonucu."""

    scanned_roots: list[str]
    files_inspected: int
    dirs_inspected: int
    skipped_paths_count: int
    total_candidate_bytes: int
    candidates: list[CandidateItem]
    duration_seconds: float

    def to_dict(self) -> dict[str, object]:
        return {
            "scanned_roots": self.scanned_roots,
            "files_inspected": self.files_inspected,
            "dirs_inspected": self.dirs_inspected,
            "skipped_paths_count": self.skipped_paths_count,
            "total_candidate_bytes": self.total_candidate_bytes,
            "duration_seconds": self.duration_seconds,
            "candidates": [item.to_dict() for item in self.candidates],
        }


def format_bytes(num_bytes: int) -> str:
    """Bayt cinsinden boyutu okunabilir birime (B, KB, MB, GB) çevirir."""
    if num_bytes < 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _format_timestamp(ts: float) -> str:
    """Epoch zaman damgasını ISO-8601 formatına dönüştürür."""
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc).astimezone()
        return dt.isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return ""


def is_reparse_or_symlink(
    path: Path, stat_result: os.stat_result | None = None
) -> bool:
    """Sembolik bağlantı veya Windows junction/reparse point olup olmadığını kontrol eder."""
    try:
        st = stat_result if stat_result is not None else os.lstat(path)
    except OSError:
        return True

    if stat.S_ISLNK(st.st_mode):
        return True

    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True

    return False


def is_protected_path(path: Path) -> bool:
    """İşletim sistemi veya hassas kullanıcı dizinlerini koruma altına alır."""
    normalized = os.path.normcase(os.path.normpath(str(path)))
    parts = [p.lower() for p in Path(normalized).parts if p not in ("", os.sep, "/")]

    if os.name == "nt":
        # Sürücü kökünden hemen sonraki sistem dizinlerini koru (ör. C:\Windows)
        if len(parts) >= 2 and parts[0].endswith(":\\"):
            if parts[1] in _PROTECTED_WINDOWS_ROOT_PARTS:
                return True
        elif len(parts) >= 1 and parts[0] in _PROTECTED_WINDOWS_ROOT_PARTS:
            return True
    else:
        posix_norm = normalized.rstrip("/") or "/"
        for prefix in _PROTECTED_POSIX_PREFIXES:
            if posix_norm == prefix or posix_norm.startswith(prefix + "/"):
                return True

    for segment in parts:
        if segment in _PROTECTED_SEGMENT_NAMES:
            return True

    # Çoklu segment eşleşmeleri (ör. microsoft\windows, google\chrome\user data)
    for sub in _PROTECTED_SUBPATHS:
        sub_len = len(sub)
        for idx in range(len(parts) - sub_len + 1):
            if tuple(parts[idx : idx + sub_len]) == sub:
                return True

    return False


def get_default_scan_roots() -> list[Path]:
    """İşletim sistemine göre varsayılan güvenli kullanıcı tarama köklerini döndürür."""
    candidates: list[Path] = []
    home = Path.home()

    if os.name == "nt":
        env_temp = os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.gettempdir()
        local_appdata = os.environ.get("LOCALAPPDATA")
        local_base = Path(local_appdata) if local_appdata else (home / "AppData" / "Local")

        raw_paths = [
            Path(env_temp) if env_temp else None,
            local_base / "Temp",
            local_base / "CrashDumps",
            local_base / "D3DSCache",
            local_base / "pip" / "cache",
            local_base / "npm-cache",
            home / "Downloads",
            local_base,
        ]
        for p in raw_paths:
            if p is not None:
                candidates.append(p)
    elif sys.platform == "darwin":
        candidates.extend(
            [
                Path(tempfile.gettempdir()),
                home / "Library" / "Caches",
                home / "Library" / "Logs",
                home / "Downloads",
            ]
        )
    else:
        candidates.extend(
            [
                Path(tempfile.gettempdir()),
                Path("/tmp"),
                home / ".cache",
                home / "Downloads",
            ]
        )

    unique_roots: list[Path] = []
    seen: set[str] = set()
    for root in candidates:
        try:
            if not root.exists() or not root.is_dir():
                continue
            if is_reparse_or_symlink(root) or is_protected_path(root):
                continue
            key = os.path.normcase(os.path.normpath(str(root.resolve())))
        except OSError:
            continue
        if key not in seen:
            seen.add(key)
            unique_roots.append(root)

    return unique_roots


def _path_has_segment(path: Path, segment_names: Iterable[str]) -> bool:
    targets = {name.lower() for name in segment_names}
    return any(part.lower() in targets for part in path.parts)


def _is_appdata_local_root(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    return len(parts) >= 2 and parts[-2] == "appdata" and parts[-1] == "local"


def _is_cache_context(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    if any(p in {"d3dscache", "npm-cache", ".cache"} for p in parts):
        return True
    for i in range(len(parts) - 1):
        if parts[i] == "pip" and parts[i + 1] == "cache":
            return True
    return False


def _is_temp_context(path: Path) -> bool:
    return _path_has_segment(path, ("temp", "tmp"))


def _is_downloads_context(path: Path) -> bool:
    return _path_has_segment(path, ("downloads",))


def _is_crashdumps_context(path: Path) -> bool:
    return _path_has_segment(path, ("crashdumps",))


def _classify_file(
    file_path: Path,
    st: os.stat_result,
    age_days: int,
    stale_days: int,
) -> tuple[str, str] | None:
    """Dosya meta verilerine göre kategori ve Türkçe gerekçe ipucu üretir."""
    name_lower = file_path.name.lower()
    ext = file_path.suffix.lower()
    size_bytes = st.st_size

    # desktop.ini dosyalarını asla işaretleme
    if name_lower == "desktop.ini":
        return None

    # 1. Çökme dökümleri
    if ext in _CRASH_DUMP_EXTENSIONS or _is_crashdumps_context(file_path.parent):
        return (
            "crash_dump",
            f"Uygulama çökme dökümü (crash dump) dosyası; yaş: {age_days} gün.",
        )

    # 2. Yarım kalmış indirmeler
    if ext in _INCOMPLETE_DOWNLOAD_EXTENSIONS and age_days >= 1:
        return (
            "incomplete_download",
            f"Yarım kalmış/tamamlanmamış indirme dosyası ({ext}); yaş: {age_days} gün.",
        )

    # 3. Geçici (temp) dosyalar
    temp_threshold = min(stale_days, 7)
    if ext in _TEMP_EXTENSIONS and age_days >= temp_threshold:
        return (
            "temp_artifact",
            f"Geçici uzantılı ({ext}) artık dosya; yaş: {age_days} gün.",
        )
    if _is_temp_context(file_path.parent) and age_days >= temp_threshold:
        return (
            "temp_artifact",
            f"Geçici (Temp) dizin içinde {age_days} gündür değişmemiş dosya.",
        )

    # 4. Ofis kilit dosyaları (~$) ve yedek/çöp dosyalar
    if name_lower.startswith("~$") and age_days >= 1:
        return (
            "backup_or_junk_file",
            f"Eski Office/uygulama kilit dosyası (~$); yaş: {age_days} gün.",
        )
    if name_lower in _BACKUP_JUNK_FILENAMES and age_days >= stale_days:
        return (
            "backup_or_junk_file",
            f"Sistem küçük resim/dizin meta dosyası ({file_path.name}); yaş: {age_days} gün.",
        )
    if ext in _BACKUP_JUNK_EXTENSIONS and age_days >= stale_days:
        return (
            "backup_or_junk_file",
            f"Eski yedek veya geçici editör dosyası ({ext}); yaş: {age_days} gün.",
        )

    # 5. Eski günlük (.log) dosyaları
    if ext == ".log":
        if age_days >= stale_days:
            return (
                "old_log",
                f"{age_days} gündür güncellenmeyen eski günlük (.log) dosyası.",
            )
        if size_bytes >= 5 * 1024 * 1024 and age_days >= 7:
            return (
                "old_log",
                f"Büyük boyutlu ({format_bytes(size_bytes)}) ve {age_days} günlük .log dosyası.",
            )

    # 6. Eski kurulum dosyaları (Downloads veya Temp altında)
    if ext in _INSTALLER_EXTENSIONS and (
        _is_downloads_context(file_path.parent) or _is_temp_context(file_path.parent)
    ):
        has_installer_kw = any(kw in name_lower for kw in _INSTALLER_NAME_KEYWORDS)
        if age_days >= stale_days:
            return (
                "stale_installer",
                f"İndirilenler/Temp altında {age_days} günlük kurulum paketi ({ext}).",
            )
        if has_installer_kw and age_days >= min(stale_days, 14):
            return (
                "stale_installer",
                f"Muhtemel eski kurulum/güncelleme dosyası ({file_path.name}); yaş: {age_days} gün.",
            )

    # 7. Önbellek artıkları
    if _is_cache_context(file_path.parent) and age_days >= stale_days:
        return (
            "cache_leftover",
            f"Önbellek dizini içinde {age_days} gündür kullanılmayan artık dosya.",
        )

    return None


def _inspect_candidate_directory(
    dir_path: Path,
    st: os.stat_result,
    now_ts: float,
    stale_days: int,
    in_temp_root: bool,
) -> tuple[str, int, str, str] | None:
    """Bir alt dizinin doğrudan temizlik adayı (boş/yetim/önbellek) olup olmadığını kontrol eder."""
    name_lower = dir_path.name.lower()

    # Doğrudan bilinen geçici/önbellek alt dizinleri
    if name_lower in _CACHE_DIR_NAMES:
        total_size, item_count, newest_mtime = _measure_shallow_dir(dir_path)
        age_days = max(0, int((now_ts - newest_mtime) // 86400)) if newest_mtime else 0
        return (
            "cache_leftover",
            total_size,
            f"Önbellek alt dizini ({dir_path.name}).",
            f"{item_count} öğe ({format_bytes(total_size)})",
        )

    try:
        with os.scandir(dir_path) as it:
            entries = list(it)
    except OSError:
        return None

    dir_age_days = max(0, int((now_ts - st.st_mtime) // 86400))

    # Boş dizin kontrolü
    if not entries:
        if in_temp_root or dir_age_days >= stale_days:
            return (
                "empty_or_orphan_dir",
                0,
                f"İçeriği tamamen boş dizin; yaş: {dir_age_days} gün.",
                "Boş dizin (0 öğe)",
            )
        return None

    # Küçük yetim dizin kontrolü: <= 10 dosya, alt dizin yok, yalnızca çöp/log/kaldırıcı artıkları
    if len(entries) <= 10:
        total_size = 0
        newest_mtime = st.st_mtime
        junk_exts: set[str] = set()
        for entry in entries:
            try:
                if entry.is_symlink() or entry.is_dir(follow_symlinks=False):
                    return None
                est = entry.stat(follow_symlinks=False)
                if getattr(est, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
                    return None
            except OSError:
                return None

            ename = entry.name.lower()
            eext = Path(ename).suffix.lower()
            if eext not in _ORPHAN_DIR_JUNK_EXTENSIONS and ename not in _ORPHAN_DIR_JUNK_FILENAMES:
                return None
            junk_exts.add(eext or ename)
            total_size += est.st_size
            if est.st_mtime > newest_mtime:
                newest_mtime = est.st_mtime

        newest_age_days = max(0, int((now_ts - newest_mtime) // 86400))
        if newest_age_days >= stale_days:
            ext_label = ", ".join(sorted(junk_exts))
            return (
                "empty_or_orphan_dir",
                total_size,
                f"Yalnızca eski kalıntı dosyalar ({ext_label}) içeren yetim dizin; son değişiklik: {newest_age_days} gün.",
                f"{len(entries)} öğe (yalnızca {ext_label} kalıntıları)",
            )

    return None


def _measure_shallow_dir(dir_path: Path, max_files: int = 2000) -> tuple[int, int, float]:
    """Bilinen önbellek dizini boyutunu güvenli ve hızlı şekilde hesaplar."""
    total_size = 0
    item_count = 0
    newest_mtime = 0.0
    stack = [dir_path]

    while stack and item_count < max_files:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISLNK(est.st_mode) or (
                        getattr(est, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
                    ):
                        continue
                    if est.st_mtime > newest_mtime:
                        newest_mtime = est.st_mtime
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                    else:
                        total_size += est.st_size
                        item_count += 1
        except OSError:
            continue

    return total_size, item_count, newest_mtime


def scan_storage(
    paths: Sequence[str | Path] | None = None,
    stale_days: int = 30,
    max_depth: int = 4,
    max_candidates: int = 100,
) -> ScanResult:
    """Belirtilen veya varsayılan kullanıcı dizinlerini salt-okunur olarak tarar."""
    start_time = time.perf_counter()
    now_ts = time.time()

    if paths:
        raw_roots = [Path(p).expanduser() for p in paths]
    else:
        raw_roots = get_default_scan_roots()

    roots: list[Path] = []
    seen_roots: set[str] = set()
    for root in raw_roots:
        try:
            if not root.exists() or not root.is_dir():
                continue
            if is_reparse_or_symlink(root) or is_protected_path(root):
                continue
            resolved_key = os.path.normcase(os.path.normpath(str(root.resolve())))
        except OSError:
            continue
        if resolved_key not in seen_roots:
            seen_roots.add(resolved_key)
            roots.append(root)

    files_inspected = 0
    dirs_inspected = 0
    skipped_paths_count = 0
    candidates: list[CandidateItem] = []
    visited_dirs: set[str] = set()
    seen_candidates: set[str] = set()
    current_uid = os.getuid() if hasattr(os, "getuid") else None

    for root in roots:
        is_appdata_local = _is_appdata_local_root(root)
        is_shared_posix_tmp = os.name != "nt" and os.path.normpath(str(root)) in {"/tmp", "/var/tmp"}
        effective_root_max_depth = min(max_depth, 2) if is_appdata_local else max_depth

        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            current_dir, depth = stack.pop()
            try:
                dir_key = os.path.normcase(os.path.normpath(str(current_dir.resolve())))
            except OSError:
                skipped_paths_count += 1
                continue

            if dir_key in visited_dirs:
                continue
            visited_dirs.add(dir_key)
            dirs_inspected += 1

            try:
                scandir_iter = os.scandir(current_dir)
            except (PermissionError, FileNotFoundError, OSError):
                skipped_paths_count += 1
                continue

            with scandir_iter as it:
                for entry in it:
                    entry_path = Path(entry.path)
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except (PermissionError, FileNotFoundError, OSError):
                        skipped_paths_count += 1
                        continue

                    if is_reparse_or_symlink(entry_path, st) or is_protected_path(entry_path):
                        skipped_paths_count += 1
                        continue

                    if is_shared_posix_tmp and current_uid is not None and st.st_uid != current_uid:
                        skipped_paths_count += 1
                        continue

                    norm_entry_key = os.path.normcase(os.path.normpath(str(entry_path)))
                    if norm_entry_key in seen_candidates:
                        continue

                    if stat.S_ISDIR(st.st_mode):
                        in_temp = _is_temp_context(entry_path)
                        dir_match = _inspect_candidate_directory(
                            entry_path,
                            st=st,
                            now_ts=now_ts,
                            stale_days=stale_days,
                            in_temp_root=in_temp,
                        )
                        if dir_match is not None:
                            cat_hint, dir_size, reason_hint, child_summary = dir_match
                            age_days = max(0, int((now_ts - st.st_mtime) // 86400))
                            seen_candidates.add(norm_entry_key)
                            candidates.append(
                                CandidateItem(
                                    path=str(entry_path),
                                    item_type="directory",
                                    category_hint=cat_hint,
                                    size_bytes=dir_size,
                                    last_modified=_format_timestamp(st.st_mtime),
                                    last_accessed=_format_timestamp(st.st_atime),
                                    age_days=age_days,
                                    reason_hint=reason_hint,
                                    child_summary=child_summary,
                                )
                            )
                            # Aday olarak işaretlenen dizinin alt öğelerini ayrıca listeleme
                            continue

                        if depth + 1 <= effective_root_max_depth:
                            stack.append((entry_path, depth + 1))
                        continue

                    if stat.S_ISREG(st.st_mode):
                        files_inspected += 1
                        age_days = max(0, int((now_ts - st.st_mtime) // 86400))
                        classification = _classify_file(
                            entry_path, st=st, age_days=age_days, stale_days=stale_days
                        )
                        if classification is not None:
                            cat_hint, reason_hint = classification
                            seen_candidates.add(norm_entry_key)
                            candidates.append(
                                CandidateItem(
                                    path=str(entry_path),
                                    item_type="file",
                                    category_hint=cat_hint,
                                    size_bytes=st.st_size,
                                    last_modified=_format_timestamp(st.st_mtime),
                                    last_accessed=_format_timestamp(st.st_atime),
                                    age_days=age_days,
                                    reason_hint=reason_hint,
                                    child_summary="",
                                )
                            )

    candidates.sort(
        key=lambda item: (
            _CATEGORY_PRIORITY.get(item.category_hint, 99),
            -item.size_bytes,
            -item.age_days,
        )
    )
    if max_candidates > 0:
        candidates = candidates[:max_candidates]

    total_candidate_bytes = sum(item.size_bytes for item in candidates)
    duration_seconds = round(time.perf_counter() - start_time, 3)

    return ScanResult(
        scanned_roots=[str(r) for r in roots],
        files_inspected=files_inspected,
        dirs_inspected=dirs_inspected,
        skipped_paths_count=skipped_paths_count,
        total_candidate_bytes=total_candidate_bytes,
        candidates=candidates,
        duration_seconds=duration_seconds,
    )
