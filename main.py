"""İstendiğinde çalışan (on-demand), salt-okunur öncelikli AI destekli depolama temizlik CLI'ı.

Arka planda çalışan hiçbir servis veya sunucu başlatmaz; komut çalıştırıldığında
kullanıcı dizinlerini tarar, isteğe bağlı olarak Gemini API üzerinden yapılandırılmış
JSON raporu üretir ve kullanıcı açıkça onaylamadan hiçbir dosyayı silmez.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any, Sequence

from scanner import (
    CandidateItem,
    ScanResult,
    format_bytes,
    is_protected_path,
    is_reparse_or_symlink,
    scan_storage,
)

_ACTION_LABELS = {
    "safe_to_delete": "[GÜVENLİ SİL]",
    "review_before_delete": "[İNCELE]",
    "keep": "[KORU]",
}

_ACTION_ORDER = {
    "safe_to_delete": 0,
    "review_before_delete": 1,
    "keep": 2,
}

_RISK_LABELS_TR = {
    "low": "Düşük",
    "medium": "Orta",
    "high": "Yüksek",
}


def _configure_stdio() -> None:
    """Windows konsollarında Türkçe karakterlerin sorunsuz yazdırılması için UTF-8 ayarlar."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-depolama",
        description=(
            "Kullanıcı dizinlerindeki artık, geçici veya yetim dosyaları salt-okunur "
            "olarak tarayan ve Gemini API ile gerekçeli JSON raporu üreten hafif CLI aracı."
        ),
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        metavar="YOL",
        help=(
            "Taranacak özel dizin yolları. Belirtilmezse işletim sistemine uygun "
            "varsayılan kullanıcı geçici/önbellek/indirilenler dizinleri taranır."
        ),
    )
    parser.add_argument(
        "--stale-days",
        type=int,
        default=30,
        metavar="GÜN",
        help="Dosyaların eski/artık sayılması için minimum gün eşiği (varsayılan: 30).",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=4,
        metavar="DERİNLİK",
        help="Maksimum dizin tarama derinliği (varsayılan: 4).",
    )
    parser.add_argument(
        "--max-items",
        type=int,
        default=100,
        metavar="ADET",
        help="Raporlanacak maksimum aday öğe sayısı (varsayılan: 100).",
    )
    parser.add_argument(
        "--provider",
        choices=["gemini", "openai", "anthropic", "custom"],
        default="gemini",
        help="Kullanılacak AI sağlayıcısı (varsayılan: gemini).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Kullanılacak AI model adı (belirtilmezse seçili sağlayıcının varsayılanı kullanılır).",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Özel OpenAI-uyumlu sağlayıcı için Base URL (Abacus.AI, OpenRouter, Ollama vb.).",
    )
    parser.add_argument(
        "--output",
        metavar="DOSYA",
        help="Yapılandırılmış JSON raporunun kaydedileceği dosya yolu.",
    )
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Gemini API çağrısı yapmadan yalnızca yerel salt-okunur tarama sonucunu üretir.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Çıktıyı terminalde ham yapılandırılmış JSON formatında yazdırır.",
    )
    parser.add_argument(
        "--interactive-delete",
        action="store_true",
        help=(
            "Raporlama sonrası kullanıcıdan tek tek açık onay alarak etkileşimli silme "
            "adımını başlatır (varsayılan kapalıdır; salt-okunur/dry-run önceliklidir)."
        ),
    )
    parser.add_argument(
        "--ui",
        action="store_true",
        help=(
            "On-demand lokal FastAPI web arayüzünü (127.0.0.1) başlatır ve tarayıcıyı açar; "
            "tarayıcı sekmesi kapatıldığında otomatik sonlanır."
        ),
    )
    return parser


def _print_scan_summary(scan_result: ScanResult) -> None:
    print("=== Depolama Tarama Özeti (Salt-Okunur / Dry-Run) ===")
    print(f"Taranan kök dizinler : {len(scan_result.scanned_roots)}")
    for root in scan_result.scanned_roots:
        print(f"  - {root}")
    print(f"İncelenen dosya      : {scan_result.files_inspected}")
    print(f"İncelenen dizin      : {scan_result.dirs_inspected}")
    print(f"Atlanan (izin/bağ)   : {scan_result.skipped_paths_count}")
    print(
        f"Bulunan aday öğe     : {len(scan_result.candidates)} "
        f"({format_bytes(scan_result.total_candidate_bytes)})"
    )
    print(f"Tarama süresi        : {scan_result.duration_seconds:.2f} sn")


def _print_scan_candidates(candidates: Sequence[CandidateItem]) -> None:
    if not candidates:
        print("\nŞüpheli veya artık dosya adayı bulunamadı.")
        return

    print("\n=== Yerel Tarama Adayları ===")
    for idx, item in enumerate(candidates, start=1):
        type_label = "DİZİN" if item.item_type == "directory" else "DOSYA"
        print(
            f"{idx}. [{type_label}] [{item.category_hint}] "
            f"{format_bytes(item.size_bytes)} | Yaş: {item.age_days} gün"
        )
        print(f"   Yol     : {item.path}")
        print(f"   İpucu   : {item.reason_hint}")
        if item.child_summary:
            print(f"   İçerik  : {item.child_summary}")


def _print_ai_report(report: Any) -> None:
    print("\n=== Gemini AI Temizlik Raporu ===")
    print(f"Özet: {report.summary}")
    print(
        f"Analiz edilen öğe: {report.total_analyzed} | "
        f"Tahmini kazanılabilir alan (güvenli): {format_bytes(report.reclaimable_bytes_estimate)}"
    )

    if not report.recommendations:
        print("Öneri listesi boş.")
        return

    ordered = sorted(
        report.recommendations,
        key=lambda rec: (_ACTION_ORDER.get(rec.recommended_action, 99), -rec.size_bytes),
    )
    print("\n--- Öneriler ---")
    for idx, rec in enumerate(ordered, start=1):
        action_label = _ACTION_LABELS.get(rec.recommended_action, f"[{rec.recommended_action}]")
        risk_label = _RISK_LABELS_TR.get(rec.risk_level, rec.risk_level)
        print(
            f"{idx}. {action_label} [Risk: {risk_label}] "
            f"[{rec.category}] {format_bytes(rec.size_bytes)}"
        )
        print(f"   Yol     : {rec.path}")
        print(f"   Gerekçe : {rec.justification}")


def _write_json_output(output_path: str, payload: dict[str, Any]) -> None:
    target = Path(output_path).expanduser()
    if target.parent:
        target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)


def _safe_delete_path(path_str: str, expected_item_type: str) -> tuple[bool, str]:
    """Silme öncesi koruma ve reparse kontrollerini yineleyerek öğeyi siler."""
    target = Path(path_str)

    if not target.exists():
        return False, "Öğe artık diskte bulunmuyor."
    if is_reparse_or_symlink(target) or is_protected_path(target):
        return False, "Güvenlik engeli: korunan dizin veya sembolik bağlantı/junction."

    try:
        if expected_item_type == "directory" or target.is_dir():
            shutil.rmtree(target)
        else:
            os.remove(target)
        return True, "Silindi."
    except OSError as exc:
        return False, f"Silinemedi: {exc}"


def _run_interactive_delete(
    scan_result: ScanResult,
    ai_report: Any | None,
) -> None:
    """Kullanıcıdan açık onay alarak yalnızca doğrulanan güvenli öğeleri siler."""
    scanned_map: dict[str, CandidateItem] = {
        os.path.normcase(os.path.normpath(c.path)): c for c in scan_result.candidates
    }

    eligible: list[tuple[str, str, int, str, str]] = []
    if ai_report is not None:
        ordered_recs = sorted(
            ai_report.recommendations,
            key=lambda r: (_ACTION_ORDER.get(r.recommended_action, 99), -r.size_bytes),
        )
        for rec in ordered_recs:
            if rec.recommended_action == "keep":
                continue
            key = os.path.normcase(os.path.normpath(rec.path))
            orig = scanned_map.get(key)
            if orig is None:
                continue
            target = Path(orig.path)
            if is_protected_path(target) or is_reparse_or_symlink(target):
                continue
            eligible.append(
                (
                    orig.path,
                    orig.item_type,
                    orig.size_bytes,
                    rec.recommended_action,
                    rec.justification,
                )
            )
    else:
        for orig in scan_result.candidates:
            target = Path(orig.path)
            if is_protected_path(target) or is_reparse_or_symlink(target):
                continue
            eligible.append(
                (
                    orig.path,
                    orig.item_type,
                    orig.size_bytes,
                    "review_before_delete",
                    orig.reason_hint,
                )
            )

    if not eligible:
        print("\nEtkileşimli silme için uygun aday öğe bulunmuyor.")
        return

    print("\n=== Etkileşimli Silme Onayı ===")
    print(
        "DİKKAT: Seçeceğiniz öğeler kalıcı olarak silinecektir. "
        "Varsayılan seçenek her zaman 'Hayır'dır."
    )

    # Önce safe_to_delete öğeleri gösterilir
    selected: list[tuple[str, str, int]] = []
    for idx, (path_str, item_type, size_bytes, action, reason) in enumerate(eligible, start=1):
        action_label = _ACTION_LABELS.get(action, f"[{action}]")
        print(f"\n[{idx}/{len(eligible)}] {action_label} ({format_bytes(size_bytes)})")
        print(f"  Yol     : {path_str}")
        print(f"  Gerekçe : {reason}")
        try:
            answer = input("  Bu öğeyi kalıcı olarak silmek istiyor musunuz? [e/H] (q=çıkış): ").strip().lower()
        except EOFError:
            print("\nGirdi akışı kapandı; silme işlemi iptal edildi.")
            return

        if answer in {"q", "cikis", "çıkış"}:
            break
        if answer in {"e", "evet", "y", "yes"}:
            selected.append((path_str, item_type, size_bytes))

    if not selected:
        print("\nHiçbir öğe seçilmedi. Herhangi bir dosya silinmedi.")
        return

    total_selected_bytes = sum(item[2] for item in selected)
    print(
        f"\nToplam {len(selected)} öğe ({format_bytes(total_selected_bytes)}) "
        "silinmek üzere işaretlendi."
    )
    try:
        final_confirm = input("Kalıcı silme işlemini onaylamak için tam olarak 'SIL' yazın: ").strip()
    except EOFError:
        print("\nOnay alınamadı; hiçbir dosya silinmedi.")
        return

    if final_confirm != "SIL":
        print("Onay metni eşleşmedi. Hiçbir dosya silinmedi.")
        return

    deleted_count = 0
    reclaimed_bytes = 0
    for path_str, item_type, size_bytes in selected:
        ok, message = _safe_delete_path(path_str, item_type)
        if ok:
            deleted_count += 1
            reclaimed_bytes += size_bytes
            print(f"[SİLİNDİ] {path_str}")
        else:
            print(f"[ATLANDI] {path_str} -> {message}")

    print(
        f"\nİşlem tamamlandı: {deleted_count}/{len(selected)} öğe silindi, "
        f"{format_bytes(reclaimed_bytes)} alan açıldı."
    )


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.stale_days < 0 or args.max_depth < 0 or args.max_items < 1:
        parser.error("--stale-days ve --max-depth >= 0, --max-items >= 1 olmalıdır.")

    if args.ui:
        try:
            from web_ui import launch_web_ui
        except ImportError as exc:
            print(
                f"Hata: Web arayüzü bağımlılıkları yüklenemedi ({exc}). "
                "Lütfen 'pip install -r requirements.txt' komutunu çalıştırın.",
                file=sys.stderr,
            )
            return 1

        return launch_web_ui(
            provider=args.provider,
            model=args.model or "",
            base_url=args.base_url,
            stale_days=args.stale_days,
            max_depth=args.max_depth,
            max_items=args.max_items,
        )

    scan_result = scan_storage(
        paths=args.paths,
        stale_days=args.stale_days,
        max_depth=args.max_depth,
        max_candidates=args.max_items,
    )

    generated_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    payload: dict[str, Any] = {
        "mode": "scan_only" if args.scan_only else "dry_run_ai_report",
        "generated_at": generated_at,
        "scan_summary": scan_result.to_dict(),
        "ai_report": None,
    }

    ai_report = None
    if not args.scan_only:
        if not scan_result.candidates:
            payload["ai_report"] = {
                "summary": "Taranan dizinlerde şüpheli veya artık dosya adayı bulunamadı.",
                "total_analyzed": 0,
                "reclaimable_bytes_estimate": 0,
                "recommendations": [],
            }
        else:
            try:
                from ai_analyzer import analyze_candidates, sanitize_error_text
            except ImportError as exc:
                print(
                    f"Hata: AI analiz modülü yüklenemedi ({exc}). "
                    "Lütfen 'pip install -r requirements.txt' komutunu çalıştırın "
                    "veya API olmadan taramak için --scan-only kullanın.",
                    file=sys.stderr,
                )
                return 1

            try:
                ai_report = analyze_candidates(
                    candidates=scan_result.candidates,
                    provider=args.provider,
                    model=args.model,
                    base_url=args.base_url,
                )
                payload["ai_report"] = ai_report.model_dump()
            except Exception as exc:
                print(
                    f"Hata: AI analizi başarısız oldu: {sanitize_error_text(str(exc))}",
                    file=sys.stderr,
                )
                return 1

    if args.output:
        try:
            _write_json_output(args.output, payload)
        except OSError as exc:
            print(f"Hata: Rapor dosyası yazılamadı ({args.output}): {exc}", file=sys.stderr)
            return 1

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        _print_scan_summary(scan_result)
        if args.scan_only:
            _print_scan_candidates(scan_result.candidates)
        elif ai_report is not None:
            _print_ai_report(ai_report)
        else:
            print("\nŞüpheli veya artık dosya adayı bulunamadı.")

        if args.output:
            print(f"\nJSON raporu kaydedildi: {args.output}")

        if not args.interactive_delete:
            print(
                "\n[BİLGİ] Salt-okunur (dry-run) modda çalışıldı. "
                "Hiçbir dosya veya dizin silinmedi."
            )

    if args.interactive_delete:
        if args.json:
            print(
                "\n[BİLGİ] --json çıktısı ile --interactive-delete birlikte kullanıldığında "
                "etkileşimli silme başlatılmaz; terminal arayüzü için --json olmadan çalıştırın.",
                file=sys.stderr,
            )
            return 0
        _run_interactive_delete(scan_result, ai_report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
