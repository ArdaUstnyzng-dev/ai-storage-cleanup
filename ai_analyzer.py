"""Çoklu yapay zekâ sağlayıcısı (Multi-Provider / BYOK) destekli analiz modülü.

Google Gemini (google-genai Interactions API), OpenAI (GPT), Anthropic (Claude)
ve OpenAI uyumlu özel uç noktalar (Abacus.AI RouteLLM, OpenRouter, Ollama, LM Studio)
ile çalışır. Tüm sağlayıcıların çıktısını tek bir doğrulanmış CleanupReport Pydantic
JSON şemasına dönüştürür, yol halüsinasyonlarını izin listesiyle engeller ve 429/503/
zaman aşımı durumlarında güvenli fallback uygular.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import socket
import time
from typing import Any, Callable, Literal, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from pydantic import BaseModel, Field

from scanner import CandidateItem

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv isteğe bağlıdır
    load_dotenv = None

try:
    import httpx
except ImportError:
    httpx = None

DEFAULT_PROVIDER = "gemini"
DEFAULT_MODEL = "gemini-4-hydrogen"
FALLBACK_MODELS: tuple[str, ...] = (
    "gemini-4-hydrogen",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-4-argon",
)
DEFAULT_TIMEOUT_MS = 25_000

PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "gemini": {
        "id": "gemini",
        "label": "Google Gemini",
        "default_model": "gemini-4-hydrogen",
        "models": [
            "gemini-4-hydrogen",
            "gemini-3.5-flash-lite",
            "gemini-3.1-flash-lite",
            "gemini-4-argon",
        ],
        "env_key": "GEMINI_API_KEY",
        "requires_base_url": False,
        "requires_api_key": True,
        "default_base_url": "",
    },
    "openai": {
        "id": "openai",
        "label": "OpenAI (GPT)",
        "default_model": "gpt-4.1-mini",
        "models": [
            "gpt-4.1-mini",
            "gpt-4.1",
            "gpt-4o-mini",
            "gpt-4o",
            "o4-mini",
        ],
        "env_key": "OPENAI_API_KEY",
        "requires_base_url": False,
        "requires_api_key": True,
        "default_base_url": "https://api.openai.com/v1",
    },
    "anthropic": {
        "id": "anthropic",
        "label": "Anthropic (Claude)",
        "default_model": "claude-sonnet-4-5",
        "models": [
            "claude-sonnet-4-5",
            "claude-3-7-sonnet-latest",
            "claude-3-5-haiku-latest",
            "claude-opus-4-1",
        ],
        "env_key": "ANTHROPIC_API_KEY",
        "requires_base_url": False,
        "requires_api_key": True,
        "default_base_url": "https://api.anthropic.com/v1",
    },
    "custom": {
        "id": "custom",
        "label": "Özel OpenAI-Uyumlu (Abacus.AI / OpenRouter / Ollama)",
        "default_model": "route-llm",
        "models": [
            "route-llm",
            "openai/gpt-4o-mini",
            "anthropic/claude-3.5-haiku",
            "llama3.2",
            "qwen2.5:7b",
        ],
        "env_key": "CUSTOM_AI_API_KEY",
        "requires_base_url": True,
        "requires_api_key": False,
        "default_base_url": "https://routellm.abacus.ai/v1",
        "presets": [
            {
                "name": "Abacus.AI (RouteLLM)",
                "base_url": "https://routellm.abacus.ai/v1",
                "default_model": "route-llm",
            },
            {
                "name": "OpenRouter",
                "base_url": "https://openrouter.ai/api/v1",
                "default_model": "openai/gpt-4o-mini",
            },
            {
                "name": "Ollama (Lokal)",
                "base_url": "http://localhost:11434/v1",
                "default_model": "llama3.2",
            },
            {
                "name": "LM Studio (Lokal)",
                "base_url": "http://localhost:1234/v1",
                "default_model": "local-model",
            },
        ],
    },
}

RiskLevel = Literal["low", "medium", "high"]
RecommendedAction = Literal["safe_to_delete", "review_before_delete", "keep"]


class FileRecommendation(BaseModel):
    """Tek bir dosya veya dizin için yapay zekâ temizlik önerisi."""

    path: str = Field(description="Taranan öğenin tam dosya/dizin yolu (değiştirilmeden).")
    category: str = Field(description="Öğe kategorisi (ör. temp_artifact, crash_dump, orphan_dir).")
    size_bytes: int = Field(ge=0, description="Öğenin bayt cinsinden boyutu.")
    risk_level: RiskLevel = Field(description="Silme risk düzeyi: low, medium veya high.")
    recommended_action: RecommendedAction = Field(
        description="Önerilen işlem: safe_to_delete, review_before_delete veya keep."
    )
    justification: str = Field(
        description="Bu öğenin neden silinmesi, incelenmesi veya korunması gerektiğinin Türkçe gerekçesi."
    )


class CleanupReport(BaseModel):
    """Yapılandırılmış JSON temizlik raporu şeması."""

    summary: str = Field(description="Genel tarama ve temizlik değerlendirme özeti (Türkçe).")
    total_analyzed: int = Field(ge=0, description="Analiz edilen toplam öğe sayısı.")
    reclaimable_bytes_estimate: int = Field(
        ge=0, description="Güvenle silinebilir öğelerden kazanılabilecek tahmini alan (bayt)."
    )
    recommendations: list[FileRecommendation] = Field(
        default_factory=list,
        description="Her öğe için risk düzeyi, önerilen eylem ve gerekçe listesi.",
    )
    provider_used: str = Field(default="", description="Analizi gerçekleştiren AI sağlayıcısı.")
    model_used: str = Field(default="", description="Analizi gerçekleştiren model veya yerel mod.")
    warnings: list[str] = Field(
        default_factory=list,
        description="Kota/yedekleme/zaman aşımı gibi çalışma zamanı uyarıları.",
    )


class _GroupRecommendation(BaseModel):
    """Gruplanmış adaylar için modelden beklenen yapılandırılmış öneri."""

    group_id: str = Field(description="Girdi listesinde verilen grup kimliği (ör. G001).")
    category: str = Field(description="Öğe/grup kategorisi.")
    risk_level: RiskLevel = Field(description="Silme risk düzeyi: low, medium veya high.")
    recommended_action: RecommendedAction = Field(
        description="Önerilen işlem: safe_to_delete, review_before_delete veya keep."
    )
    justification: str = Field(
        description="Bu öğe veya benzer dosya grubu için Türkçe somut gerekçe."
    )


class _GroupCleanupResponse(BaseModel):
    """Sağlayıcılardan istenen kompakt grup yanıt şeması."""

    summary: str = Field(description="Bu grup kümesi için kısa Türkçe değerlendirme özeti.")
    recommendations: list[_GroupRecommendation] = Field(
        default_factory=list,
        description="Her group_id için risk düzeyi, eylem ve gerekçe listesi.",
    )


@dataclass(slots=True)
class _CandidateGroup:
    group_id: str
    items: list[CandidateItem]
    parent_dir: str
    item_type: str
    category_hint: str
    extension: str


class ProviderHTTPError(RuntimeError):
    """HTTP tabanlı AI sağlayıcı hatalarını durum koduyla taşır."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


SYSTEM_INSTRUCTION = """Sen temkinli, muhafazakâr ve güvenlik odaklı bir bilgisayar depolama hijyeni uzmanısın.
Görevin, sana JSON meta verileri olarak verilen tekil veya benzerliklerine göre gruplanmış şüpheli/artık dosya ve dizin gruplarını değerlendirmek ve her biri için neden silinmesi, incelenmesi veya korunması gerektiğini açıklayan yapılandırılmış Türkçe bir rapor üretmektir.

Kesin Kurallar:
1. Yalnızca sana sağlanan meta verilere (grup kimliği, öğe sayısı, üst dizin, uzantı, boyut, yaş, son değişiklik tarihi, kategori ipucu, örnek dosya adları) dayanarak karar ver. Dosya içeriğini varsayma.
2. 'group_id' alanını kesinlikle uydurma veya değiştirme; sana verilen her group_id değerini birebir koru.
3. Her group_id için Türkçe, somut ve anlaşılır bir 'justification' (gerekçe) yaz: neden artık/geçici/yetim kalıntı göründüğünü veya neden dikkatli incelenmesi/korunması gerektiğini açıkla.
4. Şüpheye düştüğünde her zaman temkinli davran: kullanıcı verisi, proje dosyası, yapılandırma veya aktif uygulama verisi olma ihtimali varsa 'keep' ya da 'review_before_delete' öner ve riski yükselt.
5. Yalnızca belirlenen JSON şemasına uygun yanıt üret."""

_LOW_RISK_CATEGORIES = frozenset({"crash_dump", "temp_artifact", "cache_leftover"})


def _normalize_path_key(raw_path: str) -> str:
    return os.path.normcase(os.path.normpath(raw_path.strip()))


def _is_local_url(url: str) -> bool:
    try:
        host = (urlparse(url.strip()).hostname or "").lower()
    except ValueError:
        return False
    return host in {"localhost", "127.0.0.1", "::1"}


_SECRET_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"AIza[0-9A-Za-z\-_]{20,}"), "AIza***"),
    (re.compile(r"sk-(?:ant-|proj-|or-v1-)?[0-9A-Za-z\-_]{16,}"), "sk-***"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-_.~+/=]{8,}"), r"\1***"),
    (
        re.compile(r"(?i)((?:api[_-]?key|x-api-key|token|authorization)\s*[:=]\s*[\"']?)[^\s\"',;}{]+"),
        r"\1***",
    ),
)


def _sanitize_error_text(text: str, api_key: str = "") -> str:
    """API anahtarı, Bearer token veya hassas başlıkların hata/log çıktılarına sızmasını engeller."""
    cleaned = str(text or "")
    key = (api_key or "").strip()
    if key and len(key) >= 4:
        cleaned = cleaned.replace(key, "***")
    for pattern, replacement in _SECRET_REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


sanitize_error_text = _sanitize_error_text


def _extract_json_payload(raw_text: str) -> str:
    """Markdown kod bloklarını veya çevre metni temizleyip JSON nesnesini ayıklar."""
    text = (raw_text or "").strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].lstrip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    if not text.startswith("{"):
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            text = text[start : end + 1]
    return text


def _http_post_json(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_seconds: float,
) -> dict[str, Any]:
    """httpx varsa httpx ile, yoksa stdlib urllib ile JSON POST isteği gönderir."""
    if httpx is not None:
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.post(url, headers=headers, json=payload)
            if resp.status_code >= 400:
                raise ProviderHTTPError(
                    _sanitize_error_text(f"HTTP {resp.status_code}: {resp.text[:300]}"),
                    status_code=resp.status_code,
                )
            return resp.json()
        except ProviderHTTPError:
            raise
        except httpx.TimeoutException as exc:
            raise TimeoutError(f"İstek zaman aşımına uğradı ({timeout_seconds:.1f} sn).") from exc
        except httpx.HTTPError as exc:
            raise ProviderHTTPError(
                _sanitize_error_text(f"Bağlantı hatası: {exc}"), status_code=None
            ) from exc

    body_bytes = json.dumps(payload).encode("utf-8")
    req = Request(url, data=body_bytes, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=timeout_seconds) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:300]
        except OSError:
            pass
        raise ProviderHTTPError(
            _sanitize_error_text(f"HTTP {exc.code}: {err_body or exc.reason}"),
            status_code=exc.code,
        ) from exc
    except (TimeoutError, socket.timeout) as exc:
        raise TimeoutError(f"İstek zaman aşımına uğradı ({timeout_seconds:.1f} sn).") from exc
    except URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            raise TimeoutError(f"İstek zaman aşımına uğradı ({timeout_seconds:.1f} sn).") from exc
        raise ProviderHTTPError(
            _sanitize_error_text(f"Bağlantı hatası: {exc.reason}"), status_code=None
        ) from exc


def _group_candidates(candidates: Sequence[CandidateItem]) -> list[_CandidateGroup]:
    """Aynı klasördeki benzer adayları tek API çağrısı için gruplar."""
    buckets: dict[tuple[str, str, str, str], list[CandidateItem]] = {}
    for item in candidates:
        p = Path(item.path)
        parent_raw = str(p.parent)
        parent_key = _normalize_path_key(parent_raw)
        ext = p.suffix.lower() if item.item_type == "file" else ""
        bucket_key = (parent_key, item.item_type, item.category_hint, ext)
        buckets.setdefault(bucket_key, []).append(item)

    groups: list[_CandidateGroup] = []
    for idx, ((_, item_type, category_hint, ext), items) in enumerate(buckets.items(), start=1):
        parent_display = str(Path(items[0].path).parent)
        groups.append(
            _CandidateGroup(
                group_id=f"G{idx:03d}",
                items=items,
                parent_dir=parent_display,
                item_type=item_type,
                category_hint=category_hint,
                extension=ext,
            )
        )
    return groups


def _serialize_group_for_prompt(group: _CandidateGroup) -> dict[str, object]:
    if len(group.items) == 1:
        item = group.items[0]
        return {
            "group_id": group.group_id,
            "item_count": 1,
            "path": item.path,
            "item_type": item.item_type,
            "category_hint": item.category_hint,
            "size_bytes": item.size_bytes,
            "age_days": item.age_days,
            "last_modified": item.last_modified,
            "reason_hint": item.reason_hint,
            "child_summary": item.child_summary,
        }

    total_size = sum(i.size_bytes for i in group.items)
    ages = [i.age_days for i in group.items]
    sample_names = [Path(i.path).name for i in group.items[:5]]
    return {
        "group_id": group.group_id,
        "item_count": len(group.items),
        "parent_dir": group.parent_dir,
        "item_type": group.item_type,
        "extension": group.extension or "(yok)",
        "category_hint": group.category_hint,
        "total_size_bytes": total_size,
        "min_age_days": min(ages),
        "max_age_days": max(ages),
        "sample_names": sample_names,
        "reason_hint": group.items[0].reason_hint,
    }


def _build_batch_prompt(
    batch: Sequence[_CandidateGroup], batch_index: int, total_batches: int
) -> str:
    payload = [_serialize_group_for_prompt(group) for group in batch]
    return (
        f"Aşağıdaki depolama tarama gruplarını analiz et (Grup Kümesi {batch_index}/{total_batches}).\n"
        "Her grup için 'group_id' değerini değiştirmeden, risk_level ('low', 'medium', 'high'), "
        "recommended_action ('safe_to_delete', 'review_before_delete', 'keep') ve Türkçe 'justification' üret.\n\n"
        f"Aday Grupları (JSON):\n{json.dumps(payload, ensure_ascii=False, indent=2)}"
    )


def _is_retryable_or_quota_error(exc: Exception) -> tuple[bool, str]:
    """429, 503, 404 (model kullanılamıyor) veya zaman aşımı hatalarını tespit eder."""
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if status is None:
        resp = getattr(exc, "response", None)
        if resp is not None:
            status = getattr(resp, "status_code", None)

    if isinstance(status, int) and status in {404, 408, 429, 500, 502, 503, 504}:
        return True, f"HTTP {status}"

    if isinstance(exc, TimeoutError):
        return True, "Zaman aşımı"

    msg_lower = str(exc).lower()
    retry_markers = (
        ("429", "HTTP 429 (Kota/Hız Sınırı)"),
        ("resource_exhausted", "Kota tükendi (RESOURCE_EXHAUSTED)"),
        ("rate limit", "Hız sınırı aşıldı"),
        ("quota", "Kota sınırı aşıldı"),
        ("503", "HTTP 503 (Servis Kullanılamıyor)"),
        ("unavailable", "Servis geçici olarak kullanılamıyor"),
        ("overloaded", "Model aşırı yüklü"),
        ("timeout", "İstek zaman aşımına uğradı"),
        ("timed out", "İstek zaman aşımına uğradı"),
        ("404", "Model bulunamadı/kullanılamıyor"),
        ("bağlantı hatası", "Sağlayıcı bağlantı hatası"),
    )
    for marker, reason in retry_markers:
        if marker in msg_lower:
            return True, reason

    return False, str(exc)


def _heuristic_recommendation(item: CandidateItem) -> FileRecommendation:
    """Yerel sezgisel kurallarla temkinli tekil öneri üretir."""
    if item.category_hint in _LOW_RISK_CATEGORIES:
        risk_level: RiskLevel = "low"
        action: RecommendedAction = "safe_to_delete"
    else:
        risk_level = "medium"
        action = "review_before_delete"

    return FileRecommendation(
        path=item.path,
        category=item.category_hint,
        size_bytes=item.size_bytes,
        risk_level=risk_level,
        recommended_action=action,
        justification=f"{item.reason_hint} (Yerel sezgisel değerlendirme)",
    )


def build_heuristic_report(
    candidates: Sequence[CandidateItem],
    notice: str = "",
    warnings: Sequence[str] | None = None,
) -> CleanupReport:
    """API çağrısı olmadan veya tüm modeller başarısız olduğunda yerel rapor üretir."""
    recs = [_heuristic_recommendation(item) for item in candidates]
    reclaimable = sum(
        rec.size_bytes for rec in recs if rec.recommended_action == "safe_to_delete"
    )
    default_summary = (
        f"Toplam {len(recs)} aday öğe yerel kurallarla sınıflandırıldı."
        if recs
        else "Taranan dizinlerde şüpheli veya artık dosya adayı bulunamadı."
    )
    return CleanupReport(
        summary=notice.strip() or default_summary,
        total_analyzed=len(recs),
        reclaimable_bytes_estimate=reclaimable,
        recommendations=recs,
        provider_used="local",
        model_used="heuristic-local",
        warnings=list(warnings or ()),
    )


class BaseAIProvider(ABC):
    """Tüm yapay zekâ sağlayıcı adaptörleri için temel arayüz."""

    @abstractmethod
    def analyze_group_batch(
        self,
        model: str,
        prompt: str,
        schema: dict[str, Any],
    ) -> _GroupCleanupResponse:
        """Grup kümesini analiz edip doğrulanmış _GroupCleanupResponse döndürür."""


class GeminiProvider(BaseAIProvider):
    """Google Gemini Interactions API adaptörü (google-genai SDK)."""

    def __init__(self, api_key: str, timeout_ms: int) -> None:
        from google import genai  # Yalnızca Gemini seçildiğinde yüklenir

        self._client = genai.Client(
            api_key=api_key,
            http_options={
                "timeout": max(5_000, int(timeout_ms)),
                "retry_options": {"attempts": 1},
            },
        )

    def analyze_group_batch(
        self,
        model: str,
        prompt: str,
        schema: dict[str, Any],
    ) -> _GroupCleanupResponse:
        interaction = self._client.interactions.create(
            model=model,
            system_instruction=SYSTEM_INSTRUCTION,
            input=prompt,
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": schema,
            },
            store=False,
        )
        raw_json = interaction.output_text
        if not raw_json:
            raise RuntimeError("Gemini API boş bir yanıt döndürdü.")
        return _GroupCleanupResponse.model_validate_json(_extract_json_payload(raw_json))


class OpenAICompatibleProvider(BaseAIProvider):
    """OpenAI ve OpenAI uyumlu uç noktalar (Abacus.AI, OpenRouter, Ollama vb.) adaptörü."""

    def __init__(
        self,
        api_key: str,
        base_url: str,
        timeout_ms: int,
        is_official_openai: bool = True,
    ) -> None:
        cleaned_url = (base_url or "").strip().rstrip("/")
        if not cleaned_url.startswith(("http://", "https://")):
            raise ValueError("Geçerli bir http:// veya https:// Base URL girilmelidir.")

        self._endpoint = (
            cleaned_url
            if cleaned_url.endswith("/chat/completions")
            else f"{cleaned_url}/chat/completions"
        )
        self._api_key = api_key.strip()
        self._timeout_seconds = max(5.0, float(timeout_ms) / 1000.0)
        self._is_official_openai = is_official_openai

    @staticmethod
    def _extract_content(data: dict[str, Any]) -> str:
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("Sağlayıcı yanıtında 'choices' alanı bulunamadı.")
        message = choices[0].get("message") or {}
        content = message.get("content")
        if isinstance(content, list):
            parts = [
                str(block.get("text", ""))
                for block in content
                if isinstance(block, dict)
            ]
            content = "".join(parts)
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("Sağlayıcı boş bir içerik döndürdü.")
        return content

    def analyze_group_batch(
        self,
        model: str,
        prompt: str,
        schema: dict[str, Any],
    ) -> _GroupCleanupResponse:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        effective_prompt = prompt
        if not self._is_official_openai:
            effective_prompt = (
                f"{prompt}\n\n"
                "ÖNEMLİ: Yanıtını YALNIZCA geçerli bir JSON nesnesi olarak ver "
                "(markdown veya açıklama ekleme). Zorunlu JSON Şeması:\n"
                f"{json.dumps(schema, ensure_ascii=False)}"
            )

        base_payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_INSTRUCTION},
                {"role": "user", "content": effective_prompt},
            ],
        }

        if self._is_official_openai:
            payload = {
                **base_payload,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "group_cleanup_response",
                        "strict": False,
                        "schema": schema,
                    },
                },
            }
            try:
                data = _http_post_json(
                    self._endpoint, headers, payload, self._timeout_seconds
                )
            except ProviderHTTPError as exc:
                if exc.status_code == 400:
                    fallback_payload = {
                        **base_payload,
                        "response_format": {"type": "json_object"},
                    }
                    data = _http_post_json(
                        self._endpoint, headers, fallback_payload, self._timeout_seconds
                    )
                else:
                    raise
        else:
            payload = {**base_payload, "response_format": {"type": "json_object"}}
            try:
                data = _http_post_json(
                    self._endpoint, headers, payload, self._timeout_seconds
                )
            except ProviderHTTPError as exc:
                if exc.status_code in {400, 422}:
                    data = _http_post_json(
                        self._endpoint, headers, base_payload, self._timeout_seconds
                    )
                else:
                    raise

        raw_text = self._extract_content(data)
        return _GroupCleanupResponse.model_validate_json(_extract_json_payload(raw_text))


class AnthropicProvider(BaseAIProvider):
    """Anthropic Claude Messages API adaptörü (zorunlu tool_use yapılandırılmış çıktı)."""

    def __init__(self, api_key: str, base_url: str, timeout_ms: int) -> None:
        cleaned_url = (base_url or "https://api.anthropic.com/v1").strip().rstrip("/")
        self._endpoint = (
            cleaned_url if cleaned_url.endswith("/messages") else f"{cleaned_url}/messages"
        )
        self._api_key = api_key.strip()
        self._timeout_seconds = max(5.0, float(timeout_ms) / 1000.0)

    def analyze_group_batch(
        self,
        model: str,
        prompt: str,
        schema: dict[str, Any],
    ) -> _GroupCleanupResponse:
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": model,
            "max_tokens": 4096,
            "system": SYSTEM_INSTRUCTION,
            "messages": [{"role": "user", "content": prompt}],
            "tools": [
                {
                    "name": "submit_cleanup_report",
                    "description": "Yapılandırılmış depolama temizlik raporunu döndürür.",
                    "input_schema": schema,
                }
            ],
            "tool_choice": {"type": "tool", "name": "submit_cleanup_report"},
        }
        data = _http_post_json(self._endpoint, headers, payload, self._timeout_seconds)
        for block in data.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                tool_input = block.get("input")
                if isinstance(tool_input, dict):
                    return _GroupCleanupResponse.model_validate(tool_input)

        text_parts = [
            str(block.get("text", ""))
            for block in (data.get("content") or [])
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        combined = "".join(text_parts).strip()
        if not combined:
            raise RuntimeError("Anthropic API yapılandırılmış araç çıktısı döndürmedi.")
        return _GroupCleanupResponse.model_validate_json(_extract_json_payload(combined))


def _build_model_chain(provider: str, requested_model: str) -> list[str]:
    if provider == "gemini":
        candidates = (requested_model, *FALLBACK_MODELS)
    else:
        candidates = (requested_model,)
    chain: list[str] = []
    for cand in candidates:
        cleaned = (cand or "").strip()
        if cleaned and cleaned not in chain:
            chain.append(cleaned)
    return chain


def _create_provider_adapter(
    provider: str,
    api_key: str,
    base_url: str,
    timeout_ms: int,
) -> BaseAIProvider:
    if provider == "gemini":
        return GeminiProvider(api_key=api_key, timeout_ms=timeout_ms)
    if provider == "openai":
        return OpenAICompatibleProvider(
            api_key=api_key,
            base_url=base_url or "https://api.openai.com/v1",
            timeout_ms=timeout_ms,
            is_official_openai=True,
        )
    if provider == "anthropic":
        return AnthropicProvider(
            api_key=api_key,
            base_url=base_url or "https://api.anthropic.com/v1",
            timeout_ms=timeout_ms,
        )
    if provider == "custom":
        return OpenAICompatibleProvider(
            api_key=api_key,
            base_url=base_url,
            timeout_ms=timeout_ms,
            is_official_openai=False,
        )
    raise ValueError(f"Desteklenmeyen sağlayıcı: {provider}")


def analyze_candidates(
    candidates: Sequence[CandidateItem],
    model: str | None = None,
    api_key: str | None = None,
    batch_size: int = 40,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    allow_heuristic_fallback: bool = False,
    progress_callback: Callable[[int, str], None] | None = None,
    provider: str = DEFAULT_PROVIDER,
    base_url: str | None = None,
) -> CleanupReport:
    """Taranan adayları seçilen sağlayıcı ve model üzerinden gruplayarak analiz eder."""
    if not candidates:
        return CleanupReport(
            summary="Taranan dizinlerde şüpheli veya artık dosya adayı bulunamadı.",
            total_analyzed=0,
            reclaimable_bytes_estimate=0,
            recommendations=[],
            provider_used="",
            model_used="",
            warnings=[],
        )

    if load_dotenv is not None:
        load_dotenv()

    resolved_provider = (
        provider or os.environ.get("AI_PROVIDER") or DEFAULT_PROVIDER
    ).strip().lower()
    if resolved_provider not in PROVIDER_CATALOG:
        err_msg = f"Desteklenmeyen AI sağlayıcısı: {resolved_provider}"
        if allow_heuristic_fallback:
            return build_heuristic_report(
                candidates,
                notice="Geçersiz AI sağlayıcısı seçildiği için yerel sezgisel analiz kullanıldı.",
                warnings=[err_msg],
            )
        raise ValueError(err_msg)

    meta = PROVIDER_CATALOG[resolved_provider]
    env_model = (
        os.environ.get("GEMINI_MODEL") if resolved_provider == "gemini" else None
    ) or os.environ.get("AI_MODEL")
    requested_model = (model or env_model or meta["default_model"]).strip()

    resolved_base_url = (
        (base_url or "").strip()
        or (os.environ.get("CUSTOM_AI_BASE_URL") if resolved_provider == "custom" else "")
        or str(meta.get("default_base_url") or "")
    ).strip()

    if resolved_provider == "custom" and not resolved_base_url:
        msg = "Özel sağlayıcı için Base URL belirtilmedi."
        if allow_heuristic_fallback:
            return build_heuristic_report(
                candidates,
                notice="Özel Base URL eksik olduğu için yerel sezgisel analiz kullanıldı.",
                warnings=[msg],
            )
        raise RuntimeError(msg)

    env_key_name = str(meta.get("env_key") or "")
    resolved_key = (api_key or (os.environ.get(env_key_name) if env_key_name else "") or "").strip()
    key_required = bool(meta.get("requires_api_key")) or (
        resolved_provider == "custom" and not _is_local_url(resolved_base_url)
    )

    if key_required and not resolved_key:
        msg = (
            f"{meta['label']} için API anahtarı bulunamadı. Arayüzdeki BYOK alanına anahtarınızı girin, "
            f"ortam değişkeni ({env_key_name}) tanımlayın veya 'Yalnızca Yerel Sezgisel Tarama' modunu seçin."
        )
        if allow_heuristic_fallback:
            return build_heuristic_report(
                candidates,
                notice=f"{meta['label']} API anahtarı girilmediği için yerel sezgisel analiz kullanıldı.",
                warnings=[msg],
            )
        raise RuntimeError(msg)

    model_chain = _build_model_chain(resolved_provider, requested_model)
    groups = _group_candidates(candidates)
    effective_batch_size = max(1, batch_size)
    total_batches = (len(groups) + effective_batch_size - 1) // effective_batch_size

    if progress_callback is not None:
        progress_callback(
            45,
            f"{len(candidates)} öğe {len(groups)} benzer gruba ayrıldı; {meta['label']} analizi başlatılıyor...",
        )

    try:
        adapter = _create_provider_adapter(
            provider=resolved_provider,
            api_key=resolved_key,
            base_url=resolved_base_url,
            timeout_ms=timeout_ms,
        )
    except Exception as exc:
        safe_err = _sanitize_error_text(str(exc), resolved_key)
        if allow_heuristic_fallback:
            return build_heuristic_report(
                candidates,
                notice=f"{meta['label']} adaptörü başlatılamadığı için yerel sezgisel analize geçildi.",
                warnings=[safe_err],
            )
        raise RuntimeError(safe_err) from exc

    schema = _GroupCleanupResponse.model_json_schema()
    path_allowlist: dict[str, CandidateItem] = {
        _normalize_path_key(item.path): item for item in candidates
    }
    group_map: dict[str, _CandidateGroup] = {group.group_id: group for group in groups}

    merged_recommendations: list[FileRecommendation] = []
    seen_canonical_paths: set[str] = set()
    batch_summaries: list[str] = []
    warnings: list[str] = []

    active_model_idx = 0
    used_models: list[str] = []

    for batch_idx in range(total_batches):
        start = batch_idx * effective_batch_size
        batch_groups = groups[start : start + effective_batch_size]
        prompt = _build_batch_prompt(
            batch_groups, batch_index=batch_idx + 1, total_batches=total_batches
        )

        batch_response: _GroupCleanupResponse | None = None
        last_error: Exception | None = None

        while active_model_idx < len(model_chain):
            current_model = model_chain[active_model_idx]
            if progress_callback is not None:
                pct = 45 + int(((batch_idx + 0.3) / max(1, total_batches)) * 45)
                progress_callback(
                    min(92, pct),
                    f"{meta['label']} ({current_model}) — küme {batch_idx + 1}/{total_batches}...",
                )

            try:
                batch_response = adapter.analyze_group_batch(
                    model=current_model,
                    prompt=prompt,
                    schema=schema,
                )
                if current_model not in used_models:
                    used_models.append(current_model)
                break
            except Exception as exc:
                last_error = exc
                retryable, reason = _is_retryable_or_quota_error(exc)
                if retryable and active_model_idx + 1 < len(model_chain):
                    next_model = model_chain[active_model_idx + 1]
                    safe_reason = _sanitize_error_text(reason, resolved_key)
                    warnings.append(
                        f"{current_model} başarısız ({safe_reason}); yedek modele geçildi: {next_model}."
                    )
                    active_model_idx += 1
                    time.sleep(0.4)
                    continue

                if not retryable:
                    safe_msg = _sanitize_error_text(str(exc), resolved_key)
                    if allow_heuristic_fallback:
                        warnings.append(
                            f"{meta['label']} ({current_model}) hatası: {safe_msg}"
                        )
                        active_model_idx = len(model_chain)
                        break
                    raise RuntimeError(
                        f"{meta['label']} API hatası ({current_model}): {safe_msg}"
                    ) from exc

                active_model_idx += 1

        if batch_response is None:
            safe_last = _sanitize_error_text(str(last_error), resolved_key)
            err_msg = (
                f"{meta['label']} modeli yanıt vermedi ({', '.join(model_chain)}): {safe_last}"
            )
            if allow_heuristic_fallback:
                warnings.append(
                    f"{err_msg} — Güvenli yerel sezgisel analize (heuristic fallback) geçildi."
                )
                return build_heuristic_report(
                    candidates,
                    notice=(
                        f"{meta['label']} kota (429), erişim (503) veya bağlantı sorunu nedeniyle "
                        "yerel sezgisel sınıflandırma gösteriliyor."
                    ),
                    warnings=warnings,
                )
            raise RuntimeError(err_msg) from last_error

        if batch_response.summary.strip():
            batch_summaries.append(batch_response.summary.strip())

        for rec in batch_response.recommendations:
            matched_group = group_map.get(rec.group_id.strip())
            if matched_group is None:
                continue

            for orig_item in matched_group.items:
                norm_key = _normalize_path_key(orig_item.path)
                if norm_key not in path_allowlist or norm_key in seen_canonical_paths:
                    continue
                seen_canonical_paths.add(norm_key)

                suffix_note = (
                    f" ({len(matched_group.items)} benzer öğeden oluşan grup analizi)"
                    if len(matched_group.items) > 1
                    else ""
                )
                merged_recommendations.append(
                    FileRecommendation(
                        path=orig_item.path,
                        category=rec.category or orig_item.category_hint,
                        size_bytes=orig_item.size_bytes,
                        risk_level=rec.risk_level,
                        recommended_action=rec.recommended_action,
                        justification=f"{rec.justification}{suffix_note}",
                    )
                )

    # Model bir grubu atladıysa eksik öğeleri temkinli yerel kuralla tamamla
    missing_items = [
        item
        for item in candidates
        if _normalize_path_key(item.path) not in seen_canonical_paths
    ]
    if missing_items:
        warnings.append(
            f"{len(missing_items)} öğe model yanıtında eksik kaldığı için yerel temkinli kurallarla tamamlandı."
        )
        for item in missing_items:
            merged_recommendations.append(_heuristic_recommendation(item))

    reclaimable_bytes = sum(
        rec.size_bytes
        for rec in merged_recommendations
        if rec.recommended_action == "safe_to_delete"
    )
    combined_summary = (
        " ".join(batch_summaries)
        if batch_summaries
        else f"Toplam {len(merged_recommendations)} aday öğe analiz edildi."
    )

    return CleanupReport(
        summary=combined_summary,
        total_analyzed=len(merged_recommendations),
        reclaimable_bytes_estimate=reclaimable_bytes,
        recommendations=merged_recommendations,
        provider_used=resolved_provider,
        model_used=", ".join(used_models) if used_models else requested_model,
        warnings=warnings,
    )
