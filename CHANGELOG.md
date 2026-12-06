# Değişiklik Günlüğü (Changelog)

Bu proje [Semantik Sürümleme (Semantic Versioning)](https://semver.org/lang/tr/) ve [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) standartlarını izler.

---

## [1.0.0] - 2026-12-06 — İlk Kararlı Açık Kaynak Sürümü (Initial Release)

### Eklenenler
- **Çapraz Platform Salt-Okunur Tarama Motoru (`scanner.py`):**
  - `os.scandir`, `os.lstat` ve `pathlib.Path.home()` / `tempfile.gettempdir()` ile Windows, macOS ve Linux kullanıcı dizinlerini dinamik ve salt-okunur şekilde tarar.
  - Sistem köklerini, hassas klasörleri (`.ssh`, `.gnupg`, `.aws`, `.git`, `node_modules`, `.venv`), sembolik bağlantıları ve Windows junction/reparse noktalarını koruma altına alır.
  - Çökme dökümleri, geçici artıklar, yarım kalmış indirmeler, önbellek kalıntıları, eski kurulum paketleri, eski günlükler, yedek/çöp dosyalar ve boş/yetim dizinleri sınıflandırır.
- **Çoklu Yapay Zekâ Sağlayıcısı & BYOK Adaptör Katmanı (`ai_analyzer.py`):**
  - **Google Gemini** (`google-genai` Interactions API), **OpenAI (GPT)**, **Anthropic (Claude)** ve **Özel OpenAI-Uyumlu** uç noktalar (Abacus.AI RouteLLM, OpenRouter, Ollama, LM Studio) için birleşik sağlayıcı soyutlaması.
  - Tüm sağlayıcılarda ortak `CleanupReport` / `FileRecommendation` Pydantic JSON doğrulaması ve `path_allowlist` ile yol halüsinasyonu engelleme.
  - Aynı klasördeki benzer dosyaları gruplayarak kota dostu analiz (`_group_candidates`).
  - `429` / `503` / zaman aşımı hatalarında kısa zaman aşımı (`25 sn`), Gemini otomatik model yedekleme ve yerel sezgisel analize (`heuristic fallback`) güvenli düşüş.
  - Hata ve uyarı mesajlarından API anahtarlarını ve `Bearer` belirteçlerini maskeleyen `sanitize_error_text` sanitizasyon katmanı.
- **Sıfır Arka Plan İzli Dark Mode Web Arayüzü (`web_ui.py` & `ui/index.html`):**
  - `127.0.0.1` üzerinde rastgele boş portta çalışan FastAPI sunucusu; Web Worker `POST /api/heartbeat` ve `sendBeacon('/api/shutdown')` ile sekme kapatıldığında `os._exit(0)` otomatik kapanma bekçisi.
  - Tailwind CSS Dark Mode dashboard: canlı ilerleme çubuğu, KPI kartları, risk/kategori/metin filtreleme, toplu ve tekil işlemler.
  - `X-AI-API-Key` başlığı üzerinden bellek içi BYOK anahtar aktarımı, göz ikonu ile gizli giriş, isteğe bağlı tarayıcı `localStorage` desteği ve API anahtarsız *Yalnızca Yerel Sezgisel Tarama* modu.
  - Güvenli dosya işlemleri: Geri Dönüşüm Kutusuna taşıma (`send2trash`), güvenli yeniden adlandırma, dosya gezgininde gösterme ve iki aşamalı (`onay kutusu` + `SIL`) kalıcı silme modalı.
- **CLI & Tek Tıkla Başlatıcı (`main.py`, `baslat_web_ui.vbs`):**
  - `--ui`, `--provider`, `--model`, `--base-url`, `--scan-only`, `--output`, `--json` ve `--interactive-delete` seçenekleriyle tam on-demand CLI.
  - Siyah terminal penceresi açmadan web arayüzünü başlatan `baslat_web_ui.vbs` Windows başlatıcısı.
- **Açık Kaynak Hijyeni:** `.gitignore`, `.env.example`, `docs/.gitkeep`, `README.md` ve `CHANGELOG.md` yapılandırmaları.

---

## [2.0.0] - Yol Haritası (Planlanan / Roadmap)

### Planlanan Özellikler
- **Akıllı Grup / Accordion Filtreleme ve Görünüm (Smart Accordion Grouping):**
  - Web arayüzü tablosunda aynı klasör ve kategorideki çok sayıda benzer dosyanın (ör. 100+ `.tmp` veya `.log` dosyası) tek bir açılır/kapanır **Accordion Grup Satırı** altında toplanması.
  - Grup bazında toplam boyut/yaş özeti, tek tıkla grup genişletme/daraltma ve tek hamlede tüm grubu Geri Dönüşüm Kutusuna taşıma desteği.
- **Gelişmiş Görselleştirme ve İstatistikler:**
  - Kategori ve klasör bazlı disk kullanım dağılımını gösteren interaktif donut/treemap grafik bileşeni.
- **Kişiselleştirilebilir Hariç Tutma Kuralları (`.depolamaignore`):**
  - Kullanıcıların tarama dışı bırakmak istedikleri özel klasör veya dosya desenlerini kalıcı olarak tanımlayabilmesi.
- **Yerel İşlem Denetim Günlüğü (Audit History):**
  - Geri Dönüşüm Kutusuna taşınan veya yeniden adlandırılan öğelerin tarih/boyut özetini içeren isteğe bağlı yerel işlem geçmişi görünümü.
- **Çapraz Platform Başlatıcılar ve Çoklu Dil:**
  - macOS (`.command` / `.app`) ve Linux (`.desktop`) tek tıkla başlatıcı şablonları ile Türkçe / İngilizce (TR/EN) arayüz dil seçimi.
