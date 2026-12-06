# AI Destekli Depolama Asistanı (v1.0.0)

[![Release](https://img.shields.io/badge/release-v1.0.0-indigo.svg)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](requirements.txt)
[![Mode](https://img.shields.io/badge/mode-Read--Only%20First-emerald.svg)](#temel-ilkeler)
[![Zero-Background](https://img.shields.io/badge/footprint-Zero%20Background%20Process-cyan.svg)](#sıfır-arka-plan-izi-zero-background-footprint)

> **Vizyon:** Bilgisayarınızdaki geçici artıkları, yarım kalmış indirmeleri, çökme dökümlerini ve yetim kalmış uygulama kalıntılarını **arka planda tek bir servis bırakmadan**, **tamamen kendi API anahtarınızla (BYOK)** veya **API anahtarsız yerel sezgisel modda** güvenle tespit edip temizlemenizi sağlayan, gizlilik ve güvenlik odaklı açık kaynak depolama hijyeni aracı.

![AI Destekli Depolama Asistanı Arayüzü](docs/screenshot.png)

*(Ekran görüntüsü yerleşimi: Kendi sisteminizde `docs/screenshot.png` dosyasını ekleyerek GitHub vitrininde arayüzü sergileyebilirsiniz.)*

---

## Temel İlkeler

### 1. Salt-Okunur Öncelikli (Read-Only / Dry-Run First)
- Tarama motoru (`scanner.py`) yalnızca dosya ve dizin **meta verilerini** (`os.scandir`, `os.lstat`, boyut, son değişiklik/erişim zamanı) okur; dosyaların içeriğini okumaz ve kullanıcı açıkça onaylamadan hiçbir öğeyi silmez.
- İşletim sistemi kök dizinleri (`Windows`, `Program Files`, `/usr`, `/etc`, `/bin` vb.), hassas kullanıcı klasörleri (`.ssh`, `.gnupg`, `.aws`, `.git`, `node_modules`, `.venv`) ile sembolik bağlantılar ve Windows junction noktaları otomatik olarak korunur.

### 2. BYOK (Bring Your Own Key) Güvenlik ve Gizlilik Modeli
- **Sunucu Tarafında Sıfır Anahtar Kalıcılığı:** Web arayüzüne girilen API anahtarı sunucu tarafında diske, veritabanına veya loglara **asla kaydedilmez**; yalnızca tarayıcıdan gelen istekte `X-AI-API-Key` HTTP başlığı üzerinden bellekte taşınır.
- **İsteğe Bağlı Tarayıcı Belleği:** *Bu tarayıcıda hatırla* seçeneği varsayılan olarak kapalıdır. İşaretlendiğinde anahtar yalnızca kullanıcının kendi tarayıcısındaki `localStorage` içinde saklanır ve tek tıkla silinebilir.
- **Sızıntı Sanitizasyonu:** Tüm hata ve uyarı mesajları `sanitize_error_text` filtresinden geçirilerek olası `AIza...`, `sk-...`, `Bearer ...` ve `api_key=...` ifadeleri `***` ile maskelenir.
- **Halüsinasyon Engelleme:** Yapay zekâ modelinin döndürdüğü tüm yollar yerel tarama izin listesiyle (`path_allowlist`) eşleştirilir; uydurulmuş veya tarama dışı yollar otomatik elenir.

### 3. Sıfır Arka Plan İzi (Zero-Background Footprint)
- Arka planda 7/24 çalışan servis, daemon veya zamanlanmış görev kurulmaz.
- Web arayüzü `127.0.0.1` üzerinde işletim sisteminin atadığı rastgele boş bir portta başlar.
- Tarayıcı sekmesi kapatıldığında (`pagehide`/`beforeunload` sinyali veya Web Worker `POST /api/heartbeat` akışının `3.0` saniye kesilmesiyle) Python süreci `os._exit(0)` ile kendini otomatik olarak sonlandırır.

---

## Desteklenen Sağlayıcılar ve Yerel Mod

| Sağlayıcı ID | Sağlayıcı / Platform | Varsayılan Model | Yapılandırılmış Çıktı | API Anahtarı |
|---|---|---|---|---|
| `gemini` | **Google Gemini** (`google-genai`) | `gemini-4-hydrogen` | Interactions API `response_format` | `GEMINI_API_KEY` |
| `openai` | **OpenAI (GPT)** | `gpt-4.1-mini` | `json_schema` / `json_object` | `OPENAI_API_KEY` |
| `anthropic` | **Anthropic (Claude)** | `claude-sonnet-4-5` | Zorunlu `tool_use` şeması | `ANTHROPIC_API_KEY` |
| `custom` | **Abacus.AI, OpenRouter, Ollama, LM Studio** | `route-llm` | OpenAI uyumlu `chat/completions` | Remote için gerekli, `localhost` için opsiyonel |
| `local` | **Yalnızca Yerel Sezgisel Tarama** | `heuristic-local` | Yerel kural motoru | **Gerekmez (Ücretsiz / Çevrimdışı)** |

- **Kota ve Erişim Dayanıklılığı:** `429` (hız/kota sınırı), `503` (servis yoğunluğu) veya `25 sn` zaman aşımı durumlarında Gemini zincirinde otomatik yedek modele geçilir; tüm modeller yanıtsız kalırsa arayüz kullanıcıyı bilgilendirerek güvenli yerel sezgisel rapora (`heuristic fallback`) düşer.
- **Akıllı Gruplama:** Aynı klasördeki benzer uzantılı dosyalar (ör. yüzlerce `.tmp` veya `.dmp` dosyası) API'ye tek grup özeti olarak gönderilir ve gelen öneri orijinal dosya yollarına geri açılır.

---

## Kurulum (Windows / macOS / Linux)

1. **Depoyu klonlayın:**
   ```bash
   git clone <repo-url>
   cd ai_destekli_depolama
   ```

2. **Sanal ortam oluşturun ve etkinleştirin:**
   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

3. **Bağımlılıkları yükleyin:**
   ```bash
   pip install -r requirements.txt
   ```

4. *(İsteğe bağlı — CLI veya varsayılan anahtar için)* Ortam değişkeni dosyası hazırlayın:
   - `.env.example` dosyasını `.env` olarak kopyalayıp kullanmak istediğiniz sağlayıcının anahtarını ekleyin (`.gitignore` tarafından korunur).
   - **Not:** Web arayüzünü kullanırken `.env` oluşturmanız zorunlu değildir; anahtarınızı doğrudan arayüzün **AI Sağlayıcı ve BYOK Ayarları** paneline girebilir veya anahtar girmeden yerel modda tarama yapabilirsiniz.

---

## Kullanım

### Web Arayüzü (Önerilen)

```bash
python main.py --ui
# veya doğrudan:
python web_ui.py
```

- **Windows Tek Tıkla Başlatıcı (Terminalsiz):** `baslat_web_ui.vbs` dosyasına sağ tıklayıp **Gönder → Masaüstü (kısayol oluştur)** seçeneğini kullanarak siyah konsol penceresi görmeden doğrudan web arayüzünü açabilirsiniz.

### CLI Modu (On-Demand)

```bash
# API anahtarı olmadan yalnızca yerel tarama
python main.py --scan-only

# Google Gemini ile analiz ve JSON raporu kaydetme
python main.py --provider gemini --model gemini-4-hydrogen --output rapor.json

# OpenAI veya Anthropic ile analiz
python main.py --provider openai --model gpt-4.1-mini
python main.py --provider anthropic --model claude-sonnet-4-5

# Abacus.AI RouteLLM veya lokal Ollama ile analiz
python main.py --provider custom --base-url https://routellm.abacus.ai/v1 --model route-llm
python main.py --provider custom --base-url http://localhost:11434/v1 --model llama3.2

# Rapor sonrası tek tek kullanıcı onaylı etkileşimli CLI silme
python main.py --interactive-delete
```

---

## Proje Yapısı

```text
ai_destekli_depolama/
├── main.py             # On-demand CLI giriş noktası (--ui, --provider, --model, --base-url)
├── web_ui.py           # 127.0.0.1 FastAPI sunucusu, BYOK bellek içi aktarımı ve otomatik kapanma bekçisi
├── ui/
│   └── index.html      # Tailwind CSS Dark Mode dashboard, BYOK çekmecesi ve güvenli onay modalları
├── scanner.py          # Windows / macOS / Linux dinamik salt-okunur tarama motoru
├── ai_analyzer.py      # Çoklu sağlayıcı adaptörleri, gruplama, fallback ve anahtar sanitizasyonu
├── baslat_web_ui.vbs   # Siyah terminal penceresi göstermeyen tek tıkla Windows başlatıcısı
├── docs/
│   └── .gitkeep        # Ekran görüntüsü (docs/screenshot.png) yerleşim klasörü
├── requirements.txt    # Python bağımlılıkları
├── .env.example        # Örnek ortam değişkeni şablonu (gerçek anahtar içermez)
├── .gitignore          # .env, .venv/, __pycache__/, rapor.json, log ve IDE dışlamaları
├── CHANGELOG.md        # Sürüm notları (v1.0.0) ve gelecek yol haritası (v2.0.0)
└── README.md           # Proje dokümantasyonu
```

Sürüm geçmişi ve gelecek planları için [CHANGELOG.md](CHANGELOG.md) dosyasına göz atabilirsiniz.
