# vuln-domain-radar

Erken uyarı aracı: büyük, "markalı" güvenlik açıkları (ör. `xyz2shell`, `xbleed`) duyurulmadan
genellikle 2-3 hafta önce açıklama sitesi için domain alınır ve HTTPS sertifikası çıkarılır.
Bu araç Certificate Transparency loglarını ve yeni kayıtlı domain listelerini izleyip bu adayları
yakalar, Claude ile ayıklar ve açık yayınlandığında gerçek CVE/CVSS ile eşleştirir.

> Not: Bu bir tahmin aracıdır. Domain kaydı anında CVSS yoktur; skor, ismin ve sayfanın
> görünümünden yapılan bir tahmindir. Mevcut zafiyet takibinin yerine değil, yanına konur.

## Akış

```
CT logları ─┐
            ├─► anahtar kelime filtresi ─► DNS + ön sayfa ─► Claude (Bedrock) ─► uyarı (stdout / Slack)
NRD listesi ┘        (filters.py)            (enrich.py)      (classify.py)       (notify.py)
                                                                    │
                                     SQLite (store.py) ◄────────────┘
                                            │
                                            └─► NVD eşleştirme (cve.py): gerçek CVSS + kaç gün önce yakalandı
```

| Modül | Ne yapar |
|---|---|
| `sources/ct.py` | Google log listesindeki RFC 6962 CT loglarının başını okur, sertifikalardaki domain'leri çıkarır |
| `sources/smet.py` | smet.cz ücretsiz yeni domain listesi (gün içinde birkaç kez güncellenir, ~1.500 uzantı) |
| `sources/nrd.py` | WhoisDS ücretsiz günlük yeni domain listesi (smet.cz'de olmayan .cn, .de, .ru gibi uzantıları tamamlar) |
| `filters.py` | `x2shell`, `xbleed`, `cve-YYYY-N` gibi kalıplar + zayıf kelimeler; yaygın masum kelimeleri eler |
| `enrich.py` | Pasif kontrol: DNS çözümü ve ön sayfanın başlığı/metni (tarama yok) |
| `classify.py` | Claude Opus 5.5 (Bedrock), JSON şemalı karar: olasılık, ürün, açık türü, tahmini ciddiyet |
| `cve.py` | NVD API ile eşleştirme, CVSS ve öncü süre (lead time) |
| `store.py` | SQLite: adaylar, kararlar, CT okuma konumu |

## Kurulum

```bash
uv sync
uv run pytest
```

## Kullanım

```bash
# Tek bir ismi filtreyle puanla
uv run radar check react2shell.com

# CT loglarından yeni girdileri oku (her logdan en fazla 5000 girdi)
uv run radar -v ingest-ct --max-logs 10

# Dünkü yeni domain listesini oku
uv run radar ingest-nrd

# Adımlar tek tek
uv run radar enrich
uv run radar classify
uv run radar alert --min-score 0.7
uv run radar correlate

# Hepsi birden (cron için)
uv run radar run --nrd

# Sonuçlar
uv run radar list --min-score 0.5
```

### Ortam değişkenleri

| Değişken | Açıklama |
|---|---|
| `RADAR_BACKEND` | `openrouter` veya `bedrock`. Boşsa `OPENROUTER_API_KEY` varsa OpenRouter, yoksa Bedrock |
| `OPENROUTER_API_KEY` | OpenRouter anahtarı (Anthropic uyumlu Messages endpoint'i kullanılır) |
| `AWS_REGION` | Bedrock bölgesi (varsayılan `us-east-1`). AWS kimlik bilgileri standart zincirden okunur |
| `RADAR_MODEL` | Model ID'si (varsayılan Bedrock'ta `anthropic.claude-opus-5-5`, OpenRouter'da `anthropic/claude-opus-5.5`) |
| `SLACK_WEBHOOK_URL` | Ayarlıysa uyarılar Slack'e de gider |
| `NVD_API_KEY` | NVD API anahtarı (opsiyonel, rate limit'i yükseltir) |

Bedrock'ta Claude reddederse (`stop_reason: refusal`) istek istemci tarafında Opus 4.8'e düşer;
o da (ya da OpenRouter'da ilk model) reddederse aday "refused" olarak kaydedilir ve pipeline durmaz.

## Bilinen sınırlar / yapılacaklar

- Sadece klasik RFC 6962 loglar okunuyor; yeni "static CT API" (tiled) logları için ayrı okuyucu gerek.
- Ücretsiz yeni domain listeleri ülke uzantılarında (.io, .sh, .de) zayıf. ICANN CZDS veya ücretli bir besleme eklenebilir.
- Domain almadan GitHub Pages vb. kullanan duyurular sadece CT üzerinden (alt domain olarak) yakalanır.
- AWS'e taşıma: Fargate (CT dinleyici) + Lambda + DynamoDB + EventBridge.

## AWS'de çalıştırma

`deploy/template.yaml` tek bir CloudFormation stack'i kurar:

- **Lambda** (`vuln-domain-radar`, Python 3.12, arm64): her saat başı +5 dk çalışır. Her saat CT
  loglarını okur, adayları zenginleştirir, sınıflandırır, uyarı yollar. Günde bir kez
  (`DailyHourUtc`, varsayılan 06 UTC) yeni domain listelerini de okur ve NVD eşleştirmesi yapar.
- **S3 bucket**: SQLite durum dosyası (`state/radar.db`), sürümlü ve şifreli.
- **SNS topic**: uyarılar; `AlertEmail` verilirse e-posta aboneliği.
- **EventBridge Scheduler**: tek saatlik tetikleyici, yeniden deneme kapalı (çalışmalar üst üste binmez).

OpenRouter anahtarı SSM Parameter Store'da SecureString olarak durur:

```bash
aws ssm put-parameter --name /vuln-domain-radar/openrouter-api-key --type SecureString --value "$OPENROUTER_API_KEY"
```

Kurulum ve elle bir çalıştırma:

```bash
AWS_PROFILE=<profil> deploy/deploy.sh AlertEmail=ekip@ornek.com
aws lambda invoke --function-name vuln-domain-radar --payload '{"steps":["nrd","enrich","classify","alert"]}' \
  --cli-binary-format raw-in-base64-out out.json
```

## Veri kaynakları ve atıf

Yeni kayıtlı domain verisi şu kaynaklardan gelir:

- [smet.cz](https://smet.cz/nrd/), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) lisansıyla.
- [WhoisDS.com](https://www.whoisds.com/newly-registered-domains) ücretsiz günlük listesi.
- Sertifika verisi herkese açık Certificate Transparency loglarından (Google, Cloudflare, DigiCert,
  Sectigo, TrustAsia) okunur. CVE ve CVSS bilgisi [NVD](https://nvd.nist.gov/) API'sinden gelir;
  bu ürün NVD API'sini kullanır ancak NVD tarafından onaylanmış veya sertifikalandırılmış değildir.

Bu kaynaklardan gelen her uyarı, ilgili kaynağın atfını mesajın sonunda taşır.
