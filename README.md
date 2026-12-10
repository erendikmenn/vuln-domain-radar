# vuln-domain-radar

Erken uyarı aracı: büyük, "markalı" güvenlik açıkları (ör. `xyz2shell`, `xbleed`) duyurulmadan
genellikle 2-3 hafta önce açıklama sitesi için domain alınır ve HTTPS sertifikası çıkarılır.
Bu araç Certificate Transparency loglarını ve yeni kayıtlı domain listelerini izleyip bu adayları
yakalar, bir dil modeliyle sınıflandırır, şüphelileri izleme listesine alıp "site uyanıyor" anlarını bildirir ve
açık yayınlandığında gerçek CVE/CVSS ile eşleştirir.

> Not: Bu bir tahmin aracıdır. Domain kaydı anında CVSS yoktur; skor, ismin ve sayfanın
> görünümünden yapılan bir tahmindir. Mevcut zafiyet takibinin yerine değil, yanına konur.

## Akış

```
CT logları ─┐
            ├─► anahtar kelime filtresi ─► DNS + ön sayfa ─► sınıflandırıcı  ─► uyarı (stdout / Slack)
NRD listesi ┘        (filters.py)            (enrich.py)      (classify.py)       (notify.py)
                                                                    │
                                     SQLite (store.py) ◄────────────┘
                                            │
                                            └─► NVD eşleştirme (cve.py): gerçek CVSS + kaç gün önce yakalandı
```

| Modül | Ne yapar |
|---|---|
| `sources/ct.py` | Google log listesindeki klasik RFC 6962 CT loglarının başını okur, sertifikalardaki domain'leri çıkarır |
| `sources/tiled_ct.py` | Yeni tip "tiled" CT logları (C2SP static-ct-api). Varsayılan: Let's Encrypt, hafif "names tile" dosyalarıyla saatte ~2 milyon kayıt |
| `ct_vocab.py` | CT'den gelen isimler için bilinen ürün/teknoloji listesi (gürültüyü eler) |
| `sources/smet.py` | smet.cz ücretsiz yeni domain listesi (gün içinde birkaç kez güncellenir, ~1.500 uzantı) |
| `sources/nrd.py` | WhoisDS ücretsiz günlük yeni domain listesi (smet.cz'de olmayan .cn, .de, .ru gibi uzantıları tamamlar) |
| `filters.py` | `x2shell`, `log4shell`, `xbleed`, `cve-YYYY-N` gibi kalıplar + zayıf kelimeler; hızlı ön eleme (`PREFILTER`) ve CT için sıkı kapı (`is_candidate_ct`) |
| `enrich.py` | Pasif kontrol: DNS çözümü ve ön sayfanın başlığı/metni (tarama yok) |
| `classify.py` | Bedrock veya OpenRouter üzerinden olasılık, ürün, açık türü ve tahmini ciddiyeti JSON olarak döndürür |
| `cve.py` | NVD API ile eşleştirme, CVSS ve öncü süre (lead time) |
| `store.py` | SQLite: adaylar, kararlar, CT okuma konumu, izleme listesi olayları |

## İzleme listesi ("site uyanıyor")

Skoru 0.5 ve üzeri, "eski" ya da "alakasız" olmayan ve son 60 günde görülen adaylar izlenir.
Her biri için en fazla bir kez şu olaylar bildirilir:

| Olay | Ne zaman |
|---|---|
| `first_cert` | Domain veya bir alt domain'i için ilk TLS sertifikası CT'de görüldü (saatlik) |
| `site_live` | Boş/park edilmiş sayfa gerçek içerik sunmaya başladı (günlük kontrol) |
| `cve_on_page` | Sayfada bir CVE numarası belirdi (günlük kontrol) |

Sayfa değiştiğinde sınıflandırıcı adayı yeniden değerlendirir. Aday artık alakasız görünüyorsa olay bildirilmez.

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

# Tiled CT loglarını oku (varsayılan Let's Encrypt, en fazla 240 sn)
uv run radar -v ingest-tiled

# İzleme listesindeki siteleri yeniden kontrol et
uv run radar -v watch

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
| `OPENROUTER_API_KEY` | OpenRouter anahtarı |
| `AWS_REGION` | Bedrock bölgesi (varsayılan `us-east-1`). AWS kimlik bilgileri standart zincirden okunur |
| `RADAR_MODEL` | Seçilen sağlayıcıdaki model kimliği. Sağlayıcıya göre varsayılanlar [classify.py](src/radar/classify.py) içinde `DEFAULT_MODELS` altında tanımlıdır. |
| `SLACK_WEBHOOK_URL` | Ayarlıysa uyarılar Slack'e de gider |
| `NVD_API_KEY` | NVD API anahtarı (opsiyonel, rate limit'i yükseltir) |
| `RADAR_TILED_OPERATORS` | Okunacak tiled log operatörleri, virgülle (varsayılan `Let's Encrypt`; `Geomys` için iletişim adresi gerekir) |
| `RADAR_TILED_BUDGET` | Tiled logların çalıştırma başına toplam süresi, saniye (varsayılan 240) |
| `RADAR_CONTACT_EMAIL` | User-Agent'a eklenen iletişim adresi (opsiyonel) |

Bedrock'ta model isteği reddederse (`stop_reason: refusal`) istemci yedek modeli dener.
O da (ya da OpenRouter'da ilk model) reddederse aday "refused" olarak kaydedilir ve pipeline durmaz.

## Bilinen sınırlar / yapılacaklar

- Tiled loglardan varsayılan olarak sadece Let's Encrypt okunuyor. Google, IPng ve TrustAsia sadece
  büyük "data tile" sunuyor (saatte GB'larca); `RADAR_TILED_OPERATORS` ile açılabilir ama ayrı bir
  Lambda'ya bölünmesi gerekir. Geomys için `RADAR_CONTACT_EMAIL` gerekir.
- CT'den gelen `x-bleed/x-break...` isimleri sadece bilinen bir ürün adıyla başlıyorsa aday olur;
  yeni ve "yaratıcı" bir ürün adı CT'de kaçabilir, ertesi gün yeni domain listesinden gelir.
- Busy klasik loglar saatte ~900 bin kayıt büyüyor; okuyucu geride kalınca başa atlar (arayı okumaz).
- Ücretsiz yeni domain listeleri ülke uzantılarında (.io, .sh, .de) zayıf. ICANN CZDS veya ücretli bir besleme eklenebilir.
- Domain almadan GitHub Pages vb. kullanan duyurular sadece CT üzerinden (alt domain olarak) yakalanır.

## AWS'de çalıştırma

`deploy/template.yaml` tek bir CloudFormation stack'i kurar:

- **Lambda** (`vuln-domain-radar`, Python 3.12, arm64): her saat başı +5 dk çalışır. Her saat CT
  loglarını (klasik + tiled) okur, adayları zenginleştirir, sınıflandırır, uyarı yollar. Günde bir kez
  (`DailyHourUtc`, varsayılan 06 UTC) yeni domain listelerini okur, izleme listesini kontrol eder ve
  NVD eşleştirmesi yapar. Süre dolmaya 75 sn kala kalan adımlar atlanır ki durum S3'e kaydedilsin.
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
- Sertifika verisi herkese açık Certificate Transparency loglarından (Let's Encrypt, Cloudflare,
  DigiCert, Sectigo, TrustAsia) okunur. CVE ve CVSS bilgisi [NVD](https://nvd.nist.gov/) API'sinden gelir;
  bu ürün NVD API'sini kullanır ancak NVD tarafından onaylanmış veya sertifikalandırılmış değildir.

Bu kaynaklardan gelen her uyarı, ilgili kaynağın atfını mesajın sonunda taşır.

## Katkılar

Codex bu sürümde README ve komut satırı yardımını gözden geçirerek sınıflandırıcının hem Bedrock hem de OpenRouter ile kullanılabildiğini belgeledi.
