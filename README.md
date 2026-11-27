# vuln-domain-radar

Erken uyarı aracı: büyük, "markalı" güvenlik açıkları (ör. `xyz2shell`, `xbleed`) duyurulmadan
genellikle 2-3 hafta önce açıklama sitesi için domain alınır ve HTTPS sertifikası çıkarılır.
Bu araç yeni kayıtlı domain'leri ve Certificate Transparency loglarını izleyip bu adayları yakalar.

## Akış

```
kaynaklar (CT logları, yeni domain listesi)
   → kaba anahtar kelime filtresi
   → zenginleştirme (DNS, HTTP başlığı)
   → Claude (Bedrock) sınıflandırması
   → kayıt (SQLite) + uyarı (stdout / Slack)
   → CVE eşleştirme (CVE.org / NVD) ile gerçek CVSS ve öncü süre ölçümü
```

## Kurulum

```bash
uv sync
uv run pytest
```
