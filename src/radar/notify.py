"""Alert delivery: stdout always, Slack incoming webhook when configured."""

from __future__ import annotations

import os

import httpx


ATTRIBUTION = {
    "smet": "Domain verisi: smet.cz (CC BY 4.0) https://smet.cz/nrd/",
    "nrd": "Domain verisi: WhoisDS.com https://www.whoisds.com/newly-registered-domains",
}


def format_alert(c: dict) -> str:
    verdict = c.get("verdict") or {}
    lines = [
        f"*Olası açık duyurusu:* `{c['domain']}` (skor {c.get('llm_score') or c['prefilter']:.2f})",
        f"Kaynak: {c['source']} · ilk görülme: {c['first_seen'][:10]}",
    ]
    if c.get("first_cert_at"):
        lines.append(f"İlk TLS sertifikası: {c['first_cert_at'][:16].replace('T', ' ')} UTC")
    product = verdict.get("product") or c.get("product_hint")
    if product:
        lines.append(f"Olası ürün: {product}")
    if verdict.get("vuln_class"):
        lines.append(f"Olası tür: {verdict['vuln_class']}")
    if verdict.get("severity_guess"):
        lines.append(f"Tahmini ciddiyet: {verdict['severity_guess']}")
    stage = {"upcoming": "henüz duyurulmamış", "recent": "yeni duyurulmuş"}.get(
        verdict.get("disclosure_stage", "")
    )
    if stage:
        lines.append(f"Aşama: {stage}")
    if verdict.get("rationale"):
        lines.append(f"Gerekçe: {verdict['rationale']}")
    if c.get("cve_id"):
        lines.append(f"CVE: {c['cve_id']} (CVSS {c.get('cvss') or 'henüz yok'})")
    if c["source"] in ATTRIBUTION:
        lines.append(ATTRIBUTION[c["source"]])
    return "\n".join(lines)


def format_watch_alert(e: dict) -> str:
    """Text for a watch event: a flagged site woke up."""
    d = e["detail"]
    domain = f"`{e['domain']}`"
    if e["kind"] == "first_cert":
        head = (
            f"*Site uyanıyor:* {domain} için radarın gördüğü ilk TLS sertifikası "
            f"(`{d.get('name')}`, {d.get('log') or 'CT'}, {(d.get('seen_at') or '')[:16]} UTC)"
        )
    elif e["kind"] == "site_live":
        head = f"*Site uyanıyor:* {domain} artık içerik sunuyor (önce: {d.get('before', 'boş')})"
        if d.get("title"):
            head += f". Başlık: «{d['title']}»"
    elif e["kind"] == "cve_on_page":
        head = f"*CVE göründü:* {domain} sayfasında {', '.join(d.get('cve_ids', []))}"
    else:
        head = f"*İzleme olayı ({e['kind']}):* {domain}"
    lines = [head]
    score = f"skor {e['llm_score']:.2f}" if e.get("llm_score") is not None else ""
    if d.get("score_before") is not None and e.get("llm_score") is not None:
        score = f"skor {d['score_before']:.2f} → {e['llm_score']:.2f}"
    lines.append(f"İlk görülme: {e['first_seen'][:10]} ({e['source']}) · {score}".rstrip(" ·"))
    product = (e.get("verdict") or {}).get("product")
    if product:
        lines.append(f"Olası ürün: {product}")
    if e["source"] in ATTRIBUTION:
        lines.append(ATTRIBUTION[e["source"]])
    return "\n".join(lines)


def send(c: dict, webhook_url: str | None = None, client: httpx.Client | None = None) -> None:
    send_text(format_alert(c), f"vuln-domain-radar: {c['domain']}", webhook_url, client)


def send_text(
    text: str, subject: str, webhook_url: str | None = None, client: httpx.Client | None = None
) -> None:
    """Deliver one alert text: stdout always, SNS and Slack when configured."""
    print(text, end="\n\n")
    topic = os.environ.get("RADAR_SNS_TOPIC_ARN")
    if topic:
        import boto3

        boto3.client("sns").publish(TopicArn=topic, Subject=subject[:100], Message=text)
    webhook_url = webhook_url or os.environ.get("SLACK_WEBHOOK_URL")
    if not webhook_url:
        return
    own = client is None
    client = client or httpx.Client(timeout=10.0)
    try:
        client.post(webhook_url, json={"text": text}).raise_for_status()
    finally:
        if own:
            client.close()
