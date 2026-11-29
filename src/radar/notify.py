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


def send(c: dict, webhook_url: str | None = None, client: httpx.Client | None = None) -> None:
    text = format_alert(c)
    print(text, end="\n\n")
    topic = os.environ.get("RADAR_SNS_TOPIC_ARN")
    if topic:
        import boto3

        boto3.client("sns").publish(
            TopicArn=topic,
            Subject=f"vuln-domain-radar: {c['domain']}"[:100],
            Message=text,
        )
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
