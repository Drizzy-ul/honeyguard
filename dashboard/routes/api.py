import asyncio
import csv
import io
import ipaddress
import threading
from typing import Optional, Literal
from fastapi import APIRouter, Query, Response, HTTPException
from pydantic import BaseModel, field_validator

from core.alerting import alert_dispatcher
from core.config import settings
from core.database import db

router = APIRouter(prefix="/api")

DISCORD_PREFIXES = (
    "https://discord.com/api/webhooks/",
    "https://discordapp.com/api/webhooks/",
    "https://canary.discord.com/api/webhooks/",
    "https://ptb.discord.com/api/webhooks/",
)
SLACK_PREFIXES = ("https://hooks.slack.com/services/",)

ValidScenario = Literal[
    "ssh_brute", "sqli", "traversal", "env_leak", "log4shell", "ssh_dropper", "http_probes", "all"
]


def _sanitize_csv_cell(value) -> str:
    """Prevent CSV Formula Injection when exported IoCs are opened in spreadsheet tools."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _escape_snort_content(raw: str, max_len: int = 48) -> str:
    """Escape Snort/Suricata content metacharacters using bytecode hex notation."""
    trimmed = raw[:max_len]
    out = []
    for ch in trimmed:
        code = ord(ch)
        if ch in ('"', ";", "\\", "|") or code < 32 or code > 126:
            out.append(f"|{code:02x}|")
        else:
            out.append(ch)
    return "".join(out)


class WebhookUpdateRequest(BaseModel):
    discord_webhook_url: Optional[str] = None
    slack_webhook_url: Optional[str] = None
    send_test: bool = True

    @field_validator("discord_webhook_url")
    @classmethod
    def validate_discord_url(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if cleaned and not cleaned.startswith(DISCORD_PREFIXES):
            raise ValueError("Discord webhook URL must start with https://discord.com/api/webhooks/")
        return cleaned

    @field_validator("slack_webhook_url")
    @classmethod
    def validate_slack_url(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if cleaned and not cleaned.startswith(SLACK_PREFIXES):
            raise ValueError("Slack webhook URL must start with https://hooks.slack.com/services/")
        return cleaned


class SimulationRequest(BaseModel):
    scenario: ValidScenario
    attacker_ip: Optional[str] = None

    @field_validator("attacker_ip")
    @classmethod
    def validate_attacker_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not v.strip():
            return None
        cleaned = v.strip()
        ipaddress.ip_address(cleaned)
        return cleaned


@router.get("/stats")
async def get_dashboard_stats():
    """Returns aggregated attack metrics, breakdown by service, severity, top countries, etc."""
    stats = await db.get_stats()
    stats["services_status"] = {
        "ssh_port": settings.HONEYPOT_SSH_PORT,
        "http_port": settings.HONEYPOT_HTTP_PORT,
        "dashboard_port": settings.DASHBOARD_PORT,
        "ssh_banner": settings.SSH_BANNER,
        "http_banner": settings.HTTP_SERVER_BANNER,
    }
    return stats


@router.get("/events")
async def get_attack_events(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    service: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
):
    """Returns filtered, paginated attack events."""
    events, total = await asyncio.gather(
        db.get_recent_events(limit=limit, offset=offset, service=service, severity=severity, search=search),
        db.count_events(service=service, severity=severity, search=search),
    )
    return {"events": events, "count": len(events), "total": total, "limit": limit, "offset": offset}


@router.get("/iocs")
async def get_ioc_list():
    """Returns all gathered Indicators of Compromise."""
    iocs = await db.get_all_iocs()
    return {"iocs": iocs, "total": len(iocs)}


@router.get("/iocs/export")
async def export_iocs(format: str = Query("json", pattern="^(json|csv|snort)$")):
    """Export Indicators of Compromise in JSON, CSV, or Snort/Suricata signature rule formats."""
    iocs = await db.get_all_iocs()

    if format == "json":
        return iocs

    elif format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "IoC_Type", "IoC_Value", "Threat_Level", "Hit_Count", "First_Seen", "Last_Seen", "Notes"])
        for item in iocs:
            writer.writerow([
                item["id"],
                _sanitize_csv_cell(item["ioc_type"]),
                _sanitize_csv_cell(item["ioc_value"]),
                _sanitize_csv_cell(item["threat_level"]),
                item["hit_count"],
                _sanitize_csv_cell(item["first_seen"]),
                _sanitize_csv_cell(item["last_seen"]),
                _sanitize_csv_cell(item["notes"]),
            ])
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=honeyguard_iocs.csv"},
        )

    elif format == "snort":
        rules = []
        rule_sid = 1000001
        for item in iocs:
            if item["ioc_type"] == "IP_ADDRESS":
                try:
                    ip_obj = ipaddress.ip_address(item["ioc_value"])
                    if ip_obj.is_loopback or ip_obj.is_unspecified:
                        continue
                except ValueError:
                    continue
                sev = item["threat_level"] if item["threat_level"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else "MEDIUM"
                rules.append(
                    f'alert ip {ip_obj} any -> $HOME_NET any '
                    f'(msg:"[HoneyGuard] Known Malicious Attacker IP detected ({sev})"; '
                    f'classtype:trojan-activity; sid:{rule_sid}; rev:1;)'
                )
                rule_sid += 1
            elif item["ioc_type"] == "PAYLOAD_SIGNATURE" and len(item["ioc_value"]) > 5:
                safe_content = _escape_snort_content(item["ioc_value"])
                if not safe_content:
                    continue
                rules.append(
                    f'alert tcp $EXTERNAL_NET any -> $HOME_NET [80,{settings.HONEYPOT_HTTP_PORT}] '
                    f'(msg:"[HoneyGuard] Decoy Exploit Payload Signature detected"; '
                    f'content:"{safe_content}"; nocase; classtype:web-application-attack; sid:{rule_sid}; rev:1;)'
                )
                rule_sid += 1

        content = "\n".join(rules) if rules else "# No non-loopback IP or payload signature rules currently generated."
        return Response(
            content=content,
            media_type="text/plain",
            headers={"Content-Disposition": "attachment; filename=honeyguard_suricata_rules.rules"},
        )


@router.get("/settings/webhooks")
async def get_webhooks():
    return {
        "discord_configured": bool(settings.DISCORD_WEBHOOK_URL),
        "slack_configured": bool(settings.SLACK_WEBHOOK_URL),
        "discord_webhook_url": settings.DISCORD_WEBHOOK_URL,
        "slack_webhook_url": settings.SLACK_WEBHOOK_URL,
    }


@router.post("/settings/webhooks")
async def update_webhooks(req: WebhookUpdateRequest):
    if req.discord_webhook_url is not None:
        settings.DISCORD_WEBHOOK_URL = req.discord_webhook_url
    if req.slack_webhook_url is not None:
        settings.SLACK_WEBHOOK_URL = req.slack_webhook_url

    test_results = {}
    if req.send_test and (settings.DISCORD_WEBHOOK_URL or settings.SLACK_WEBHOOK_URL):
        test_results = await asyncio.to_thread(alert_dispatcher.send_test_webhooks)

    summary = "Webhook settings saved."
    if test_results:
        parts = [f"{k}: {v}" for k, v in test_results.items()]
        summary += f" Test dispatch ({', '.join(parts)})."

    return {"status": "success", "message": summary, "test_results": test_results}


def _run_async_simulation(scenario: str, custom_ip: Optional[str] = None):
    """Executes a simulation payload in a background thread."""
    from simulator.attack_simulator import run_single_simulation
    run_single_simulation(scenario, custom_ip)


@router.post("/simulate")
async def trigger_simulation(req: SimulationRequest):
    """Triggers an attack simulation payload against the honeypot for testing."""
    thread = threading.Thread(
        target=_run_async_simulation,
        args=(req.scenario, req.attacker_ip),
        daemon=True,
        name=f"Sim-{req.scenario}",
    )
    thread.start()
    return {
        "status": "success",
        "message": f"Simulation '{req.scenario}' launched against honeypot!",
        "scenario": req.scenario,
    }
