import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Dict, Any, List, Callable
import requests

from core.config import settings
from core.logger import logger

# Thread-safe alert cooldown tracker: {ip_or_key: last_alert_time}
_ALERT_COOLDOWN: Dict[str, float] = {}
_COOLDOWN_LOCK = threading.Lock()
_MAX_COOLDOWN_KEYS = 4096

# Bounded background thread pool so outgoing webhook calls never stall honeypot sockets
_WEBHOOK_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="WebhookWorker")

# Listeners for real-time WebSocket broadcasting
_WS_LISTENERS: List[Callable[[Dict[str, Any]], Any]] = []
_WS_LOCK = threading.Lock()


def register_ws_listener(listener: Callable[[Dict[str, Any]], Any]):
    with _WS_LOCK:
        if listener not in _WS_LISTENERS:
            _WS_LISTENERS.append(listener)


def unregister_ws_listener(listener: Callable[[Dict[str, Any]], Any]):
    with _WS_LOCK:
        if listener in _WS_LISTENERS:
            _WS_LISTENERS.remove(listener)


def broadcast_to_dashboards(event: Dict[str, Any]):
    """Send event to all active dashboard WebSocket clients."""
    with _WS_LOCK:
        listeners = list(_WS_LISTENERS)
    for listener in listeners:
        try:
            listener(event)
        except Exception as e:
            logger.debug(f"Failed to push to WS listener: {e}")


class AlertDispatcher:
    """Dispatches real-time alerts to Discord and Slack asynchronously with rate limiting."""

    SEVERITY_COLORS = {
        "CRITICAL": 0xFF0033,  # Crimson Red
        "HIGH": 0xFF6600,      # Neon Orange
        "MEDIUM": 0xFFCC00,    # Amber Yellow
        "LOW": 0x0099FF,       # Electric Blue
    }

    @classmethod
    def should_alert(cls, key: str, cooldown_seconds: int = None) -> bool:
        if cooldown_seconds is None:
            cooldown_seconds = settings.ALERT_COOLDOWN_SECONDS
        now = time.time()
        with _COOLDOWN_LOCK:
            # Periodically prune expired keys so memory stays bounded
            if len(_ALERT_COOLDOWN) > _MAX_COOLDOWN_KEYS:
                expired = [k for k, ts in _ALERT_COOLDOWN.items() if (now - ts) >= cooldown_seconds]
                for k in expired:
                    del _ALERT_COOLDOWN[k]
                if len(_ALERT_COOLDOWN) > _MAX_COOLDOWN_KEYS:
                    _ALERT_COOLDOWN.clear()

            last_time = _ALERT_COOLDOWN.get(key, 0.0)
            if (now - last_time) >= cooldown_seconds:
                _ALERT_COOLDOWN[key] = now
                return True
            return False

    @classmethod
    def _post_discord(cls, url: str, payload: Dict[str, Any]):
        try:
            resp = requests.post(url, json=payload, timeout=4)
            if resp.status_code >= 400:
                logger.warning(f"Discord webhook returned HTTP {resp.status_code}")
        except Exception as e:
            logger.error(f"Failed to dispatch Discord webhook: {e}")

    @classmethod
    def _post_slack(cls, url: str, payload: Dict[str, Any]):
        try:
            resp = requests.post(url, json=payload, timeout=4)
            if resp.status_code >= 400:
                logger.warning(f"Slack webhook returned HTTP {resp.status_code}")
        except Exception as e:
            logger.error(f"Failed to dispatch Slack webhook: {e}")

    @classmethod
    def send_discord_alert(cls, event: Dict[str, Any]):
        url = (settings.DISCORD_WEBHOOK_URL or "").strip()
        if not url:
            return

        ip = event.get("src_ip", "Unknown")
        key = f"discord_{ip}_{event.get('service')}"
        if not cls.should_alert(key):
            return

        severity = event.get("severity", "LOW")
        color = cls.SEVERITY_COLORS.get(severity, 0x0099FF)
        service = event.get("service", "Generic")
        country = event.get("country", "Unknown")
        city = event.get("city", "Unknown")
        org = event.get("org", "Unknown")
        mitre = event.get("mitre_technique", "N/A")
        tags = ", ".join(event.get("ioc_tags", [])) or "None"

        details = []
        if event.get("username"):
            details.append(f"**Username:** `{event['username']}`")
        if event.get("password"):
            details.append(f"**Password:** `{event['password']}`")
        if event.get("http_method") and event.get("http_path"):
            details.append(f"**HTTP:** `{event['http_method']} {event['http_path']}`")
        if event.get("payload"):
            payload_sample = event["payload"][:250] + "..." if len(event["payload"]) > 250 else event["payload"]
            details.append(f"**Payload/Cmd:** ```{payload_sample}```")

        embed = {
            "title": f"🚨 HoneyGuard Alert: {severity} Threat on {service} Decoy",
            "color": color,
            "fields": [
                {"name": "Attacker IP", "value": f"`{ip}` ({country} - {city})", "inline": True},
                {"name": "ISP / ASN", "value": org, "inline": True},
                {"name": "Risk Score", "value": f"**{event.get('risk_score', 0)}/100**", "inline": True},
                {"name": "MITRE ATT&CK", "value": mitre, "inline": True},
                {"name": "IoC Tags", "value": f"`{tags}`", "inline": False},
            ],
            "footer": {"text": f"HoneyGuard SIEM • Timestamp: {event.get('timestamp')}"},
        }

        if details:
            embed["fields"].insert(2, {"name": "Captured Intercept", "value": "\n".join(details), "inline": False})

        payload = {
            "username": "HoneyGuard SOC Sentinel",
            "avatar_url": "https://raw.githubusercontent.com/feathericons/feather/master/icons/shield.png",
            "embeds": [embed],
        }
        _WEBHOOK_EXECUTOR.submit(cls._post_discord, url, payload)

    @classmethod
    def send_slack_alert(cls, event: Dict[str, Any]):
        url = (settings.SLACK_WEBHOOK_URL or "").strip()
        if not url:
            return

        ip = event.get("src_ip", "Unknown")
        key = f"slack_{ip}_{event.get('service')}"
        if not cls.should_alert(key):
            return

        severity = event.get("severity", "LOW")
        service = event.get("service", "Generic")
        country = event.get("country", "Unknown")
        org = event.get("org", "Unknown")
        mitre = event.get("mitre_technique", "N/A")

        text = (
            f"🚨 *[HoneyGuard Alert]* *{severity}* Threat detected on *{service}* Honeypot "
            f"from `{ip}` ({country}, {org}) - MITRE: {mitre}"
        )
        _WEBHOOK_EXECUTOR.submit(cls._post_slack, url, {"text": text})

    @classmethod
    def send_test_webhooks(cls) -> Dict[str, str]:
        """Synchronously send a test ping to configured webhooks and return per-channel status."""
        results: Dict[str, str] = {}
        now_iso = datetime.now(timezone.utc).isoformat()

        discord_url = (settings.DISCORD_WEBHOOK_URL or "").strip()
        if discord_url:
            try:
                resp = requests.post(
                    discord_url,
                    json={
                        "username": "HoneyGuard SOC Sentinel",
                        "content": f"✅ **HoneyGuard Webhook Test** — SOC alerting active (`{now_iso}`).",
                    },
                    timeout=4,
                )
                results["discord"] = "ok" if resp.status_code < 400 else f"HTTP {resp.status_code}"
            except Exception as e:
                results["discord"] = f"failed ({e})"

        slack_url = (settings.SLACK_WEBHOOK_URL or "").strip()
        if slack_url:
            try:
                resp = requests.post(
                    slack_url,
                    json={"text": f"✅ *HoneyGuard Webhook Test* — SOC alerting active (`{now_iso}`)."},
                    timeout=4,
                )
                results["slack"] = "ok" if resp.status_code < 400 else f"HTTP {resp.status_code}"
            except Exception as e:
                results["slack"] = f"failed ({e})"

        return results

    @classmethod
    def dispatch(cls, event: Dict[str, Any]):
        """Dispatches event to active Dashboards and configured Webhooks."""
        broadcast_to_dashboards(event)
        cls.send_discord_alert(event)
        cls.send_slack_alert(event)


alert_dispatcher = AlertDispatcher()
