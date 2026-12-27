import hashlib
import ipaddress
import os
import threading
import time
from collections import OrderedDict
from typing import Dict, Any, Optional, Tuple
import requests

from core.config import settings
from core.logger import logger

# Bounded thread-safe LRU + TTL cache: {ip: (expires_at, geo_dict)}
_MAX_CACHE_SIZE = 4096
_HIT_TTL_SECONDS = 86400      # 24 hours for resolved entries
_FALLBACK_TTL_SECONDS = 60    # 60 seconds for transient API failures
_GEO_CACHE: "OrderedDict[str, Tuple[float, Dict[str, Any]]]" = OrderedDict()
_CACHE_LOCK = threading.Lock()

# Optional MaxMind GeoLite2 reader state
_MMDB_READER = None
_MMDB_PATH_LOADED: Optional[str] = None
_MMDB_WARNED = False

# Simulated locations pool for local testing (RFC 1918 / Loopback / RFC 5737 TEST-NET)
SIMULATED_POOLS = [
    {"country": "United States", "country_code": "US", "city": "Ashburn", "lat": 39.0437, "lon": -77.4875, "org": "Amazon Data Services", "asn": "AS16509"},
    {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821, "org": "Hetzner Online GmbH", "asn": "AS24940"},
    {"country": "Japan", "country_code": "JP", "city": "Tokyo", "lat": 35.6762, "lon": 139.6503, "org": "NTT Communications", "asn": "AS4713"},
    {"country": "United Kingdom", "country_code": "GB", "city": "London", "lat": 51.5074, "lon": -0.1278, "org": "DigitalOcean LLC", "asn": "AS14061"},
    {"country": "Singapore", "country_code": "SG", "city": "Singapore", "lat": 1.3521, "lon": 103.8198, "org": "OVH SAS", "asn": "AS16276"},
    {"country": "Brazil", "country_code": "BR", "city": "Sao Paulo", "lat": -23.5505, "lon": -46.6333, "org": "Claro Telecom", "asn": "AS28573"},
    {"country": "Australia", "country_code": "AU", "city": "Sydney", "lat": -33.8688, "lon": 151.2093, "org": "Telstra Corporation", "asn": "AS1221"},
    {"country": "Netherlands", "country_code": "NL", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041, "org": "Leaseweb Global", "asn": "AS60781"},
    {"country": "South Korea", "country_code": "KR", "city": "Seoul", "lat": 37.5665, "lon": 126.9780, "org": "Korea Telecom", "asn": "AS4766"},
    {"country": "Canada", "country_code": "CA", "city": "Toronto", "lat": 43.6532, "lon": -79.3832, "org": "Rogers Communications", "asn": "AS812"},
]


def is_private_ip(ip: str) -> bool:
    """Returns True for non-globally-routable IPs (loopback, RFC 1918, link-local, RFC 5737 test nets)."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return not ip_obj.is_global
    except ValueError:
        return True


def _cache_get(ip: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    with _CACHE_LOCK:
        entry = _GEO_CACHE.get(ip)
        if entry is None:
            return None
        expires_at, data = entry
        if now >= expires_at:
            del _GEO_CACHE[ip]
            return None
        _GEO_CACHE.move_to_end(ip)
        return data.copy()


def _cache_set(ip: str, data: Dict[str, Any], ttl: float):
    expires_at = time.time() + ttl
    with _CACHE_LOCK:
        _GEO_CACHE[ip] = (expires_at, data.copy())
        _GEO_CACHE.move_to_end(ip)
        while len(_GEO_CACHE) > _MAX_CACHE_SIZE:
            _GEO_CACHE.popitem(last=False)


def _lookup_maxmind(ip: str) -> Optional[Dict[str, Any]]:
    """Attempt offline MaxMind GeoLite2 .mmdb lookup when GEOIP_DB_PATH is configured."""
    global _MMDB_READER, _MMDB_PATH_LOADED, _MMDB_WARNED
    db_path = (settings.GEOIP_DB_PATH or "").strip()
    if not db_path:
        return None

    if not os.path.isfile(db_path):
        if not _MMDB_WARNED:
            logger.warning(f"GEOIP_DB_PATH '{db_path}' not found; falling back to HTTP GeoIP API.")
            _MMDB_WARNED = True
        return None

    try:
        if _MMDB_READER is None or _MMDB_PATH_LOADED != db_path:
            import geoip2.database  # Optional dependency
            if _MMDB_READER is not None:
                try:
                    _MMDB_READER.close()
                except Exception:
                    pass
            _MMDB_READER = geoip2.database.Reader(db_path)
            _MMDB_PATH_LOADED = db_path

        record = _MMDB_READER.city(ip)
        return {
            "country": record.country.name or "Unknown",
            "country_code": record.country.iso_code or "XX",
            "city": record.city.name or "Unknown",
            "lat": float(record.location.latitude or 0.0),
            "lon": float(record.location.longitude or 0.0),
            "org": "MaxMind GeoIP",
            "asn": "Unknown",
            "is_simulated": False,
        }
    except ImportError:
        if not _MMDB_WARNED:
            logger.warning("Package 'geoip2' is not installed; falling back to HTTP GeoIP API.")
            _MMDB_WARNED = True
    except Exception as e:
        logger.debug(f"MaxMind lookup failed for {ip}: {e}")
    return None


def resolve_geoip(ip: str) -> Dict[str, Any]:
    """
    Resolve IP geolocation using bounded TTL cache, local simulation (for LAN/loopback/test-net),
    MaxMind GeoLite2 DB (if configured), or external GeoIP API for live public IPs.
    """
    cached = _cache_get(ip)
    if cached is not None:
        return cached

    # Handle local / private / test-net IPs with deterministic simulated telemetry
    if is_private_ip(ip):
        idx = int(hashlib.md5(ip.encode("utf-8")).hexdigest(), 16) % len(SIMULATED_POOLS)
        loc = SIMULATED_POOLS[idx].copy()
        loc["is_simulated"] = True
        loc["org"] = f"{loc['org']} (Local Lab Host)"
        _cache_set(ip, loc, _HIT_TTL_SECONDS)
        return loc.copy()

    # 1. Try local MaxMind GeoLite2 database if configured
    mmdb_result = _lookup_maxmind(ip)
    if mmdb_result is not None:
        _cache_set(ip, mmdb_result, _HIT_TTL_SECONDS)
        return mmdb_result.copy()

    # 2. Query public IP geolocation API
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,city,lat,lon,org,as",
            timeout=2.5,
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                result = {
                    "country": data.get("country") or "Unknown",
                    "country_code": data.get("countryCode") or "XX",
                    "city": data.get("city") or "Unknown",
                    "lat": float(data.get("lat") or 0.0),
                    "lon": float(data.get("lon") or 0.0),
                    "org": data.get("org") or "Unknown ISP",
                    "asn": data.get("as") or "Unknown",
                    "is_simulated": False,
                }
                _cache_set(ip, result, _HIT_TTL_SECONDS)
                return result.copy()
    except Exception as e:
        logger.debug(f"GeoIP query failed for {ip}: {e}")

    fallback = {
        "country": "Unknown",
        "country_code": "XX",
        "city": "Unknown",
        "lat": 0.0,
        "lon": 0.0,
        "org": "Unknown ISP",
        "asn": "Unknown",
        "is_simulated": False,
    }
    # Short TTL on fallback so transient network or rate-limit errors recover quickly
    _cache_set(ip, fallback, _FALLBACK_TTL_SECONDS)
    return fallback.copy()
