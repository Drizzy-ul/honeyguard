import re
from urllib.parse import unquote, unquote_plus
from typing import Dict, Any, List, Tuple

# Common default credentials frequently used in automated botnets (Mirai, SSH brute-forcers)
COMMON_DEFAULT_CREDS = {
    ("root", "root"), ("root", "admin"), ("root", "123456"), ("root", "toor"),
    ("admin", "admin"), ("admin", "password"), ("admin", "123456"), ("admin", "1234"),
    ("ubuntu", "ubuntu"), ("user", "user"), ("guest", "guest"), ("support", "support"),
    ("ubnt", "ubnt"), ("pi", "raspberry"), ("cisco", "cisco"), ("test", "test"),
    ("oracle", "oracle"), ("postgres", "postgres"),
}

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Attack vector regex signatures
SQLI_PATTERNS = [
    r"(\b(UNION\s+(ALL\s+)?SELECT|SELECT\s+.+\s+FROM|INSERT\s+INTO|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|TRUNCATE\s+TABLE)\b)",
    r"(['\"]\s*(OR|AND)\s*['\"0-9a-zA-Z_]+\s*=\s*['\"0-9a-zA-Z_]+|\b(OR|AND)\s+\d+\s*=\s*\d+)",
    r"(--\s*$|/\*.*?\*/|;\s*(SELECT|DROP|INSERT|UPDATE|DELETE)\b)",
    r"(\bSLEEP\s*\(|\bBENCHMARK\s*\(|\bWAITFOR\s+DELAY\b|\bPG_SLEEP\s*\()",
    r"(\binformation_schema\b|\bpg_catalog\b|\bsys\.tables\b)",
]

TRAVERSAL_PATTERNS = [
    r"(\.\./|\.\.\\|\.\.%2f|\.\.%5c|%2e%2e[/\\])",
    r"(/etc/passwd|/etc/shadow|/etc/hosts|win\.ini|boot\.ini|cmd\.exe|powershell\.exe)",
]

RCE_PATTERNS = [
    r"(\b(system|exec|passthru|shell_exec|popen|proc_open)\s*\()",
    r"([;&|]\s*(cat|ls|id|whoami|uname|curl|wget|nc|ncat|bash|sh|python|python3|perl|chmod)\b)",
    r"(`[^`]+`)",
    r"(\$\([^)]+\))",
]

CRED_HUNTING_PATHS = [
    r"(\.env(\.|$)|\.git(/|$)|\.svn(/|$)|\.hg(/|$)|\.DS_Store|wp-config\.php|config\.php|configuration\.php|settings\.py|database\.yml|actuator(/|$))",
    r"(\.aws/credentials|\.ssh/id_rsa|\.bash_history|backup\.sql|dump\.sql)",
]

EXPLOIT_PAYLOAD_PATTERNS = [
    (r"\$\{jndi:(ldap|ldaps|rmi|dns|nis|iiop|corba|nds|http):", "LOG4SHELL", "CRITICAL", 95, "T1190 (Exploit Public-Facing Application)"),
    (r"class\.module\.classLoader", "SPRING4SHELL", "CRITICAL", 95, "T1190 (Exploit Public-Facing Application)"),
    (r"(<script\b[^>]*>|javascript:|onerror\s*=|onload\s*=|alert\s*\()", "CROSS_SITE_SCRIPTING", "MEDIUM", 55, "T1190 (Exploit Public-Facing Application)"),
    (r"(\.php|\.asp|\.aspx|\.jsp|\.cgi)\b", "SCRIPT_PROBE", "LOW", 30, "T1595.002 (Vulnerability Scanning)"),
]

KNOWN_HTTP_SCANNERS = [
    "sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirbuster",
    "feroxbuster", "ffuf", "zgrab", "nuclei", "wpscan", "httpx",
    "python-requests", "go-http-client", "curl",
]

KNOWN_SSH_SCANNERS = [
    "libssh", "paramiko", "masscan", "zgrab", "go", "asyncssh", "scanner",
]


def _dedupe_tags(tags: List[str]) -> List[str]:
    seen = set()
    ordered = []
    for t in tags:
        if t not in seen:
            seen.add(t)
            ordered.append(t)
    return ordered


def _elevate(
    cur_score: int,
    cur_sev: str,
    cur_mitre: str,
    new_score: int,
    new_sev: str,
    new_mitre: str,
) -> Tuple[int, str, str]:
    """Elevate risk score, severity, and primary MITRE technique without ever downgrading."""
    updated_score = max(cur_score, new_score)
    if SEVERITY_RANK.get(new_sev, 1) > SEVERITY_RANK.get(cur_sev, 1):
        updated_sev = new_sev
        updated_mitre = new_mitre
    elif new_score > cur_score:
        updated_sev = cur_sev
        updated_mitre = new_mitre
    else:
        updated_sev = cur_sev
        updated_mitre = cur_mitre
    return updated_score, updated_sev, updated_mitre


def _decode_variants(value: str) -> str:
    """Return both raw and URL-decoded text so encoded and unencoded signatures match."""
    if not value:
        return ""
    once = unquote_plus(value)
    twice = unquote(once)
    return f"{value}\n{once}\n{twice}"


class IoCAnalyzer:
    """Analyzes captured attack traffic, extracts IoCs, and maps to MITRE ATT&CK techniques."""

    @staticmethod
    def analyze_ssh_attempt(
        username: str, password: str, client_banner: str = ""
    ) -> Tuple[List[str], int, str, str]:
        """Returns (ioc_tags, risk_score, severity, mitre_technique)."""
        tags = ["SSH_AUTH_ATTEMPT", "BRUTE_FORCE"]
        score = 40
        severity = "MEDIUM"
        mitre = "T1110.001 (Password Guessing)"

        user_clean = (username or "").strip()
        pwd_clean = password or ""

        if (user_clean.lower(), pwd_clean) in COMMON_DEFAULT_CREDS:
            tags.append("DEFAULT_CREDENTIAL_ABUSE")
            score += 20
            mitre = "T1078.001 (Default Accounts)"

        if user_clean.lower() == "root":
            tags.append("ROOT_LOGIN_ATTEMPT")
            score += 15

        if len(pwd_clean) < 4 or pwd_clean.isdigit():
            tags.append("WEAK_PASSWORD_PROBE")
            score += 10

        if client_banner:
            banner_lower = client_banner.lower()
            for sig in KNOWN_SSH_SCANNERS:
                if sig in banner_lower:
                    tags.append(f"AUTOMATED_SSH_CLIENT ({sig})")
                    score += 10
                    break

        score = min(score, 100)
        if score >= 90:
            severity = "CRITICAL"
        elif score >= 75:
            severity = "HIGH"
        elif score >= 45:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return _dedupe_tags(tags), score, severity, mitre

    @staticmethod
    def analyze_ssh_command(command: str) -> Tuple[List[str], int, str, str]:
        """Analyze captured interactive shell command from attacker."""
        tags = ["POST_EXPLOITATION_COMMAND"]
        score = 70
        severity = "HIGH"
        mitre = "T1059.004 (Unix Shell)"

        cmd_lower = (command or "").lower().strip()

        # Reconnaissance
        if any(
            recon in cmd_lower
            for recon in ["uname", "whoami", "id", "cat /etc/issue", "cat /etc/os-release", "hostname", "lscpu", "/proc/cpuinfo", "ps ", "ps\t", "ifconfig", "ip a"]
        ):
            tags.append("SYSTEM_RECONNAISSANCE")
            score, severity, mitre = _elevate(score, severity, mitre, 75, "HIGH", "T1082 (System Information Discovery)")

        # Credential / sensitive file snooping
        if any(
            snoop in cmd_lower
            for snoop in ["/etc/passwd", "/etc/shadow", "history", ".ssh", ".env", "wp-config"]
        ):
            tags.append("CREDENTIAL_SNOOPING")
            score, severity, mitre = _elevate(score, severity, mitre, 85, "HIGH", "T1003 (Credential Dumping)")

        # Malware download / Dropper execution
        if any(
            dropper in cmd_lower
            for dropper in ["wget ", "curl ", "tftp ", "ftp ", "chmod +x", "chmod 777", "sh -c", "bash -i", "/dev/tcp", "| bash", "| sh"]
        ):
            tags.append("MALWARE_STAGER")
            tags.append("INGRESS_TOOL_TRANSFER")
            score, severity, mitre = _elevate(score, severity, mitre, 95, "CRITICAL", "T1105 (Ingress Tool Transfer)")

        score = min(score, 100)
        return _dedupe_tags(tags), score, severity, mitre

    @staticmethod
    def analyze_http_request(
        method: str, path: str, headers: Dict[str, str], body: str = ""
    ) -> Tuple[List[str], int, str, str]:
        """Analyze HTTP request method, path, headers, and body for attack patterns."""
        tags = ["HTTP_PROBE"]
        score = 25
        severity = "LOW"
        mitre = "T1595.002 (Vulnerability Scanning)"

        # Case-insensitive header map
        lower_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        inspected_headers = " ".join(
            lower_headers.get(h, "")
            for h in ("user-agent", "referer", "x-forwarded-for", "x-api-version", "cookie", "authorization")
        )

        decoded_path = _decode_variants(path)
        decoded_body = _decode_variants(body)
        decoded_headers = _decode_variants(inspected_headers)
        raw_target = f"{decoded_path}\n{decoded_body}\n{decoded_headers}"
        request_target = f"{decoded_path}\n{decoded_body}"

        # 1. Check known exploit patterns (Log4Shell, Spring4Shell, XSS, script probes)
        for pattern, tag, sev, sc, m in EXPLOIT_PAYLOAD_PATTERNS:
            haystack = raw_target if tag in ("LOG4SHELL", "SPRING4SHELL", "CROSS_SITE_SCRIPTING") else decoded_path
            if re.search(pattern, haystack, re.IGNORECASE):
                tags.append(tag)
                score, severity, mitre = _elevate(score, severity, mitre, sc, sev, m)

        # 2. Check SQL Injection
        for pattern in SQLI_PATTERNS:
            if re.search(pattern, request_target, re.IGNORECASE):
                tags.append("SQL_INJECTION")
                score, severity, mitre = _elevate(
                    score, severity, mitre, 85, "HIGH", "T1190 (Exploit Public-Facing Application)"
                )
                break

        # 3. Check Path Traversal
        for pattern in TRAVERSAL_PATTERNS:
            if re.search(pattern, request_target, re.IGNORECASE):
                tags.append("PATH_TRAVERSAL")
                score, severity, mitre = _elevate(
                    score, severity, mitre, 80, "HIGH", "T1083 (File and Directory Discovery)"
                )
                break

        # 4. Check Remote Code Execution
        for pattern in RCE_PATTERNS:
            if re.search(pattern, request_target, re.IGNORECASE):
                tags.append("COMMAND_INJECTION")
                score, severity, mitre = _elevate(
                    score, severity, mitre, 92, "CRITICAL", "T1059 (Command and Scripting Interpreter)"
                )
                break

        # 5. Check Sensitive File / Credential Probing
        for pattern in CRED_HUNTING_PATHS:
            if re.search(pattern, decoded_path, re.IGNORECASE):
                tags.append("CREDENTIAL_HUNTING")
                score, severity, mitre = _elevate(
                    score, severity, mitre, 65, "MEDIUM", "T1083 (File and Directory Discovery)"
                )
                break

        # 6. Check CMS / Admin portals
        path_lower = unquote_plus(path or "").lower()
        if any(
            admin in path_lower
            for admin in ["/wp-login.php", "/wp-admin", "/administrator", "/phpmyadmin", "/pma", "/admin", "/login"]
        ):
            tags.append("ADMIN_PORTAL_SCAN")
            score, severity, mitre = _elevate(
                score, severity, mitre, 50, "MEDIUM", "T1190 (Exploit Public-Facing Application)"
            )

        # 7. Check User-Agent scanner signatures (case-insensitive & sanitized)
        user_agent = lower_headers.get("user-agent", "")
        for scanner in KNOWN_HTTP_SCANNERS:
            if scanner in user_agent:
                safe_label = re.sub(r"[^a-zA-Z0-9._-]", "", scanner)[:32]
                tags.append(f"AUTOMATED_SCANNER ({safe_label})")
                score, severity, mitre = _elevate(
                    score, severity, mitre, 60, "MEDIUM", "T1595 (Active Scanning)"
                )
                break

        score = min(score, 100)
        return _dedupe_tags(tags), score, severity, mitre


ioc_analyzer = IoCAnalyzer()
