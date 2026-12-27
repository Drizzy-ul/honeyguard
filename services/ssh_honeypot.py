import os
import re
import socket
import threading
import uuid
from datetime import datetime, timezone
from typing import Optional
import paramiko
from paramiko import RSAKey

from core.config import settings
from core.logger import logger, threat_logger
from core.database import db
from core.geoip import resolve_geoip
from core.ioc_analyzer import ioc_analyzer
from core.alerting import alert_dispatcher

_HOST_KEY_CACHE: Optional[RSAKey] = None
_HOST_KEY_LOCK = threading.Lock()

MAX_CMD_BUFFER_LEN = 2048
MAX_COMMANDS_PER_SESSION = 50
HANDSHAKE_TIMEOUT_SEC = 20.0
SHELL_IDLE_TIMEOUT_SEC = 60.0

# Strip ANSI CSI escape sequences (e.g. arrow keys) from interactive shell input
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z~]")


def get_or_generate_host_key() -> RSAKey:
    """Thread-safe RSA host key loader with in-memory caching."""
    global _HOST_KEY_CACHE
    if _HOST_KEY_CACHE is not None:
        return _HOST_KEY_CACHE

    with _HOST_KEY_LOCK:
        if _HOST_KEY_CACHE is not None:
            return _HOST_KEY_CACHE

        key_path = settings.SSH_KEY_FILE
        if not os.path.exists(key_path):
            logger.info(f"Generating new RSA host key for SSH honeypot at {key_path}...")
            key = RSAKey.generate(2048)
            key.write_private_key_file(key_path)
            try:
                os.chmod(key_path, 0o600)
            except Exception:
                pass
            _HOST_KEY_CACHE = key
        else:
            _HOST_KEY_CACHE = RSAKey(filename=key_path)
        return _HOST_KEY_CACHE


FAKE_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/var/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
syslog:x:102:106::/home/syslog:/usr/sbin/nologin
_apt:x:103:65534::/nonexistent:/usr/sbin/nologin
messagebus:x:104:107::/nonexistent:/usr/sbin/nologin
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
admin:x:1001:1001:Administrator:/home/admin:/bin/bash"""


class FakeSSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str, client_port: int, transport: Optional[paramiko.Transport] = None):
        self.client_ip = client_ip
        self.client_port = client_port
        self.transport = transport
        self.session_id = str(uuid.uuid4())
        self.authenticated_user: Optional[str] = None
        self.cwd = "/root"
        self.event = threading.Event()
        self.exec_handled = threading.Event()
        self.exec_command_str: Optional[str] = None

    @property
    def client_banner(self) -> str:
        if self.transport and getattr(self.transport, "remote_version", None):
            return str(self.transport.remote_version)
        return ""

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.authenticated_user = username
        self.cwd = "/root" if username == "root" else f"/home/{username}"
        geo = resolve_geoip(self.client_ip)
        banner = self.client_banner
        tags, score, severity, mitre = ioc_analyzer.analyze_ssh_attempt(username, password, banner)

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "SSH",
            "event_type": "AUTH_ATTEMPT",
            "src_ip": self.client_ip,
            "src_port": self.client_port,
            "username": username,
            "password": password,
            "payload": f"Client-Banner: {banner}" if banner else None,
            "country": geo.get("country"),
            "country_code": geo.get("country_code"),
            "city": geo.get("city"),
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "org": geo.get("org"),
            "asn": geo.get("asn"),
            "ioc_tags": tags,
            "risk_score": score,
            "severity": severity,
            "mitre_technique": mitre,
            "session_id": self.session_id,
        }

        db.insert_event_sync(event)
        threat_logger.log_event(event)
        alert_dispatcher.dispatch(event)

        logger.info(f"[SSH AUTH] IP={self.client_ip} User='{username}' Pass='{password}' Risk={score} ({severity})")

        if settings.SSH_ALLOW_INTERACTIVE:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        geo = resolve_geoip(self.client_ip)
        fingerprint = key.get_fingerprint().hex()
        tags = ["SSH_PUBKEY_PROBE"]
        score = 45
        severity = "MEDIUM"
        mitre = "T1098.004 (SSH Authorized Keys)"

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "SSH",
            "event_type": "PUBKEY_AUTH_ATTEMPT",
            "src_ip": self.client_ip,
            "src_port": self.client_port,
            "username": username,
            "payload": f"KeyType: {key.get_name()}, Fingerprint: {fingerprint}",
            "country": geo.get("country"),
            "country_code": geo.get("country_code"),
            "city": geo.get("city"),
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "org": geo.get("org"),
            "asn": geo.get("asn"),
            "ioc_tags": tags,
            "risk_score": score,
            "severity": severity,
            "mitre_technique": mitre,
            "session_id": self.session_id,
        }
        db.insert_event_sync(event)
        threat_logger.log_event(event)
        alert_dispatcher.dispatch(event)
        return paramiko.AUTH_FAILED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        """Handle non-interactive SSH commands (e.g. ssh user@host 'cat /etc/passwd')."""
        self.exec_command_str = command.decode("utf-8", errors="ignore").strip()
        self.exec_handled.set()
        self.event.set()
        return True

    def get_prompt(self) -> str:
        user = self.authenticated_user or "root"
        home = "/root" if user == "root" else f"/home/{user}"
        display_cwd = "~" if self.cwd == home else self.cwd
        symbol = "#" if user == "root" else "$"
        return f"{user}@ubuntu-srv:{display_cwd}{symbol} "

    def _handle_command(self, cmd_str: str, channel):
        clean_cmd = _ANSI_ESCAPE_RE.sub("", cmd_str).strip()
        if not clean_cmd:
            return

        geo = resolve_geoip(self.client_ip)
        tags, score, severity, mitre = ioc_analyzer.analyze_ssh_command(clean_cmd)

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "SSH",
            "event_type": "COMMAND_EXEC",
            "src_ip": self.client_ip,
            "src_port": self.client_port,
            "username": self.authenticated_user or "unknown",
            "payload": clean_cmd,
            "country": geo.get("country"),
            "country_code": geo.get("country_code"),
            "city": geo.get("city"),
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "org": geo.get("org"),
            "asn": geo.get("asn"),
            "ioc_tags": tags,
            "risk_score": score,
            "severity": severity,
            "mitre_technique": mitre,
            "session_id": self.session_id,
        }
        db.insert_event_sync(event)
        threat_logger.log_event(event)
        alert_dispatcher.dispatch(event)
        logger.warning(f"[SSH CMD INTERCEPT] IP={self.client_ip} Cmd='{clean_cmd}' Severity={severity}")

        output = self._get_fake_command_response(clean_cmd)
        if output:
            channel.send(output.replace("\n", "\r\n") + "\r\n")

    def _get_fake_command_response(self, cmd: str) -> str:
        c = cmd.strip()
        if not c:
            return ""

        user = self.authenticated_user or "root"
        uid = 0 if user == "root" else 1000

        # Handle chained commands separated by && or ; by responding to primary actions
        segments = [seg.strip() for seg in re.split(r"&&|;", c) if seg.strip()]
        outputs = []
        for seg in segments:
            resp = self._eval_single_command(seg, user, uid)
            if resp:
                outputs.append(resp)
        return "\n".join(outputs)

    def _eval_single_command(self, c: str, user: str, uid: int) -> str:
        parts = c.split()
        if not parts:
            return ""
        binary = parts[0]

        if c in ("whoami", "id -un"):
            return user
        elif c == "id -u":
            return str(uid)
        elif binary == "id":
            return f"uid={uid}({user}) gid={uid}({user}) groups={uid}({user})"
        elif binary == "uname":
            if len(parts) > 1 and any(flag in parts[1:] for flag in ("-a", "-r", "-m", "-s")):
                return "Linux ubuntu-server 5.4.0-150-generic #167-Ubuntu SMP Mon May 15 17:35:05 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
            return "Linux"
        elif binary == "pwd":
            return self.cwd
        elif binary == "cd":
            target = parts[1] if len(parts) > 1 else ("/root" if user == "root" else f"/home/{user}")
            if target == "~":
                self.cwd = "/root" if user == "root" else f"/home/{user}"
            elif target.startswith("/"):
                self.cwd = target
            else:
                self.cwd = f"{self.cwd.rstrip('/')}/{target}"
            return ""
        elif binary in ("ls", "dir"):
            return (
                "total 32\n"
                f"drwx------ 4 {user} {user} 4096 Aug 21 09:12 .\n"
                "drwxr-xr-x 20 root root 4096 Aug 21 08:30 ..\n"
                f"-rw------- 1 {user} {user} 1432 Aug 21 09:15 .bash_history\n"
                f"-rw-r--r-- 1 {user} {user} 3106 Dec  5  2019 .bashrc\n"
                f"-rw-r--r-- 1 {user} {user}  161 Dec  5  2019 .profile\n"
                f"drwx------ 2 {user} {user} 4096 Aug 21 08:32 .ssh\n"
                f"-rw-r--r-- 1 {user} {user}  240 Aug 21 08:40 backup.sh"
            )
        elif c == "cat /etc/passwd":
            return FAKE_PASSWD
        elif c in ("cat /etc/shadow",):
            return "cat: /etc/shadow: Permission denied" if uid != 0 else "root:$6$rounds=656000$saltsalt$fakehash981273981273981723:19500:0:99999:7:::"
        elif c in ("cat /etc/issue", "cat /etc/os-release"):
            return 'NAME="Ubuntu"\nVERSION="20.04.6 LTS (Focal Fossa)"\nID=ubuntu\nPRETTY_NAME="Ubuntu 20.04.6 LTS"'
        elif binary == "cat":
            target_file = parts[1] if len(parts) > 1 else ""
            return f"cat: {target_file}: No such file or directory"
        elif binary in ("wget", "curl"):
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            if binary == "curl":
                return ""
            return (
                f"--{now_str}--  Connecting... connected.\n"
                "HTTP request sent, awaiting response... 200 OK\n"
                "Length: 4892 (4.8K) [application/x-sh]\n"
                "Saving to: 'payload.sh'\n\n"
                f"{now_str} (4.78 MB/s) - 'payload.sh' saved [4892/4892]"
            )
        elif binary in ("chmod", "mkdir", "rm", "touch", "export", "unset", "true", "false", "sleep"):
            return ""
        elif binary == "echo":
            return c[5:].strip("\"'") if len(c) > 5 else ""
        elif binary == "history":
            return "    1  sudo apt update\n    2  systemctl status nginx\n    3  cat /var/log/auth.log\n    4  ./backup.sh"
        elif binary == "env":
            return f"USER={user}\nHOME={self.cwd}\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nSHELL=/bin/bash"
        elif binary == "ps":
            return (
                "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root         1  0.0  0.2 168432  9820 ?        Ss   08:30   0:01 /sbin/init\n"
                "root       412  0.0  0.1  43120  4100 ?        Ss   08:30   0:00 /lib/systemd/systemd-journald\n"
                "root       612  0.0  0.2  72100  8300 ?        Ss   08:30   0:00 /usr/sbin/sshd -D\n"
                f"{user:<10} 1450  0.0  0.1  14200  3800 pts/0    Ss+  09:12   0:00 -bash"
            )
        elif binary == "hostname":
            return "ubuntu-server-prod"
        elif c in ("ifconfig", "ip a", "ip addr"):
            return (
                "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                "        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255\n"
                "        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)"
            )
        elif binary.startswith("./"):
            return f"bash: {binary}: Text file busy"
        else:
            return f"bash: {binary}: command not found"


def handle_ssh_connection(client_socket: socket.socket, client_addr):
    client_ip, client_port = client_addr
    transport: Optional[paramiko.Transport] = None
    try:
        client_socket.settimeout(HANDSHAKE_TIMEOUT_SEC)
        transport = paramiko.Transport(client_socket)
        host_key = get_or_generate_host_key()
        transport.add_server_key(host_key)
        transport.local_version = settings.SSH_BANNER

        server = FakeSSHServer(client_ip, client_port, transport=transport)
        try:
            transport.start_server(server=server)
        except (paramiko.SSHException, EOFError, socket.timeout):
            return

        channel = transport.accept(HANDSHAKE_TIMEOUT_SEC)
        if channel is None:
            return

        server.event.wait(10)
        if not server.event.is_set():
            channel.close()
            return

        if server.exec_handled.is_set():
            if server.exec_command_str:
                server._handle_command(server.exec_command_str, channel)
            try:
                channel.send_exit_status(0)
            except Exception:
                pass
            channel.close()
            return

        channel.settimeout(SHELL_IDLE_TIMEOUT_SEC)
        now_banner = datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S %Y")
        channel.send(
            f"\r\nWelcome to Ubuntu 20.04.6 LTS (GNU/Linux 5.4.0-150-generic x86_64)\r\n\r\n"
            f" * Documentation:  https://help.ubuntu.com\r\n"
            f" * Management:     https://landscape.canonical.com\r\n\r\n"
            f"Last login: {now_banner} from 10.0.0.15\r\n".encode("utf-8")
        )

        channel.send(server.get_prompt().encode("utf-8"))

        buffer = ""
        commands_executed = 0
        last_was_cr = False

        while not channel.closed and commands_executed < MAX_COMMANDS_PER_SESSION:
            try:
                raw_bytes = channel.recv(1024)
                if not raw_bytes:
                    break
                data = raw_bytes.decode("utf-8", errors="ignore")

                for char in data:
                    # Deduplicate LF immediately following CR (\r\n)
                    if char == "\n" and last_was_cr:
                        last_was_cr = False
                        continue
                    last_was_cr = char == "\r"

                    if char in ("\r", "\n"):
                        channel.send(b"\r\n")
                        cmd = buffer.strip()
                        buffer = ""
                        if cmd in ("exit", "logout", "quit"):
                            channel.send(b"logout\r\n")
                            channel.close()
                            break
                        if cmd:
                            commands_executed += 1
                            server._handle_command(cmd, channel)
                        if not channel.closed:
                            channel.send(server.get_prompt().encode("utf-8"))
                    elif char in ("\x08", "\x7f"):
                        if len(buffer) > 0:
                            buffer = buffer[:-1]
                            channel.send(b"\b \b")
                    elif char == "\x03":
                        buffer = ""
                        channel.send(b"^C\r\n" + server.get_prompt().encode("utf-8"))
                    elif char == "\x04":
                        channel.close()
                        break
                    elif char == "\x1b" or (ord(char) >= 32 or char == "\t"):
                        if len(buffer) < MAX_CMD_BUFFER_LEN:
                            buffer += char
                            if ord(char) >= 32:
                                channel.send(char.encode("utf-8"))
            except socket.timeout:
                break
            except Exception:
                break

        channel.close()
    except Exception as e:
        logger.debug(f"SSH connection error for {client_ip}: {e}")
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        try:
            client_socket.close()
        except Exception:
            pass


class SSHHoneypotService:
    def __init__(self, host: str = settings.HONEYPOT_SSH_HOST, port: int = settings.HONEYPOT_SSH_PORT):
        self.host = host
        self.port = port
        self.running = False
        self.server_socket: Optional[socket.socket] = None
        self.thread: Optional[threading.Thread] = None

    def start(self):
        if self.running:
            return
        self.running = True
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(100)
        logger.info(f"[SSH HONEYPOT] Listening on {self.host}:{self.port} (Banner: {settings.SSH_BANNER})")

        self.thread = threading.Thread(target=self._accept_loop, daemon=True, name="SSHHoneypotThread")
        self.thread.start()

    def _accept_loop(self):
        while self.running:
            try:
                client_sock, client_addr = self.server_socket.accept()
                client_thread = threading.Thread(
                    target=handle_ssh_connection,
                    args=(client_sock, client_addr),
                    daemon=True,
                )
                client_thread.start()
            except Exception:
                if not self.running:
                    break

    def stop(self):
        if not self.running:
            return
        self.running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
            self.server_socket = None
        logger.info("[SSH HONEYPOT] Stopped.")


ssh_service = SSHHoneypotService()
