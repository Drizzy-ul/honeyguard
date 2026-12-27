import asyncio
import json
from typing import Set, Optional
from urllib.parse import urlparse
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status
from core.logger import logger
from core.alerting import register_ws_listener

router = APIRouter()


def _is_trusted_ws_origin(websocket: WebSocket) -> bool:
    """Validate WebSocket Origin header against Host to prevent Cross-Site WebSocket Hijacking (CSWSH)."""
    origin = websocket.headers.get("origin")
    if not origin:
        # Allow non-browser CLI/monitoring clients that omit Origin
        return True
    host = websocket.headers.get("host", "")
    try:
        parsed = urlparse(origin)
        origin_host = parsed.netloc.lower()
        req_host = host.lower()
        if origin_host == req_host:
            return True
        # Treat localhost and 127.0.0.1 on the same port as equivalent local origins
        local_aliases = {req_host.replace("127.0.0.1", "localhost"), req_host.replace("localhost", "127.0.0.1")}
        return origin_host in local_aliases
    except Exception:
        return False


class ConnectionManager:
    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self.loop: Optional[asyncio.AbstractEventLoop] = None

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        self.loop = loop

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.add(websocket)
        logger.info(f"[WS] New SOC Dashboard client connected (Total: {len(self.active_connections)})")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"[WS] SOC Dashboard client disconnected (Total: {len(self.active_connections)})")

    async def broadcast(self, message: dict):
        if not self.active_connections:
            return
        data_text = json.dumps(message)
        dead_connections = set()
        for connection in list(self.active_connections):
            try:
                await connection.send_text(data_text)
            except Exception:
                dead_connections.add(connection)
        for dead in dead_connections:
            self.disconnect(dead)

    def handle_sync_event(self, event: dict):
        """Bridge sync events from honeypot threads to async WebSocket clients."""
        if not self.active_connections:
            return
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(
                self.broadcast({"type": "NEW_ATTACK", "data": event}),
                self.loop,
            )


manager = ConnectionManager()

# Hook into the alerting system's WS broadcast listener
register_ws_listener(manager.handle_sync_event)


@router.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    if not _is_trusted_ws_origin(websocket):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    manager.set_loop(asyncio.get_running_loop())
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            try:
                msg = json.loads(data)
                if isinstance(msg, dict) and msg.get("action") == "PING":
                    await websocket.send_json({"type": "PONG"})
            except Exception:
                pass
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.debug(f"WS error: {e}")
        manager.disconnect(websocket)
