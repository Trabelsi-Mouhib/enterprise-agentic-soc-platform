import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
NETWORK_LOGS_FILE = DATA_DIR / "network_logs.json"
AUDIT_LOGS_FILE = DATA_DIR / "audit_logs.json"
PENDING_ACTIONS_FILE = DATA_DIR / "pending_actions.json"


def _ensure_file(path: Path, default_content: Any) -> None:
    if not path.exists():
        path.write_text(json.dumps(default_content, indent=2), encoding="utf-8")


def _read_json(path: Path, default_content: Any) -> Any:
    _ensure_file(path, default_content)
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def log_audit_event(actor: str, action: str, target: str, status: str, details: str) -> Dict[str, Any]:
    """Enregistre une entrée dans le journal d'audit (gouvernance entreprise)."""
    logs = _read_json(AUDIT_LOGS_FILE, [])
    entry = {
        "audit_id": f"AUD-{uuid.uuid4().hex[:8].upper()}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "target": target,
        "status": status,
        "details": details,
    }
    logs.insert(0, entry)  # Plus récent en premier
    _write_json(AUDIT_LOGS_FILE, logs)
    return entry


def get_servers_status() -> Dict[str, Any]:
    data = _read_json(NETWORK_LOGS_FILE, {})
    return data.get("servers", {})


def get_server_logs(server_id: Optional[str] = None, severity: Optional[str] = None) -> List[Dict[str, Any]]:
    data = _read_json(NETWORK_LOGS_FILE, {})
    logs = data.get("logs", [])
    if server_id:
        logs = [l for l in logs if l.get("server_id") == server_id.upper()]
    if severity:
        logs = [l for l in logs if l.get("severity") == severity.upper()]
    return logs


def check_firewall_rules(server_id: Optional[str] = None) -> List[Dict[str, Any]]:
    data = _read_json(NETWORK_LOGS_FILE, {})
    rules = data.get("firewall_rules", [])
    if server_id:
        rules = [r for r in rules if r.get("server_id") == server_id.upper()]
    return rules


def request_server_isolation(server_id: str, reason: str, requested_by: str = "Response Agent (Platform Studio)") -> Dict[str, Any]:
    """
    Crée une demande d'isolation en attente de validation humaine (Human-in-the-loop).
    L'IA ne peut PAS isoler le serveur directement sans approbation.
    """
    server_id = server_id.upper()
    servers = get_servers_status()
    if server_id not in servers:
        return {"error": f"Server '{server_id}' not found."}

    pending = _read_json(PENDING_ACTIONS_FILE, [])
    action_request = {
        "request_id": f"REQ-{uuid.uuid4().hex[:6].upper()}",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "server_id": server_id,
        "action_type": "ISOLATE_SERVER",
        "reason": reason,
        "requested_by": requested_by,
        "status": "PENDING_APPROVAL",
    }
    pending.insert(0, action_request)
    _write_json(PENDING_ACTIONS_FILE, pending)

    log_audit_event(
        actor=requested_by,
        action="REQUEST_ISOLATION",
        target=server_id,
        status="PENDING_APPROVAL",
        details=f"Human approval required. Reason: {reason}",
    )
    return action_request


def decide_isolation_request(request_id: str, approve: bool, approver: str = "Security Officer (Admin)") -> Dict[str, Any]:
    """Approuve ou refuse une demande d'isolation (action réservée à un humain)."""
    pending = _read_json(PENDING_ACTIONS_FILE, [])
    target_req = next((r for r in pending if r["request_id"] == request_id), None)

    if not target_req:
        return {"error": f"Request '{request_id}' not found."}
    if target_req["status"] != "PENDING_APPROVAL":
        return {"error": f"Request '{request_id}' is already {target_req['status']}."}

    now = datetime.now(timezone.utc).isoformat()
    target_req["decided_at"] = now
    target_req["approver"] = approver

    if approve:
        target_req["status"] = "APPROVED_AND_EXECUTED"
        data = _read_json(NETWORK_LOGS_FILE, {})
        server_id = target_req["server_id"]
        if server_id in data.get("servers", {}):
            data["servers"][server_id]["isolated"] = True
            data["servers"][server_id]["status"] = "ISOLATED"
            _write_json(NETWORK_LOGS_FILE, data)

        log_audit_event(
            actor=approver,
            action="EXECUTE_ISOLATION",
            target=server_id,
            status="SUCCESS",
            details=f"Approved request {request_id}. Server isolated from network in lab environment.",
        )
    else:
        target_req["status"] = "REJECTED"
        log_audit_event(
            actor=approver,
            action="REJECT_ISOLATION",
            target=target_req["server_id"],
            status="REJECTED",
            details=f"Rejected request {request_id}. Server remains ONLINE.",
        )

    _write_json(PENDING_ACTIONS_FILE, pending)
    return target_req


def get_pending_actions() -> List[Dict[str, Any]]:
    return _read_json(PENDING_ACTIONS_FILE, [])


def get_audit_logs() -> List[Dict[str, Any]]:
    return _read_json(AUDIT_LOGS_FILE, [])