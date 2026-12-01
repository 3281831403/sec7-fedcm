"""Federated Credential Management: request, selection and assertion.

One sign-in walks four ordered stages: the provider and the relying party are
parsed, a pending request is opened, an account is selected, and the selected
request is asserted into a short-lived token.  A refusal never mutates the
state and repeating a stage is reported instead of replayed.
"""

from __future__ import annotations

import hashlib

MODES = ("active", "passive")
PROVIDER_PARAMS = ("clients", "modes")
CLIENT_PARAMS = ("id", "policy")
REQUEST_TTL = 300
TOKEN_TTL = 600
MAX_PENDING = 3
STATUSES = ("pending", "selected", "asserted", "expired")
_HEX = "0123456789abcdef"
_ID_CHARS = set(_HEX)


def _valid_host(host):
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in label):
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def _norm_origin(value):
    if not isinstance(value, str):
        raise ValueError("invalid origin")
    scheme, sep, rest = value.strip().partition("://")
    if not sep or scheme.lower() != "https" or not rest:
        raise ValueError("invalid origin")
    if "?" in rest or "#" in rest:
        raise ValueError("invalid origin")
    authority = rest.split("/", 1)[0]
    if "@" in authority:
        raise ValueError("invalid origin")
    host, colon, port = authority.partition(":")
    host = host.strip(".").lower()
    if not _valid_host(host):
        raise ValueError("invalid origin")
    if not colon:
        return "https://" + host
    if not (port.isascii() and port.isdigit()):
        raise ValueError("invalid origin")
    number = int(port)
    if not 0 < number < 65536:
        raise ValueError("invalid origin")
    if number == 443:
        return "https://" + host
    return "https://" + host + ":" + str(number)


def _check_id(value):
    text = str(value).strip().lower()
    if len(text) != 16 or any(ch not in _ID_CHARS for ch in text):
        raise ValueError("invalid client")
    return text


def parse_provider(raw):
    """Parse ``<origin>|clients=<host,...>|modes=<mode+mode>``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid provider")
    parts = raw.split("|")
    if len(parts) < 1:
        raise ValueError("invalid provider")
    origin = _norm_origin(parts[0])
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid provider")
        if field not in PROVIDER_PARAMS:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    clients = []
    if "clients" in seen:
        for item in seen["clients"].split(","):
            host = item.strip().strip(".").lower()
            if not host:
                continue
            if not _valid_host(host):
                raise ValueError("invalid provider")
            if host not in clients:
                clients.append(host)
    modes = []
    if "modes" in seen:
        for item in seen["modes"].split("+"):
            item = item.strip().lower()
            if item in MODES:
                if item not in modes:
                    modes.append(item)
            else:
                warnings.append("mode-invalid")
    if not modes:
        modes = ["passive"]
    return {
        "origin": origin,
        "clients": tuple(sorted(clients)),
        "modes": tuple(sorted(modes)),
        "warnings": sorted(set(warnings)),
    }


def parse_client(raw):
    """Parse ``<origin>|id=<16 hex>|policy=<https url>``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid client")
    parts = raw.split("|")
    origin = _norm_origin(parts[0])
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid client")
        if field not in CLIENT_PARAMS:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    if "id" not in seen:
        raise ValueError("invalid client")
    client_id = _check_id(seen["id"])
    policy = ""
    if "policy" in seen:
        text = seen["policy"]
        if not text.lower().startswith("https://"):
            raise ValueError("invalid client")
        policy = text
    else:
        warnings.append("policy-missing")
    return {
        "origin": origin,
        "id": client_id,
        "policy": policy,
        "warnings": sorted(set(warnings)),
    }


def _is_stale(deadline, now):
    return now > deadline


def _host_of(origin):
    return origin.split("://", 1)[1]


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    if not isinstance(state.get("providers"), dict) or not isinstance(state.get("pending"), dict):
        raise ValueError("invalid state")
    for provider in state["providers"].values():
        if not isinstance(provider, dict) or not isinstance(provider.get("accounts"), dict):
            raise ValueError("invalid state")
        for account in provider["accounts"].values():
            if not isinstance(account, dict) or not isinstance(account.get("assertions"), int):
                raise ValueError("invalid state")


def _copy(state):
    return {
        "providers": {
            origin: {
                "clients": list(provider["clients"]),
                "modes": list(provider["modes"]),
                "accounts": {key: dict(value) for key, value in provider["accounts"].items()},
            }
            for origin, provider in state["providers"].items()
        },
        "pending": {key: dict(value) for key, value in state["pending"].items()},
    }


def begin(state, provider, client, mode, now):
    """Open a pending request for one provider/client pair."""
    _check_state(state)
    if mode not in MODES:
        raise ValueError("invalid mode")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    prov = parse_provider(provider) if isinstance(provider, str) else dict(provider)
    cli = parse_client(client) if isinstance(client, str) else dict(client)
    stored = state["providers"].get(prov["origin"])
    if stored is None:
        return {"state": _copy(state), "codes": ["unknown-provider"], "request": ""}
    if _host_of(cli["origin"]) not in stored["clients"]:
        return {"state": _copy(state), "codes": ["client-not-allowed"], "request": ""}
    if mode not in stored["modes"]:
        return {"state": _copy(state), "codes": ["mode-not-allowed"], "request": ""}
    waiting = [key for key in state["pending"] if state["pending"][key]["status"] == "pending"]
    if len(waiting) >= MAX_PENDING:
        return {"state": _copy(state), "codes": ["too-many-requests"], "request": ""}
    sequence = sum(
        1
        for row in state["pending"].values()
        if row["provider"] == prov["origin"]
        and row["client"] == cli["origin"]
        and row["client_id"] == cli["id"]
        and row["issued_at"] == now
    )
    digest = hashlib.sha256(
        (
            prov["origin"]
            + "|"
            + cli["origin"]
            + "|"
            + cli["id"]
            + "|"
            + str(now)
            + "|"
            + str(sequence)
        ).encode("utf-8")
    ).hexdigest()
    request_id = digest[:16]
    new = _copy(state)
    new["pending"][request_id] = {
        "provider": prov["origin"],
        "client": cli["origin"],
        "client_id": cli["id"],
        "mode": mode,
        "status": "pending",
        "issued_at": now,
        "expires_at": now + REQUEST_TTL,
        "account": "",
    }
    return {"state": new, "codes": [], "request": request_id}


def select(state, request_id, account_id, now):
    """Pick one account for a pending request."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    request = state["pending"].get(request_id)
    if request is None:
        return {"state": _copy(state), "codes": ["unknown-request"]}
    if request["status"] == "asserted":
        return {"state": _copy(state), "codes": ["already-asserted"]}
    if request["status"] == "expired" or _is_stale(request["expires_at"], now):
        new = _copy(state)
        new["pending"][request_id]["status"] = "expired"
        return {"state": new, "codes": ["request-expired"]}
    if request["status"] == "selected":
        return {"state": _copy(state), "codes": ["already-selected"]}
    provider = state["providers"].get(request["provider"])
    account = None if provider is None else provider["accounts"].get(account_id)
    if account is None:
        return {"state": _copy(state), "codes": ["unknown-account"]}
    if not account["connected"]:
        return {"state": _copy(state), "codes": ["account-disconnected"]}
    new = _copy(state)
    new["pending"][request_id]["status"] = "selected"
    new["pending"][request_id]["account"] = account_id
    return {"state": new, "codes": []}


def confirm(state, request_id, now):
    """Assert a selected request into a token; asserting twice is refused."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    request = state["pending"].get(request_id)
    if request is None:
        return {"state": _copy(state), "codes": ["unknown-request"], "token": None}
    if request["status"] == "asserted":
        return {"state": _copy(state), "codes": ["already-asserted"], "token": None}
    if request["status"] == "expired" or _is_stale(request["expires_at"], now):
        new = _copy(state)
        new["pending"][request_id]["status"] = "expired"
        return {"state": new, "codes": ["request-expired"], "token": None}
    if request["status"] != "selected":
        return {"state": _copy(state), "codes": ["select-required"], "token": None}
    new = _copy(state)
    entry = new["pending"][request_id]
    entry["status"] = "asserted"
    account = new["providers"][entry["provider"]]["accounts"][entry["account"]]
    account["assertions"] += 1
    token = {
        "provider": entry["provider"],
        "client": entry["client"],
        "account": entry["account"],
        "issued_at": now,
        "expires_at": now + TOKEN_TTL,
    }
    return {"state": new, "codes": [], "token": token}


def disconnect(state, provider_origin, account_id):
    """Unlink one account; repeating the call changes nothing."""
    _check_state(state)
    provider = state["providers"].get(provider_origin)
    if provider is None:
        return {"state": _copy(state), "codes": ["unknown-provider"]}
    if account_id not in provider["accounts"]:
        return {"state": _copy(state), "codes": ["unknown-account"]}
    new = _copy(state)
    new["providers"][provider_origin]["accounts"][account_id]["connected"] = False
    return {"state": new, "codes": []}


def summary(state):
    """Count providers, accounts, connections, assertions and requests."""
    _check_state(state)
    accounts = 0
    connected = 0
    assertions = 0
    for provider in state["providers"].values():
        for account in provider["accounts"].values():
            accounts += 1
            if account["connected"]:
                connected += 1
            assertions += account["assertions"]
    pending = sum(1 for row in state["pending"].values() if row["status"] == "pending")
    asserted = sum(1 for row in state["pending"].values() if row["status"] == "asserted")
    return {
        "providers": len(state["providers"]),
        "accounts": accounts,
        "connected": connected,
        "assertions": assertions,
        "pending": pending,
        "asserted": asserted,
    }