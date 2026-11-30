"""Public smoke tests for the FedCM sign-in flow."""

from __future__ import annotations

import pytest

from fcm import begin, confirm, disconnect, parse_client, parse_provider, select, summary

IDP = "https://idp.example"
RP = "https://rp.example"
PROVIDER = "https://idp.example|clients=rp.example|modes=passive+active"
CLIENT = "https://rp.example|id=abcdef0123456789|policy=https://rp.example/privacy"


def _seeded():
    return {
        "providers": {
            IDP: {
                "clients": ["rp.example"],
                "modes": ["active", "passive"],
                "accounts": {
                    "acc-1": {"label": "Ada", "connected": True, "assertions": 0},
                    "acc-2": {"label": "Bob", "connected": True, "assertions": 0},
                },
            },
            "https://quiet.example": {
                "clients": ["rp.example"],
                "modes": ["passive"],
                "accounts": {},
            },
        },
        "pending": {},
    }


def test_provider_descriptor_is_normalised() -> None:
    provider = parse_provider(
        "HTTPS://Idp.Example.:443/|clients=Rp.Example,shop.rp.example|modes=passive+silent+active"
    )
    assert provider["origin"] == "https://idp.example"
    assert provider["clients"] == ("rp.example", "shop.rp.example")
    assert provider["modes"] == ("active", "passive")
    assert provider["warnings"] == ["mode-invalid"]
    duplicate = parse_provider("https://idp.example|clients=rp.example|clients=evil.example|zz=1")
    assert duplicate["clients"] == ("rp.example",)
    assert duplicate["warnings"] == ["duplicate:clients", "unknown:zz"]


def test_client_descriptor_and_optional_policy() -> None:
    client = parse_client("HTTPS://Rp.Example:443|id=ABCDEF0123456789|policy=https://rp.example/privacy")
    assert client["origin"] == "https://rp.example"
    assert client["id"] == "abcdef0123456789"
    assert client["policy"] == "https://rp.example/privacy"
    assert client["warnings"] == []
    bare = parse_client("https://rp.example|id=abcdef0123456789")
    assert bare["policy"] == ""
    assert bare["warnings"] == ["policy-missing"]
    with pytest.raises(ValueError):
        parse_client("https://rp.example|id=abcdef0123456789|policy=http://rp.example/privacy")


def test_begin_opens_distinct_requests() -> None:
    state = _seeded()
    first = begin(state, PROVIDER, CLIENT, "passive", 1000)
    assert first["codes"] == []
    assert len(first["request"]) == 16
    second = begin(first["state"], PROVIDER, CLIENT, "passive", 1001)
    assert second["codes"] == []
    assert second["request"] != first["request"]
    assert set(second["state"]["pending"]) == {first["request"], second["request"]}
    assert second["state"]["pending"][second["request"]]["expires_at"] == 1301
    quiet = begin(state, "https://quiet.example|clients=rp.example", CLIENT, "active", 1000)
    assert quiet["codes"] == ["mode-not-allowed"]
    assert quiet["state"] == state
    filled = state
    for offset in range(3):
        step = begin(filled, PROVIDER, CLIENT, "passive", 2000 + offset)
        assert step["codes"] == []
        filled = step["state"]
    overflow = begin(filled, PROVIDER, CLIENT, "passive", 2100)
    assert overflow["codes"] == ["too-many-requests"]
    assert overflow["state"] == filled


def test_selection_and_assertion_follow_the_order() -> None:
    started = begin(_seeded(), PROVIDER, CLIENT, "passive", 1000)
    request = started["request"]
    early = confirm(started["state"], request, 1000)
    assert early["codes"] == ["select-required"]
    assert early["state"] == started["state"]
    boundary = select(started["state"], request, "acc-1", 1300)
    assert boundary["codes"] == []
    late = select(started["state"], request, "acc-1", 1301)
    assert late["codes"] == ["request-expired"]
    selected = select(started["state"], request, "acc-2", 1010)
    assert selected["codes"] == []
    assert selected["state"]["pending"][request]["account"] == "acc-2"
    token = confirm(selected["state"], request, 1020)
    assert token["codes"] == []
    assert token["token"] == {
        "provider": IDP,
        "client": RP,
        "account": "acc-2",
        "issued_at": 1020,
        "expires_at": 1620,
    }
    assert token["state"]["providers"][IDP]["accounts"]["acc-2"]["assertions"] == 1
    again = confirm(token["state"], request, 1030)
    assert again["codes"] == ["already-asserted"]
    assert again["state"] == token["state"]


def test_disconnect_is_idempotent_and_reported() -> None:
    started = begin(_seeded(), PROVIDER, CLIENT, "passive", 1000)
    request = started["request"]
    selected = select(started["state"], request, "acc-1", 1010)
    token = confirm(selected["state"], request, 1015)
    gone = disconnect(token["state"], IDP, "acc-1")
    assert gone["codes"] == []
    assert gone["state"]["providers"][IDP]["accounts"]["acc-1"]["connected"] is False
    again = disconnect(gone["state"], IDP, "acc-1")
    assert again["codes"] == []
    assert again["state"] == gone["state"]
    report = summary(gone["state"])
    assert report == {
        "providers": 2,
        "accounts": 2,
        "connected": 1,
        "assertions": 1,
        "pending": 0,
        "asserted": 1,
    }
    fresh = begin(gone["state"], PROVIDER, CLIENT, "passive", 1100)
    blocked = select(fresh["state"], fresh["request"], "acc-1", 1110)
    assert blocked["codes"] == ["account-disconnected"]