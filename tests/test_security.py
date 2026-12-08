from __future__ import annotations

import pytest
from app.security import generate_api_key, hash_api_key, hash_password, verify_password
from app.targets import InvalidTarget, assert_public_target, normalize_target


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  EXAMPLE.com.  ", "example.com"),
        ("sub.domain.co.uk", "sub.domain.co.uk"),
        ("93.184.216.34", "93.184.216.34"),
        ("münchen.de", "xn--mnchen-3ya.de"),
        ("You@Example.com", "you@example.com"),
        ("@Ada", "ada"),
        ("@john.doe", "john.doe"),
    ],
)
def test_normalize_target_accepts(raw, expected):
    host, kind = normalize_target(raw)
    assert host == expected
    assert kind in ("domain", "ip", "email", "username")


@pytest.mark.parametrize(
    "raw",
    [
        "https://example.com",
        "exa mple.com",
        "example",
        "127.0.0.1",
        "::1",
        "user@",
        "@-bad",
        "@",
        "",
    ],
)
def test_normalize_target_rejects(raw):
    with pytest.raises(InvalidTarget):
        normalize_target(raw)


async def test_public_guard_blocks_private_addresses():
    for host in ("127.0.0.1", "10.0.0.1", "192.168.1.10", "localhost"):
        with pytest.raises(InvalidTarget):
            await assert_public_target(host)


def test_password_hashing_roundtrip():
    encoded = hash_password("correct-horse-1")
    assert encoded.startswith("scrypt$")
    assert verify_password("correct-horse-1", encoded)
    assert not verify_password("wrong-password", encoded)
    assert hash_password("x") != hash_password("x")


def test_api_keys_are_hashed():
    raw, prefix, digest = generate_api_key()
    assert raw.startswith("tp_live_")
    assert prefix == raw[:16]
    assert digest == hash_api_key(raw)
    assert digest != raw
