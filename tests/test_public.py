"""Public smoke tests for SLSA provenance verification."""

from __future__ import annotations

import hashlib
import hmac
import json

from slsaprov import (
    batch_verify,
    check_builder,
    check_materials,
)


def _payload(**overrides):
    payload = {
        "subject": [{"name": "app.tar.gz", "digest": {"sha256": "a" * 64}}],
        "builder": {"id": "https://builder.example.com/v1"},
        "materials": [
            {"uri": "https://src.example.com/repo", "digest": {"sha256": "b" * 64}}
        ],
        "buildType": "https://example.com/build/v1",
        "metadata": {
            "buildStartedOn": "2026-05-01T10:00:00Z",
            "buildFinishedOn": "2026-05-01T10:05:00Z",
        },
    }
    payload.update(overrides)
    return payload


def _sign(value, secret: str) -> str:
    body = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def test_builder_identity_must_match_exactly() -> None:
    policy = {"allowed_builders": ["https://builder.example.com/v1"]}
    assert check_builder({"id": "https://builder.example.com/v1-extra"}, policy) == [
        "builder-not-allowed"
    ]
    assert check_builder({"id": "https://builder.example.com/v1"}, policy) == []


def test_digest_algorithm_and_hex_are_case_insensitive() -> None:
    materials = [
        {
            "uri": "https://src.example.com/repo",
            "digest": {"SHA256": "B" * 64},
        }
    ]
    expected = [
        {
            "uri": "https://src.example.com/repo",
            "digest": {"sha256": "b" * 64},
        }
    ]
    assert check_materials(materials, expected) == []


def test_duplicate_materials_are_reported() -> None:
    materials = [
        {"uri": "https://src.example.com/repo", "digest": {"sha256": "b" * 64}},
        {"uri": "https://src.example.com/repo", "digest": {"sha256": "c" * 64}},
    ]
    expected = [
        {"uri": "https://src.example.com/repo", "digest": {"sha256": "b" * 64}}
    ]
    assert check_materials(materials, expected) == ["duplicate-material"]


def test_unexpected_materials_are_reported() -> None:
    materials = [
        {"uri": "https://src.example.com/repo", "digest": {"sha256": "b" * 64}},
        {"uri": "https://cache.example.com/repo", "digest": {"sha256": "e" * 64}},
    ]
    expected = [
        {"uri": "https://src.example.com/repo", "digest": {"sha256": "b" * 64}}
    ]
    assert check_materials(materials, expected) == ["unexpected-material"]


def test_batch_items_use_their_own_keys() -> None:
    payload_a = _payload()
    payload_b = _payload(builder={"id": "https://builder.example.com/v2"})
    items = [
        {
            "id": "a",
            "attestation": {
                "payload": payload_a,
                "signatures": [{"keyid": "ka", "sig": _sign(payload_a, "secret-a")}],
            },
            "keys": {"ka": "secret-a"},
        },
        {
            "id": "b",
            "attestation": {
                "payload": payload_b,
                "signatures": [{"keyid": "kb", "sig": _sign(payload_b, "secret-b")}],
            },
            "keys": {"kb": "secret-b"},
        },
    ]
    results = batch_verify(items)
    assert results["a"] is True
    assert results["b"] is True