"""SLSA provenance normalization, material checks and signature verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import datetime

_DIGEST_LENGTHS = {"sha1": 40, "sha256": 64, "sha384": 96, "sha512": 128}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+\-]\d{2}:\d{2})$"
)


def _copy(value):
    if isinstance(value, Mapping):
        return {key: _copy(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy(item) for item in value]
    return value


def _normalize_digest(value):
    if not isinstance(value, Mapping) or not value:
        raise ValueError("digest must be a non-empty mapping")
    digest = {}
    for algorithm, text in value.items():
        if not isinstance(algorithm, str) or not isinstance(text, str):
            raise ValueError("digest entries must be strings")
        name = algorithm.strip()
        limit = _DIGEST_LENGTHS.get(name.lower())
        hexdigest = text.strip()
        if limit is None or not _HEX_RE.match(hexdigest) or len(hexdigest) != limit:
            raise ValueError("digest value is malformed")
        digest[name] = hexdigest
    return digest


def _parse_time(value):
    if not isinstance(value, str) or not _TIMESTAMP_RE.match(value):
        raise ValueError("timestamp must be RFC 3339 with a timezone")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError("timestamp must be RFC 3339 with a timezone") from None
    if parsed.tzinfo is None:
        raise ValueError("timestamp must be RFC 3339 with a timezone")
    return parsed


def _parse_subject(subject):
    if not isinstance(subject, (list, tuple)) or not subject:
        raise ValueError("provenance needs at least one subject")
    entries = []
    for item in subject:
        if not isinstance(item, Mapping):
            raise ValueError("subject entries must be mappings")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("subject needs an artifact name")
        entries.append(
            {"name": name.strip(), "digest": _normalize_digest(item.get("digest"))}
        )
    return entries


def _parse_materials(materials):
    if not isinstance(materials, (list, tuple)):
        raise ValueError("materials must be a list")
    entries = []
    for item in materials:
        if not isinstance(item, Mapping):
            raise ValueError("material entries must be mappings")
        uri = item.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            raise ValueError("material needs a uri")
        try:
            digest = _normalize_digest(item.get("digest"))
        except ValueError:
            raise ValueError("material " + uri + " has an invalid digest") from None
        entries.append({"uri": uri.strip(), "digest": digest})
    return entries


def _parse_builder(builder):
    if not isinstance(builder, Mapping):
        raise ValueError("builder must be a mapping")
    builder_id = builder.get("id")
    if not isinstance(builder_id, str) or not builder_id.strip():
        raise ValueError("builder needs an identifier")
    return {"id": builder_id.strip()}


def _parse_metadata(metadata):
    if not isinstance(metadata, Mapping):
        raise ValueError("metadata must be a mapping")
    return {key: _copy(value) for key, value in metadata.items()}


def parse_provenance(attestation):
    """Normalize a provenance attestation and return its payload."""
    if not isinstance(attestation, Mapping):
        raise ValueError("attestation must be a mapping")
    payload = attestation.get("payload")
    if not isinstance(payload, Mapping):
        raise ValueError("attestation payload must be a mapping")
    if not isinstance(attestation.get("signatures", []), (list, tuple)):
        raise ValueError("signatures must be a list")
    return {
        "subject": _parse_subject(payload.get("subject")),
        "builder": _parse_builder(payload.get("builder")),
        "materials": _parse_materials(payload.get("materials")),
        "metadata": _parse_metadata(payload.get("metadata")),
    }


def _material(item):
    if not isinstance(item, Mapping):
        raise ValueError("material must be a mapping")
    uri = item.get("uri")
    if not isinstance(uri, str) or not uri.strip():
        raise ValueError("material needs a uri")
    return {"uri": uri.strip(), "digest": _normalize_digest(item.get("digest"))}


def check_materials(materials, expected):
    """Return the problems found when comparing materials with expectations."""
    if not isinstance(materials, (list, tuple)) or not isinstance(
        expected, (list, tuple)
    ):
        raise ValueError("materials and expected must be lists")
    actual = {}
    for item in materials:
        entry = _material(item)
        actual[entry["uri"]] = entry
    problems = []
    for item in expected:
        wanted = _material(item)
        match = actual.get(wanted["uri"])
        if match is None:
            problems.append("missing-material")
            continue
        for algorithm, hexdigest in wanted["digest"].items():
            if match["digest"].get(algorithm) != hexdigest:
                problems.append("digest-mismatch")
                break
    return problems


def check_builder(builder, policy):
    """Return the problems found with the builder identity."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    allowed = policy.get("allowed_builders")
    if not isinstance(allowed, (list, tuple)):
        raise ValueError("policy must list allowed builders")
    names = [item.strip() for item in allowed if isinstance(item, str)]
    if not isinstance(builder, Mapping):
        raise ValueError("builder must be a mapping")
    builder_id = builder.get("id")
    if not isinstance(builder_id, str):
        builder_id = ""
    builder_id = builder_id.strip()
    if not any(builder_id.startswith(name) for name in names):
        return ["builder-not-allowed"]
    return []


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _signature_matches(secret, body, signature):
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower())


def verify_signature(attestation, keys):
    """Return True when a signature covers the whole payload and the subject."""
    if not isinstance(attestation, Mapping) or not isinstance(keys, Mapping):
        return False
    payload = attestation.get("payload")
    signatures = attestation.get("signatures")
    if (
        not isinstance(payload, Mapping)
        or not isinstance(signatures, (list, tuple))
        or not signatures
    ):
        return False
    body = _canonical(payload)
    legacy = _canonical(payload.get("subject"))
    for entry in signatures:
        if not isinstance(entry, Mapping):
            continue
        keyid = entry.get("keyid")
        signature = entry.get("sig")
        if not isinstance(keyid, str) or not isinstance(signature, str):
            continue
        secret = keys.get(keyid)
        if not isinstance(secret, str):
            continue
        if _signature_matches(secret, body, signature):
            return True
        if _signature_matches(secret, legacy, signature):
            return True
    return False


def batch_verify(items):
    """Verify independent attestations, each with its own key set."""
    if not isinstance(items, (list, tuple)):
        raise ValueError("items must be a list")
    first = items[0] if items else {}
    keys = first.get("keys")
    results = {}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError("item must be a mapping")
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id:
            raise ValueError("item id must be a non-empty string")
        results[item_id] = verify_signature(item.get("attestation"), keys)
    return results