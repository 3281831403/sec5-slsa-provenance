"""SLSA provenance normalization, material checks and signature verification.

The verification pipeline has three independent stages:

* :func:`parse_provenance` validates and normalizes a provenance attestation
  while keeping every payload key, including unrecognized extensions.
* :func:`check_materials` / :func:`check_builder` compare the provenance
  against the release manifest and the builder policy using strict,
  order-independent set semantics.
* :func:`verify_signature` accepts an attestation only when at least one
  signature is a valid HMAC-SHA256 over the canonical form of the *whole*
  payload.

Error messages intentionally describe only the problem category; they never
echo material addresses, paths or field contents.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import datetime

_DIGEST_LENGTHS = {"sha1": 40, "sha256": 64, "sha384": 96, "sha512": 128}
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:\d{2})$"
)

# Fixed reporting order so that reordering materials can never change the
# conclusion: problems are grouped by category, then sorted by source uri.
_PROBLEM_ORDER = (
    "missing-material",
    "unexpected-material",
    "digest-mismatch",
    "duplicate-material",
)


def _deep_copy(value):
    if isinstance(value, Mapping):
        return {key: _deep_copy(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_deep_copy(item) for item in value]
    return value


def normalize_digest(value):
    """Validate a digest mapping and lowercase algorithm names and hex values.

    Only the known algorithms with their exact hex lengths are accepted.
    """
    if not isinstance(value, Mapping) or not value:
        raise ValueError("invalid digest")
    normalized = {}
    for algorithm, hexdigest in value.items():
        if not isinstance(algorithm, str) or not isinstance(hexdigest, str):
            raise ValueError("invalid digest")
        name = algorithm.lower()
        digest_text = hexdigest.lower()
        expected_length = _DIGEST_LENGTHS.get(name)
        if (
            expected_length is None
            or len(digest_text) != expected_length
            or _HEX_RE.match(digest_text) is None
        ):
            raise ValueError("invalid digest")
        normalized[name] = digest_text
    return normalized


def _parse_timestamp(value):
    if not isinstance(value, str) or _TIMESTAMP_RE.match(value) is None:
        raise ValueError("invalid timestamp")
    # datetime.fromisoformat only gained "Z" support in Python 3.11; translate
    # the suffix for parsing while callers keep the original written form.
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError("invalid timestamp") from None
    if parsed.tzinfo is None:
        raise ValueError("invalid timestamp")
    return parsed


def _parse_subject(subject):
    if not isinstance(subject, (list, tuple)) or not subject:
        raise ValueError("invalid subject")
    entries = []
    for item in subject:
        if not isinstance(item, Mapping):
            raise ValueError("invalid subject")
        name = item.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("invalid subject")
        entry = _deep_copy(item)
        entry["name"] = name
        entry["digest"] = normalize_digest(item.get("digest"))
        entries.append(entry)
    return entries


def _parse_materials(materials):
    if not isinstance(materials, (list, tuple)):
        raise ValueError("invalid materials")
    entries = []
    for item in materials:
        if not isinstance(item, Mapping):
            raise ValueError("invalid material")
        uri = item.get("uri")
        if not isinstance(uri, str) or not uri:
            raise ValueError("invalid material")
        entry = _deep_copy(item)
        entry["uri"] = uri
        entry["digest"] = normalize_digest(item.get("digest"))
        entries.append(entry)
    return entries


def _parse_builder(builder):
    if not isinstance(builder, Mapping):
        raise ValueError("invalid builder")
    builder_id = builder.get("id")
    if not isinstance(builder_id, str) or not builder_id:
        raise ValueError("invalid builder")
    entry = _deep_copy(builder)
    entry["id"] = builder_id
    return entry


def _parse_metadata(metadata):
    if not isinstance(metadata, Mapping):
        raise ValueError("invalid metadata")
    started_on = metadata.get("buildStartedOn")
    finished_on = metadata.get("buildFinishedOn")
    started = _parse_timestamp(started_on)
    finished = _parse_timestamp(finished_on)
    if finished < started:
        raise ValueError("invalid build time range")
    # Keep the original written form of every field: validation only,
    # never rewriting.
    return _deep_copy(metadata)


def parse_provenance(attestation):
    """Validate and normalize a provenance attestation.

    Returns the normalized payload. Every payload key is retained, including
    unrecognized extension fields; known keys are validated and their digest
    values are lowercased. Raises :class:`ValueError` with a generic message
    when the attestation does not satisfy the contract.
    """
    if not isinstance(attestation, Mapping):
        raise ValueError("invalid attestation")
    payload = attestation.get("payload")
    if not isinstance(payload, Mapping):
        raise ValueError("invalid attestation")
    signatures = attestation.get("signatures", [])
    if not isinstance(signatures, (list, tuple)):
        raise ValueError("invalid attestation")

    build_type = payload.get("buildType")
    if not isinstance(build_type, str) or not build_type:
        raise ValueError("invalid build type")

    # Start from a full deep copy so normalization cannot drop any key.
    normalized = _deep_copy(payload)
    normalized["subject"] = _parse_subject(payload.get("subject"))
    normalized["builder"] = _parse_builder(payload.get("builder"))
    normalized["materials"] = _parse_materials(payload.get("materials"))
    normalized["metadata"] = _parse_metadata(payload.get("metadata"))
    return normalized


def _material_entry(item):
    if not isinstance(item, Mapping):
        raise ValueError("invalid material")
    uri = item.get("uri")
    if not isinstance(uri, str) or not uri:
        raise ValueError("invalid material")
    return uri, normalize_digest(item.get("digest"))


def check_materials(materials, expected):
    """Compare provenance materials against the manifest expectation.

    Comparison follows set semantics and is independent of input order.
    Duplicate sources keep the first occurrence as authoritative and are
    reported separately; later entries never override earlier ones. Returns
    a deterministic list of problem codes drawn from
    ``missing-material``, ``unexpected-material``, ``digest-mismatch`` and
    ``duplicate-material``.
    """
    if not isinstance(materials, (list, tuple)) or not isinstance(
        expected, (list, tuple)
    ):
        raise ValueError("invalid materials")

    actual = {}
    duplicate_uris = []
    for item in materials:
        uri, digest = _material_entry(item)
        if uri in actual:
            # First occurrence wins; record the duplicate without overriding.
            duplicate_uris.append(uri)
        else:
            actual[uri] = digest

    wanted = {}
    for item in expected:
        uri, digest = _material_entry(item)
        if uri not in wanted:
            wanted[uri] = digest

    problems = {code: [] for code in _PROBLEM_ORDER}
    problems["duplicate-material"] = duplicate_uris
    for uri, digest in wanted.items():
        present = actual.get(uri)
        if present is None:
            problems["missing-material"].append(uri)
        elif present != digest:
            problems["digest-mismatch"].append(uri)
    for uri in actual:
        if uri not in wanted:
            problems["unexpected-material"].append(uri)

    result = []
    for code in _PROBLEM_ORDER:
        result.extend(code for _uri in sorted(problems[code]))
    return result


def check_builder(builder, policy):
    """Check the builder identifier against the policy whitelist.

    The identifier must be verbatim-equal to a whitelist entry; prefix or
    trailing-slash leniency is not allowed. Returns ``[]`` when allowed,
    otherwise a list containing ``builder-id-missing`` or
    ``builder-not-allowed``.
    """
    if not isinstance(policy, Mapping):
        raise ValueError("invalid policy")
    allowed = policy.get("allowed_builders")
    if not isinstance(allowed, (list, tuple)) or not all(
        isinstance(item, str) for item in allowed
    ):
        raise ValueError("invalid policy")
    if not isinstance(builder, Mapping):
        return ["builder-id-missing"]
    builder_id = builder.get("id")
    if not isinstance(builder_id, str) or not builder_id:
        return ["builder-id-missing"]
    if builder_id not in allowed:
        return ["builder-not-allowed"]
    return []


def _canonical(value):
    """Return the unique canonical byte form of a JSON-like value."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def verify_signature(attestation, keys):
    """Return True when a full-payload HMAC-SHA256 signature verifies.

    The signature must cover the canonical form of the complete payload.
    Legacy signatures covering only part of the payload are never accepted,
    and at least one signature over the whole payload must pass. The
    conclusion does not depend on the order of the signature list.
    """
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
    for entry in signatures:
        if not isinstance(entry, Mapping):
            continue
        keyid = entry.get("keyid")
        signature = entry.get("sig")
        if not isinstance(keyid, str) or not isinstance(signature, str):
            continue
        # Signatures are lowercase hex HMAC-SHA256 strings; anything else
        # cannot be a valid full-payload signature.
        if _SIGNATURE_RE.match(signature) is None:
            continue
        secret = keys.get(keyid)
        if not isinstance(secret, str):
            continue
        expected = hmac.new(
            secret.encode("utf-8"), body, hashlib.sha256
        ).hexdigest()
        if hmac.compare_digest(expected, signature):
            return True
    return False


def batch_verify(items):
    """Verify independent attestations, each with its own key set."""
    if not isinstance(items, (list, tuple)):
        raise ValueError("invalid batch")
    results = {}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError("invalid batch item")
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id:
            raise ValueError("invalid batch item")
        keys = item.get("keys")
        if not isinstance(keys, Mapping):
            keys = {}
        results[item_id] = verify_signature(item.get("attestation"), keys)
    return results
