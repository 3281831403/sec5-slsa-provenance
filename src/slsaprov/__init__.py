"""Public interface for the sec5-slsa-provenance exercise."""

from .provenance import (
    batch_verify,
    check_builder,
    check_materials,
    parse_provenance,
    verify_signature,
)

__all__ = [
    "parse_provenance",
    "check_materials",
    "check_builder",
    "verify_signature",
    "batch_verify",
]