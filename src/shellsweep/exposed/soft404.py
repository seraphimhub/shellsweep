"""Soft-404 detection.

Many sites answer every unknown path with ``200`` and a friendly page. Without
a control request, every catalogue entry would look exposed. The checker
requests a random path that cannot exist, records what the site does with it,
and discards any candidate response that looks the same.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass


def random_token() -> str:
    """Return an unguessable path component."""
    return secrets.token_hex(8)


def random_path() -> str:
    """Return a path that is extremely unlikely to exist."""
    return f"/shellsweep-{random_token()}.txt"


def _normalise(body: str, *needles: str) -> str:
    """Strip volatile request paths and whitespace before hashing."""
    text = body
    # Replace the longest needle first: the generated path contains the token,
    # and replacing the token first would leave a partial path behind.
    for needle in sorted((item for item in needles if item), key=len, reverse=True):
        text = text.replace(needle, "<path>")
    text = re.sub(r"\s+", " ", text).strip()
    return text[:4096]


@dataclass(frozen=True)
class SoftNotFound:
    """The shape of a site's "this does not exist" response."""

    status: int
    content_type: str
    length: int
    fingerprint: str

    @classmethod
    def from_response(
        cls, status: int, content_type: str, body: str, *needles: str
    ) -> SoftNotFound:
        normalised = _normalise(body, *needles)
        return cls(
            status=status,
            content_type=content_type.split(";")[0].strip().lower(),
            length=len(body),
            fingerprint=hashlib.sha256(normalised.encode("utf-8", "replace")).hexdigest(),
        )

    def matches(
        self,
        status: int,
        content_type: str,
        body: str,
        token: str,
        path: str = "",
    ) -> bool:
        """Return True if a candidate looks like the soft-404 page.

        Status and content type must agree, the body lengths must be close,
        and the normalised bodies must hash the same. Requiring all three
        keeps a genuinely exposed file from being dismissed because the site
        happens to answer with the same status for everything.
        """
        if status != self.status:
            return False
        candidate_type = content_type.split(";")[0].strip().lower()
        if candidate_type != self.content_type:
            return False
        # Small pages reflect the requested path, so lengths vary with the
        # token; allow 15% or 200 bytes of slack.
        if abs(len(body) - self.length) > max(200, self.length * 0.15):
            return False
        normalised = _normalise(body, token, path)
        digest = hashlib.sha256(normalised.encode("utf-8", "replace")).hexdigest()
        return digest == self.fingerprint


__all__ = ["SoftNotFound", "random_path", "random_token"]
