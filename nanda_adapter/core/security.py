import os
from functools import lru_cache
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


TRUE_VALUES = {"1", "true", "yes", "y"}


@lru_cache(maxsize=1)
def allow_insecure_tls() -> bool:
    return os.getenv("NANDA_ALLOW_INSECURE_TLS", "false").strip().lower() in TRUE_VALUES


def request_verify_setting() -> bool:
    return not allow_insecure_tls()


def warn_if_insecure_tls_enabled() -> None:
    if allow_insecure_tls():
        print(
            "WARNING: NANDA_ALLOW_INSECURE_TLS=true is enabled. "
            "TLS certificate verification is disabled. "
            "Use only for local development or self-signed certificates.",
            flush=True,
        )

SENSITIVE_QUERY_KEYS = {"api_key", "apikey", "key", "token", "access_token"}


def redact_secret(value: str, visible: int = 4) -> str:
    if not value:
        return value

    if len(value) <= visible:
        return "<redacted>"

    return f"{value[:visible]}...<redacted>"


def redact_url_secrets(url: str) -> str:
    if not url:
        return url

    parts = urlsplit(url)
    query_pairs = parse_qsl(parts.query, keep_blank_values=True)

    redacted_pairs = []
    for key, value in query_pairs:
        if key.lower() in SENSITIVE_QUERY_KEYS:
            redacted_pairs.append((key, "<redacted>"))
        else:
            redacted_pairs.append((key, value))

    redacted_query = urlencode(redacted_pairs)

    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, redacted_query, parts.fragment)
    )