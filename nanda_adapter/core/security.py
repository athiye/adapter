import os
from functools import lru_cache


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