# shopify_tls_patch.py
# Classifies curl_cffi / requests exceptions precisely so PROXY_ERROR is
# only returned when the proxy is genuinely unreachable — NOT when Shopify
# rejects the TLS handshake (curl error 35), nor when Shopify 429s/blocks.

import re

# curl / openssl exit codes we care about
# 5   = could not resolve proxy
# 6   = could not resolve host
# 7   = failed to connect to proxy
# 22  = HTTP error (site returned non-2xx — site's problem, not proxy)
# 28  = operation timed out
# 35  = SSL connect error (TLS handshake failed)
# 52  = empty reply from server
# 55  = send failure
# 56  = recv failure / connection reset
# 60  = SSL certificate problem
# 92  = HTTP/2 stream error
# 97  = proxy handshake failed

_PROXY_DEAD_CODES = {5, 6, 7, 97}
_PROXY_HANG_CODES = {28, 56}
_PROXY_TLS_CODES  = {35, 60}


def classify_exception(ex: Exception, status: int = None) -> str:
    """
    Returns one of:
      PROXY_DEAD       — proxy itself unreachable
      PROXY_HANG       — proxy connected but hung/reset
      PROXY_TLS        — proxy cannot complete TLS to target (curl 35/60)
      PROXY_BLOCKED    — proxy reached target, target blocked it (429/430/403)
      SITE_ERROR       — target site issue, unrelated to proxy
    """

    # 1. HTTP status first — Shopify-side signal
    if status is not None:
        if status in (429, 430, 403):
            return "PROXY_BLOCKED"
        if status >= 500:
            return "SITE_ERROR"

    msg  = str(ex) if ex else ""
    low  = msg.lower()
    tname = type(ex).__name__.lower() if ex else ""

    # 2. Extract curl code
    m = re.search(r"curl:\s*\((\d+)\)", msg)
    if m:
        try:
            code = int(m.group(1))
        except ValueError:
            code = -1
        if code in _PROXY_DEAD_CODES:
            return "PROXY_DEAD"
        if code in _PROXY_HANG_CODES:
            return "PROXY_HANG"
        if code in _PROXY_TLS_CODES:
            return "PROXY_TLS"
        # unknown curl code — treat as TLS to be safe (retry, don't kill proxy)
        return "PROXY_TLS"

    # 3. TLS / SSL keywords
    if any(k in low for k in (
        "ssl connect error", "ssl: ", "sslerror", "ssl error",
        "tls", "tlsv1", "handshake", "certificate verify",
        "wrong version number", "sslv3", "openssl ssl",
    )):
        return "PROXY_TLS"

    # 4. Dead-proxy keywords
    if any(k in low for k in (
        "connection refused", "connection reset", "could not resolve proxy",
        "no route to host", "network is unreachable", "econnrefused",
        "econnreset", "ehostunreach",
        "failed to connect to proxy", "could not connect to proxy",
        "connection to proxy", "tunnel connection failed",
        "socks connection failed", "proxy connect aborted",
        "407", "proxy authentication",
    )):
        return "PROXY_DEAD"

    # 5. Hang keywords
    if any(k in low for k in (
        "timeout", "timed out", "timeouterror",
        "operation timed out", "etimedout",
    )):
        return "PROXY_HANG"

    # 6. DNS / resolve
    if any(k in low for k in ("dns", "resolve", "enotfound", "name or service not known")):
        return "PROXY_DEAD"

    # 7. Fallback: assume TLS/transient, retry on next proxy
    return "PROXY_TLS"
