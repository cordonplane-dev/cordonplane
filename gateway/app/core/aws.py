"""SigV4 for fixed AWS paths and pre-encoded, sorted query parameters."""

import hashlib
import hmac

import httpx


def sign(
    method: str,
    url: httpx.URL,
    body: bytes,
    headers: dict[str, str],
    region: str,
    service: str,
    access: str,
    secret: str,
) -> dict[str, str]:
    stamp = headers["x-amz-date"]
    day = stamp[:8]
    names = ";".join(sorted(headers))
    fields = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
    # Only fixed ASCII paths and lexically sorted, percent-encoded parameters.
    canonical = f"{method}\n{url.path}\n{url.query.decode()}\n{fields}\n{names}\n{hashlib.sha256(body).hexdigest()}"
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    signing_key = b"AWS4" + secret.encode()
    for part in scope.split("/"):
        signing_key = hmac.digest(signing_key, part.encode(), "sha256")
    signature = hmac.digest(signing_key, to_sign.encode(), "sha256").hex()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access}/{scope}, "
        f"SignedHeaders={names}, Signature={signature}"
    )
    return headers
