"""TLS for outbound SMTP (STARTTLS): verify the server by default.

smtplib's starttls() without a context checks neither the certificate chain nor
the host name, so anyone on the network path could present any certificate and
read the SMTP password and every mailed one-time code.

Pure/dependency-free (stdlib only) so tests/ can load it directly by path, like
_lockout. The Rust identity-service words the failures the same way.
"""

from __future__ import annotations

import ssl

_TLS_VERIFY_FAILED = "server certificate verification failed"

# OpenSSL X509_V_ERR_* codes, grouped into the few outcomes an admin can act on.
_UNTRUSTED = {2, 18, 19, 20, 21, 27}   # no issuer / self-signed / untrusted chain
_NAME_MISMATCH = {62, 63, 64}          # host name / e-mail / IP address


def tls_context(verify: bool) -> ssl.SSLContext:
    """STARTTLS context. Verifying (the default) checks the chain against the system
    trust store (plus SSL_CERT_FILE, when set) and the certificate against smtp_host.
    smtplib's own default checks neither, which let anyone on the network path read
    the SMTP password and every mailed OTP."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_verify_error(verify_code: int) -> str:
    """One fixed sentence per outcome (the Rust service words them the same)."""
    if verify_code in _NAME_MISMATCH:
        why = "the certificate does not match the server name"
    elif verify_code == 10:
        why = "the certificate has expired"
    elif verify_code == 9:
        why = "the certificate is not yet valid"
    elif verify_code in _UNTRUSTED:
        why = "the certificate is not issued by a trusted authority"
    else:
        why = "the certificate is not valid"
    return f"{_TLS_VERIFY_FAILED}: {why}"
