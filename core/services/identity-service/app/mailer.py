"""Outbound mail delivery for MFA email OTPs — SMTP AUTH or Microsoft Graph API,
selected by the singleton ZAMailSettings row (see api/mail_settings.py). Both
providers are supported side-by-side (not just O365) since SMTP AUTH is often
disabled by tenant policy; Graph works regardless of that policy.
"""

from __future__ import annotations

import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ._smtptls import tls_context, tls_verify_error
from .models import ZAMailSettings
from .vault import VaultSealed, VaultUnavailable, open_field


class MailError(Exception):
    pass


async def get_mail_settings(session: AsyncSession) -> ZAMailSettings:
    result = await session.execute(select(ZAMailSettings).limit(1))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        cfg = ZAMailSettings()
        session.add(cfg)
        await session.commit()
        await session.refresh(cfg)
    return cfg


async def _open_or_blank(v: str, dek: str | None) -> str:
    try:
        return await open_field(v, dek) if v else ""
    except (VaultSealed, VaultUnavailable) as exc:
        # A named mail failure, which every caller already handles, instead of a
        # send attempted with a blank password.
        raise MailError(f"mail credentials cannot be read: {exc}") from exc
    except Exception:
        return ""


async def send_mail(session: AsyncSession, to: str, subject: str, body: str, *, html: str | None = None,
                    reply_to: str | None = None) -> None:
    cfg = await get_mail_settings(session)
    await send_mail_with_settings(cfg, to, subject, body, html=html, reply_to=reply_to)


async def send_mail_with_settings(cfg: ZAMailSettings, to: str, subject: str, body: str, *,
                                  html: str | None = None, reply_to: str | None = None) -> None:
    """Same as send_mail, but takes an already-resolved ZAMailSettings instead of
    an AsyncSession — for callers sending to several recipients that want to
    resolve settings once (one query) and then fire the actual sends
    concurrently via asyncio.gather. A SQLAlchemy AsyncSession is not safe to
    touch from concurrent coroutines, so those callers can't just wrap
    send_mail() itself in gather()."""
    if not cfg.enabled or not cfg.provider:
        raise MailError("mail delivery is not configured")
    # A header value must not carry a line break (header injection).
    subject = " ".join(subject.splitlines())
    if reply_to and ("\n" in reply_to or "\r" in reply_to):
        raise MailError("invalid reply-to address")
    if cfg.provider == "smtp":
        await _send_smtp(cfg, to, subject, body, html, reply_to)
    elif cfg.provider == "graph":
        await _send_graph(cfg, to, subject, body, html, reply_to)
    else:
        raise MailError(f"unknown mail provider: {cfg.provider!r}")


async def _send_smtp(cfg: ZAMailSettings, to: str, subject: str, body: str,
                     html: str | None = None, reply_to: str | None = None) -> None:
    import asyncio

    password = await _open_or_blank(cfg.smtp_password, cfg.smtp_password_dek)

    def _do_send() -> None:
        if html:
            msg = MIMEMultipart("alternative")
            msg.attach(MIMEText(body, "plain", "utf-8"))
            msg.attach(MIMEText(html, "html", "utf-8"))
        else:
            msg = MIMEText(body, "plain", "utf-8")
        if reply_to:
            msg["Reply-To"] = reply_to
        msg["Subject"] = subject
        msg["From"] = f"{cfg.from_name} <{cfg.from_address}>" if cfg.from_name else cfg.from_address
        msg["To"] = to
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=15) as smtp:
            if cfg.smtp_use_tls:
                smtp.starttls(context=tls_context(cfg.smtp_tls_verify))
            if cfg.smtp_username:
                smtp.login(cfg.smtp_username, password)
            smtp.sendmail(cfg.from_address, [to], msg.as_string())

    try:
        await asyncio.to_thread(_do_send)
    except ssl.SSLCertVerificationError as exc:
        raise MailError(f"SMTP send failed: {tls_verify_error(exc.verify_code)}") from exc
    except Exception as exc:  # noqa: BLE001
        raise MailError(f"SMTP send failed: {exc}") from exc


async def _send_graph(cfg: ZAMailSettings, to: str, subject: str, body: str,
                      html: str | None = None, reply_to: str | None = None) -> None:
    client_secret = await _open_or_blank(cfg.graph_client_secret, cfg.graph_client_secret_dek)
    token_url = f"https://login.microsoftonline.com/{cfg.graph_tenant_id}/oauth2/v2.0/token"
    sendmail_url = f"https://graph.microsoft.com/v1.0/users/{cfg.graph_sender_upn}/sendMail"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            token_resp = await client.post(
                token_url,
                data={
                    "client_id": cfg.graph_client_id,
                    "client_secret": client_secret,
                    "scope": "https://graph.microsoft.com/.default",
                    "grant_type": "client_credentials",
                },
            )
            token_resp.raise_for_status()
            access_token = token_resp.json()["access_token"]

            message: dict = {
                "subject": subject,
                "body": {"contentType": "HTML", "content": html} if html else {"contentType": "Text", "content": body},
                "toRecipients": [{"emailAddress": {"address": to}}],
            }
            if reply_to:
                message["replyTo"] = [{"emailAddress": {"address": reply_to}}]
            send_resp = await client.post(
                sendmail_url,
                headers={"Authorization": f"Bearer {access_token}"},
                json={"message": message, "saveToSentItems": False},
            )
            send_resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise MailError(f"Graph send failed: {exc.response.status_code} {exc.response.text}") from exc
    except Exception as exc:  # noqa: BLE001
        raise MailError(f"Graph send failed: {exc}") from exc
