//! app/mailer.py: outbound mail (SMTP AUTH or Microsoft Graph). Implemented by the settings group.

use crate::S;

#[derive(Debug)]
pub struct MailError(pub String);

impl std::fmt::Display for MailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `send_mail(session, to, subject, body, html=None, reply_to=None)`.
pub async fn send_mail(
    _s: &S,
    _to: &str,
    _subject: &str,
    _body: &str,
    _html: Option<&str>,
    _reply_to: Option<&str>,
) -> Result<(), MailError> {
    Err(MailError("mail delivery is not configured".into()))
}
