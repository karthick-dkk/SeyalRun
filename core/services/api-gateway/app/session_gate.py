"""Which step a half-finished sign-in must complete before anything else works.

A session can need more than one step: a new account in a group that enforces MFA must
change its password AND enrol. Only the FIRST outstanding step is enforced. Checking them
side by side made each one refuse the other's endpoint, so the user could never get in.
The order is the sign-in screen's (LoginView.vue): password, then MFA. Changing the
password re-mints the session with its MFA step still set (identity-service
auth.change_password), so no step can be skipped.

The Rust gateway has the same rule in handlers.rs state_gates. Pure, stdlib only, so
tests can load it by path.
"""

from __future__ import annotations

_NAV = "auth/nav"
MFA_ENROLL_PATHS = ("auth/mfa/setup", "auth/mfa/setup-email", "auth/mfa/enable")

# (identity claim, paths open while it is the current step, message)
_STEPS = (
    ("pwc", ("auth/change-password",),
     "password change required: POST /api/v1/auth/change-password"),
    ("mfa_pending", ("auth/mfa/verify-login", "auth/mfa/resend"),
     "MFA verification required: POST /api/v1/auth/mfa/verify-login"),
    # No code to verify yet: enrolment IS the proof.
    ("mfa_setup_required", MFA_ENROLL_PATHS,
     "your group requires MFA: POST /api/v1/auth/mfa/setup"),
)


def refusal(identity: dict, path: str) -> str | None:
    """Why this session may not call `path` yet, or None if it may."""
    for claim, allowed, message in _STEPS:
        if identity.get(claim):
            return None if path == _NAV or path in allowed else message
    return None
