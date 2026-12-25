from __future__ import annotations

import httpx
from fastapi import APIRouter, Depends, HTTPException, Header, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from libs.rbaccore import doc_within, highest_rank, outranks, role_rank
from libs.servicetoken import mint

from ..audit import log_action
from ..config import get_settings
from ..database import get_session
from ..deps import current_user_id, require_admin, require_service_token, require_superadmin
from ..redis_client import redis_client
from ..sessions import revoke_user
from ..models import ZAGroupIpRestriction, ZAGroupNotifyConfig, ZAGroupRole, ZARole, ZAUser, ZAUserGroup, ZAUserGroupMember, ZAUserRole
from ..schemas import (
    GroupIpRestrictionUpdate,
    GroupMembersUpdate,
    GroupNotifyConfigUpdate,
    GroupPoliciesUpdate,
    RoleCreate,
    RoleOut,
    RoleUpdate,
    GroupRolesUpdate,
    UserCreate,
    UserGroupCreate,
    UserGroupOut,
    UserOut,
    UserUpdate,
)
from ..security import hash_password, verify_password

router = APIRouter(tags=["users"], dependencies=[Depends(require_service_token)])


# ── Superadmin binding gate + last-superadmin lockout guard (v2 security) ─────
async def _superadmin_role_id(session: AsyncSession) -> str | None:
    r = await session.execute(select(ZARole.id).where(ZARole.name == "superadmin"))
    return r.scalar_one_or_none()


def _guard_superadmin_bind(role_ids: list[str] | None, superadmin_id: str | None, actor_role: str) -> None:
    """Attaching the superadmin role (to a user OR a group) requires the actor to be
    superadmin — closes the self-escalation path where any users/roles/groups-writer
    could grant themselves superadmin."""
    if superadmin_id and role_ids and superadmin_id in role_ids and actor_role != "superadmin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="only a superadmin may assign the superadmin role")


async def _effective_superadmin_count(session: AsyncSession) -> int:
    """Distinct ACTIVE users holding superadmin via direct role OR group grant."""
    sid = await _superadmin_role_id(session)
    if not sid:
        return 0
    users: set[str] = {u for (u,) in (await session.execute(
        select(ZAUserRole.user_id).where(ZAUserRole.role_id == sid))).all()}
    users |= {u for (u,) in (await session.execute(
        select(ZAUserGroupMember.user_id)
        .join(ZAGroupRole, ZAGroupRole.group_id == ZAUserGroupMember.group_id)
        .where(ZAGroupRole.role_id == sid))).all()}
    if not users:
        return 0
    active = await session.execute(
        select(ZAUser.id).where(ZAUser.id.in_(users), ZAUser.is_active.is_(True)))
    return len({u for (u,) in active.all()})


async def _guard_last_superadmin(session: AsyncSession) -> None:
    """Call AFTER applying a change, BEFORE commit: block if it zeroed effective
    superadmins so the caller rolls back."""
    if await _effective_superadmin_count(session) == 0:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="operation would remove the last superadmin")


async def _target_is_superadmin(session: AsyncSession, user_id: str) -> bool:
    from ..rbacresolve import effective_roles
    return "superadmin" in await effective_roles(session, user_id)


def _guard_superadmin_target(is_super_target: bool, actor_role: str) -> None:
    """Mutating a user who effectively holds superadmin (password reset, deactivate,
    role change) requires the actor to be superadmin — else a plain admin could reset a
    superadmin's password and take over the account."""
    if is_super_target and actor_role != "superadmin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="only a superadmin may modify a superadmin account")


def _guard_grants_allpower(permissions: dict | None, actor_role: str) -> None:
    """Creating/updating a role that grants all-access or the reveal flag requires
    superadmin — else an admin could mint an {all:true} role and self-assign it,
    escaping the superadmin boundary the role-binding gate protects."""
    # The "*" wildcard segment is all-access by another spelling (rbaccore.role_allows
    # honours it for every segment), so it is a superadmin's to grant as well.
    p = permissions or {}
    perms = p.get("perms")
    wildcard = isinstance(perms, dict) and bool(perms.get("*"))
    if (p.get("all") or wildcard or "reveal" in (p.get("flags") or [])) and actor_role != "superadmin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="only a superadmin may create/grant an all-access or reveal-capable role")


def _guard_group_mfa_enforce(current: bool, new: bool, actor_role: str) -> None:
    """Changing group-level MFA enforcement in EITHER direction requires superadmin.
    Turning it ON forces every member into MFA (same sensitivity tier as reveal/
    all-access role grants, and it bypasses members' own role-level "mfa" flag).
    Turning it OFF removes a security control from every member — asymmetric
    gating (superadmin-only ON, unrestricted OFF) would let any plain admin
    silently strip a superadmin-imposed MFA requirement from a target group."""
    if current != new and actor_role != "superadmin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="only a superadmin may change MFA enforcement for a group")


# ── Real-role hierarchy for user management (4.2 security review H-1) ─────────
# api-gateway forwards X-User-Role: admin for EVERY write it allows (that is how Support
# and custom roles get to write at all), so that header says "the gateway let this
# through", never "this caller is an admin". Who may do what to whom is decided here from
# the caller's REAL effective roles, read from the database by X-User-Id:
#   - nobody grants or binds a role at or above their own highest role;
#   - nobody changes the roles, password, active flag, MFA or IP settings of an account
#     whose highest role is at or above their own;
#   - nobody changes the roles or members of a group that carries such a role;
#   - a real superadmin (the built-in role) keeps full rights.
#   - nobody defines a role that grants what they do not hold themselves, edits or
#     deletes a role at or above their own, or edits a role they hold.
# Ranks: libs.rbaccore.role_rank (superadmin > admin > support > user; a custom role
# ranks by what its stored document grants, never by its name).
_DENY_GRANT = "you may not assign a role at or above your own"
_DENY_TARGET = ("you may not change the roles, password, name, email, active flag, MFA, session or IP settings "
                "of an account whose role is at or above your own")
_DENY_ROLE_RANK = "you may not change or delete a role at or above your own"
_DENY_ROLE_OWN = "you may not change a role you hold yourself"
_DENY_ROLE_PERMS = "you may not define a role that grants permissions you do not hold yourself"
_DENY_GROUP = "you may not change the roles or members of a group that carries a role at or above your own"
_DENY_MEMBER = "you may not change the group membership of an account whose role is at or above your own"
_DENY_GROUP_SETTINGS = ("you may not change a group that carries a role, or has a member whose role is, "
                        "at or above your own")
_DENY_GROUP_IP = "you may not change the IP restriction of a group with a member whose role is at or above your own"


class _Actor:
    """The caller, as the database knows them."""

    def __init__(self, rank: int, is_super: bool, roles: list[tuple[str, dict | None]] | None = None):
        self.rank, self.is_super = rank, is_super
        self.roles = list(roles or [])      # (name, permission document) of every role held

    @property
    def role(self) -> str:
        """For the superadmin-only guards: 'superadmin' only for a real one."""
        return "superadmin" if self.is_super else "user"

    def outranks(self, other_rank: int) -> bool:
        return outranks(self.rank, self.is_super, other_rank)


async def _user_role_docs(session: AsyncSession, user_ids: list[str]) -> dict[str, list[tuple[str, dict | None]]]:
    """(role name, permission document) of every role each user holds, directly or
    through a group. Two queries, whatever the number of users."""
    out: dict[str, list[tuple[str, dict | None]]] = {u: [] for u in user_ids}
    if not user_ids:
        return out
    direct = await session.execute(
        select(ZAUserRole.user_id, ZARole.name, ZARole.permissions)
        .join(ZARole, ZARole.id == ZAUserRole.role_id)
        .where(ZAUserRole.user_id.in_(user_ids)))
    via_group = await session.execute(
        select(ZAUserGroupMember.user_id, ZARole.name, ZARole.permissions)
        .join(ZAGroupRole, ZAGroupRole.group_id == ZAUserGroupMember.group_id)
        .join(ZARole, ZARole.id == ZAGroupRole.role_id)
        .where(ZAUserGroupMember.user_id.in_(user_ids)))
    for uid, name, doc in list(direct.all()) + list(via_group.all()):
        out[uid].append((name, doc))
    return out


async def _user_ranks(session: AsyncSession, user_ids: list[str]) -> dict[str, int]:
    docs = await _user_role_docs(session, list(dict.fromkeys(user_ids)))
    return {u: highest_rank([role_rank(n, d) for n, d in roles]) for u, roles in docs.items()}


async def _real_actor(session: AsyncSession, actor_id: str | None) -> _Actor:
    """The caller's rank from their REAL roles. No id, an unknown id or no role at all
    ranks as 'user' and is never a superadmin."""
    roles = (await _user_role_docs(session, [actor_id]))[actor_id] if actor_id else []
    return _Actor(highest_rank([role_rank(n, d) for n, d in roles]),
                  any(n == "superadmin" for n, _d in roles), roles)


def _forbid(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


async def _guard_real_superadmin(actor: _Actor) -> None:
    if not actor.is_super:
        raise _forbid("superadmin role required")


async def _guard_grant(session: AsyncSession, role_ids: list[str], actor: _Actor) -> None:
    """None of these roles may sit at or above the caller's own highest role."""
    ids = [r for r in dict.fromkeys(role_ids or []) if r]
    if actor.is_super or not ids:
        return
    rows = await session.execute(select(ZARole.name, ZARole.permissions).where(ZARole.id.in_(ids)))
    if any(not actor.outranks(role_rank(n, d)) for n, d in rows.all()):
        raise _forbid(_DENY_GRANT)


async def _guard_target(session: AsyncSession, user_id: str, actor: _Actor) -> None:
    """The account's highest role must be below the caller's."""
    if actor.is_super:
        return
    if not actor.outranks((await _user_ranks(session, [user_id]))[user_id]):
        raise _forbid(_DENY_TARGET)


def _guard_role_definition(name: str, permissions: dict | None, actor: _Actor) -> None:
    """The role as it would be saved: nothing in it the caller does not hold, and its
    rank below the caller's (so no account that holds it is lifted to the caller's level)."""
    if actor.is_super:
        return
    if not doc_within(permissions, [d for _n, d in actor.roles]):
        raise _forbid(_DENY_ROLE_PERMS)
    if not actor.outranks(role_rank(name, permissions)):
        raise _forbid(_DENY_ROLE_PERMS)


def _guard_role_change(role: ZARole, actor: _Actor, *, editing: bool) -> None:
    """An existing role may be edited or deleted only from above it, and nobody edits a
    role they hold (it would change what they may do themselves)."""
    if actor.is_super:
        return
    if editing and any(n == role.name for n, _d in actor.roles):
        raise _forbid(_DENY_ROLE_OWN)
    if not actor.outranks(role_rank(role.name, role.permissions)):
        raise _forbid(_DENY_ROLE_RANK)


async def _guard_group(session: AsyncSession, group_id: str, actor: _Actor, detail: str = _DENY_GROUP) -> None:
    """The group must not carry a role at or above the caller's."""
    if actor.is_super:
        return
    rows = await session.execute(
        select(ZARole.name, ZARole.permissions)
        .join(ZAGroupRole, ZAGroupRole.role_id == ZARole.id)
        .where(ZAGroupRole.group_id == group_id))
    if any(not actor.outranks(role_rank(n, d)) for n, d in rows.all()):
        raise _forbid(detail)


async def _guard_users(session: AsyncSession, user_ids: list[str], actor: _Actor, detail: str) -> None:
    """None of these accounts may sit at or above the caller."""
    if actor.is_super or not user_ids:
        return
    ranks = await _user_ranks(session, list(user_ids))
    if any(not actor.outranks(r) for r in ranks.values()):
        raise _forbid(detail)


async def _group_member_ids(session: AsyncSession, group_id: str) -> list[str]:
    rows = await session.execute(select(ZAUserGroupMember.user_id).where(ZAUserGroupMember.group_id == group_id))
    return [u for (u,) in rows.all()]


async def _guard_group_settings(session: AsyncSession, group_id: str, actor: _Actor) -> None:
    """A group's name, policies and alert recipients act on what it grants and on every
    member. The name matters too: the Zabbix sync adopts a group by name, so a renamed
    group collects another Zabbix group's members, with the roles it carries."""
    await _guard_group(session, group_id, actor, _DENY_GROUP_SETTINGS)
    await _guard_users(session, await _group_member_ids(session, group_id), actor, _DENY_GROUP_SETTINGS)


@router.get("/users/groups/{group_id}/roles", dependencies=[Depends(current_user_id)])
async def get_group_roles(group_id: str, session: AsyncSession = Depends(get_session)):
    rows = await session.execute(select(ZAGroupRole.role_id).where(ZAGroupRole.group_id == group_id))
    return {"group_id": group_id, "role_ids": [r for (r,) in rows.all()]}


@router.put("/users/groups/{group_id}/roles", dependencies=[Depends(require_admin)])
async def set_group_roles(
    group_id: str,
    payload: GroupRolesUpdate,
    session: AsyncSession = Depends(get_session),
    actor_role: str = Header(default="user", alias="X-User-Role"),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    """Bind roles to a group — members inherit them. Superadmin-gated for the
    superadmin role; guarded against zeroing the last superadmin."""
    if (await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))).scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    actor = await _real_actor(session, actor_id)
    sid = await _superadmin_role_id(session)
    _guard_superadmin_bind(payload.role_ids, sid, actor.role)
    await _guard_group(session, group_id, actor)          # what the group carries today
    await _guard_grant(session, payload.role_ids, actor)  # what it would carry

    existing = await session.execute(select(ZAGroupRole).where(ZAGroupRole.group_id == group_id))
    for link in existing.scalars().all():
        await session.delete(link)
    await session.flush()
    for rid in dict.fromkeys(payload.role_ids):
        session.add(ZAGroupRole(group_id=group_id, role_id=rid))
    await session.flush()
    await _guard_last_superadmin(session)  # raises 409 → transaction not committed
    await session.commit()

    await log_action(session, user_id=actor_id, username=actor_name or "", action="group.roles.set",
                     resource_type="user-group", resource_id=group_id, details={"role_ids": payload.role_ids},
                     result="success",
                 )
    return {"group_id": group_id, "role_ids": payload.role_ids}


@router.put("/users/groups/{group_id}/policies", response_model=UserGroupOut, dependencies=[Depends(require_admin)])
async def set_group_policies(
    group_id: str,
    payload: GroupPoliciesUpdate,
    session: AsyncSession = Depends(get_session),
    actor_role: str = Header(default="user", alias="X-User-Role"),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    """Changing mfa_enforced (either direction) requires a genuine superadmin (see
    _guard_group_mfa_enforce); setup_wizard/notifications_enabled/single_session_enabled/
    ip_restriction_enabled stay admin-gated like the rest of group management."""
    result = await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))
    group = result.scalar_one_or_none()
    if group is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")

    actor = await _real_actor(session, actor_id)
    current_mfa_enforced = bool((group.policies or {}).get("mfa_enforced"))
    _guard_group_mfa_enforce(current_mfa_enforced, payload.mfa_enforced, actor.role)
    # Switching the group's IP restriction on or off is an IP setting of every member.
    if bool((group.policies or {}).get("ip_restriction_enabled")) != payload.ip_restriction_enabled:
        await _guard_users(session, await _group_member_ids(session, group_id), actor, _DENY_GROUP_IP)
    if any(bool((group.policies or {}).get(k)) != getattr(payload, k)
           for k in ("setup_wizard", "notifications_enabled", "single_session_enabled")):
        await _guard_group_settings(session, group_id, actor)

    group.policies = {
        "mfa_enforced": payload.mfa_enforced,
        "setup_wizard": payload.setup_wizard,
        "notifications_enabled": payload.notifications_enabled,
        "single_session_enabled": payload.single_session_enabled,
        "ip_restriction_enabled": payload.ip_restriction_enabled,
    }
    await session.commit()
    await session.refresh(group)

    await log_action(session, user_id=actor_id, username=actor_name or "", action="group.policies.set",
                     resource_type="user-group", resource_id=group_id, details=group.policies,
                     result="success",
                 )
    return group


async def _get_or_create_ip_restriction(session: AsyncSession, group_id: str) -> ZAGroupIpRestriction:
    result = await session.execute(select(ZAGroupIpRestriction).where(ZAGroupIpRestriction.group_id == group_id))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        cfg = ZAGroupIpRestriction(group_id=group_id, cidrs=[])
        session.add(cfg)
        await session.commit()
        await session.refresh(cfg)
    return cfg


@router.get("/users/groups/{group_id}/ip-restriction", dependencies=[Depends(require_admin)])
async def get_group_ip_restriction(group_id: str, session: AsyncSession = Depends(get_session)):
    if (await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))).scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    cfg = await _get_or_create_ip_restriction(session, group_id)
    return {"cidrs": cfg.cidrs}


@router.put("/users/groups/{group_id}/ip-restriction", dependencies=[Depends(require_admin)])
async def put_group_ip_restriction(
    group_id: str,
    payload: GroupIpRestrictionUpdate,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    if (await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))).scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    # The group's allowlist is an IP setting of every member: a changed list needs every
    # member to be below the caller. Checked before anything is created or written.
    stored = (await session.execute(
        select(ZAGroupIpRestriction.cidrs).where(ZAGroupIpRestriction.group_id == group_id))).scalar_one_or_none()
    if list(payload.cidrs) != list(stored or []):
        actor = await _real_actor(session, actor_id)
        await _guard_users(session, await _group_member_ids(session, group_id), actor, _DENY_GROUP_IP)
    cfg = await _get_or_create_ip_restriction(session, group_id)
    cfg.cidrs = payload.cidrs
    await session.commit()
    await log_action(session, user_id=actor_id, username=actor_name or "", action="group.ip_restriction.set",
                     resource_type="user-group", resource_id=group_id, details={"cidrs": payload.cidrs},
                     result="success",
                 )
    return {"cidrs": cfg.cidrs}


async def _get_or_create_notify_config(session: AsyncSession, group_id: str) -> ZAGroupNotifyConfig:
    result = await session.execute(select(ZAGroupNotifyConfig).where(ZAGroupNotifyConfig.group_id == group_id))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        cfg = ZAGroupNotifyConfig(group_id=group_id, emails=[], min_severity="medium")
        session.add(cfg)
        await session.commit()
        await session.refresh(cfg)
    return cfg


@router.get("/users/groups/{group_id}/notify-config", dependencies=[Depends(require_admin)])
async def get_group_notify_config(group_id: str, session: AsyncSession = Depends(get_session)):
    if (await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))).scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    cfg = await _get_or_create_notify_config(session, group_id)
    return {"emails": cfg.emails, "min_severity": cfg.min_severity}


@router.put("/users/groups/{group_id}/notify-config", dependencies=[Depends(require_admin)])
async def put_group_notify_config(
    group_id: str,
    payload: GroupNotifyConfigUpdate,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    if (await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))).scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    stored = (await session.execute(
        select(ZAGroupNotifyConfig).where(ZAGroupNotifyConfig.group_id == group_id))).scalar_one_or_none()
    if (list(stored.emails or []) if stored else [], stored.min_severity if stored else "medium") != (
            list(payload.emails), payload.min_severity):
        await _guard_group_settings(session, group_id, await _real_actor(session, actor_id))
    cfg = await _get_or_create_notify_config(session, group_id)
    cfg.emails = payload.emails
    cfg.min_severity = payload.min_severity
    await session.commit()
    await log_action(session, user_id=actor_id, username=actor_name or "", action="group.notify_config.set",
                     resource_type="user-group", resource_id=group_id,
                     details={"emails": payload.emails, "min_severity": payload.min_severity},
                     result="success",
                 )
    return {"emails": cfg.emails, "min_severity": cfg.min_severity}


async def _user_roles(session: AsyncSession, user_id: str) -> tuple[list[str], list[str]]:
    rows = await session.execute(
        select(ZARole.id, ZARole.name).join(ZAUserRole, ZARole.id == ZAUserRole.role_id).where(ZAUserRole.user_id == user_id)
    )
    pairs = rows.all()
    return [n for (_i, n) in pairs], [i for (i, _n) in pairs]


async def _set_user_roles(session: AsyncSession, user_id: str, role_ids: list[str]) -> None:
    existing = await session.execute(select(ZAUserRole).where(ZAUserRole.user_id == user_id))
    for link in existing.scalars().all():
        await session.delete(link)
    for rid in dict.fromkeys(role_ids):  # de-dup, preserve order
        session.add(ZAUserRole(user_id=user_id, role_id=rid))


async def _user_out(session: AsyncSession, user: ZAUser) -> UserOut:
    from ..rbacresolve import effective_roles
    # role_ids stay DIRECT assignments (what the edit UI toggles); the `roles` display
    # shows EFFECTIVE names (direct ∪ group-inherited) so the Users pane is truthful.
    _direct_names, role_ids = await _user_roles(session, user.id)
    role_names = await effective_roles(session, user.id)
    role_name = role_names[0] if role_names else None
    return UserOut(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        email=user.email,
        zabbix_userid=user.zabbix_userid,
        role_id=user.role_id,
        role_name=role_name,
        roles=role_names,
        role_ids=role_ids,
        is_active=user.is_active,
        must_change_password=user.must_change_password,
        totp_enabled=user.totp_enabled,
        mfa_method=user.mfa_method,
        allowed_ips=user.allowed_ips or [],
        ip_restriction_enabled=user.ip_restriction_enabled,
        single_session_enabled=user.single_session_enabled,
        is_service_account=user.is_service_account,
        account_type=user.account_type,
        created_at=user.created_at,
    )


@router.get("/roles", response_model=list[RoleOut], dependencies=[Depends(current_user_id)])
async def list_roles(session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(ZARole))
    return result.scalars().all()


_RESERVED_ROLE_NAMES = {"superadmin", "admin", "automation", "support", "audit", "guest", "user"}


@router.post("/roles", response_model=RoleOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
async def create_role(
    payload: RoleCreate,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
    actor_role: str = Header(default="user", alias="X-User-Role"),
):
    actor = await _real_actor(session, actor_id)
    _guard_grants_allpower(payload.permissions, actor.role)
    name = payload.name.strip().lower()
    if not name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="role name required")
    if name in _RESERVED_ROLE_NAMES:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="that name is reserved for a built-in role")
    existing = await session.execute(select(ZARole).where(ZARole.name == name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="role name already exists")
    _guard_role_definition(name, payload.permissions, actor)
    role = ZARole(name=name, description=payload.description, permissions=payload.permissions or {}, is_builtin=False)
    session.add(role)
    await session.commit()
    await session.refresh(role)
    await log_action(session, user_id=actor_id, username=actor_name or "", action="role.create",
                     resource_type="role", resource_id=role.id, details={"name": role.name},
                     result="success",
                 )
    return role


@router.put("/roles/{role_id}", response_model=RoleOut, dependencies=[Depends(require_admin)])
async def update_role(
    role_id: str,
    payload: RoleUpdate,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
    actor_role: str = Header(default="user", alias="X-User-Role"),
):
    role = await session.get(ZARole, role_id)
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="role not found")
    if role.is_builtin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="built-in roles cannot be edited")
    actor = await _real_actor(session, actor_id)
    _guard_role_change(role, actor, editing=True)
    if payload.permissions is not None:
        _guard_grants_allpower(payload.permissions, actor.role)
        _guard_role_definition(role.name, payload.permissions, actor)
    if payload.description is not None:
        role.description = payload.description
    if payload.permissions is not None:
        role.permissions = payload.permissions
    await session.commit()
    await session.refresh(role)
    await log_action(session, user_id=actor_id, username=actor_name or "", action="role.update",
                     resource_type="role", resource_id=role.id, details={"name": role.name},
                     result="success",
                 )
    return role


@router.delete("/roles/{role_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
async def delete_role(
    role_id: str,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    role = await session.get(ZARole, role_id)
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="role not found")
    if role.is_builtin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="built-in roles cannot be deleted")
    _guard_role_change(role, await _real_actor(session, actor_id), editing=False)
    await session.delete(role)  # za_user_roles rows cascade
    await session.commit()
    await log_action(session, user_id=actor_id, username=actor_name or "", action="role.delete",
                     resource_type="role", resource_id=role_id, details={"name": role.name},
                     result="success",
                 )


@router.get("/users", response_model=list[UserOut], dependencies=[Depends(current_user_id)])
async def list_users(session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(ZAUser))
    return [await _user_out(session, u) for u in result.scalars().all()]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
async def create_user(
    payload: UserCreate,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
    actor_role: str = Header(default="user", alias="X-User-Role"),
):
    existing = await session.execute(select(ZAUser).where(ZAUser.username == payload.username))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="username already exists")

    role_ids = payload.role_ids or ([payload.role_id] if payload.role_id else [])
    actor = await _real_actor(session, actor_id)
    _guard_superadmin_bind(role_ids, await _superadmin_role_id(session), actor.role)
    await _guard_grant(session, role_ids + ([payload.role_id] if payload.role_id else []), actor)
    user = ZAUser(
        username=payload.username,
        display_name=payload.display_name,
        email=payload.email,
        role_id=payload.role_id or (role_ids[0] if role_ids else None),
        password_hash=hash_password(payload.password),
        is_service_account=payload.is_service_account,
        account_type="service" if payload.is_service_account else "human",
    )
    session.add(user)
    await session.flush()
    if role_ids:
        await _set_user_roles(session, user.id, role_ids)
    await session.commit()
    await session.refresh(user)

    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="user.create",
        resource_type="user", resource_id=user.id, details={"username": user.username},
        result="success",
    )
    return await _user_out(session, user)


async def _revoke_all(user_id: str) -> list[tuple[str, Exception]]:
    """Both revocations, independently: the account's web sessions, single-session
    pointer and elevation window (Redis, see sessions.revoke_user) AND its live SSH
    sessions (terminal-service). BOTH always run, whatever the other did; what failed is
    returned, in order, as (which, error): Redis down, terminal-service unreachable or
    answering an error. Never raises, so one failure cannot skip the other. Only
    _end_user_access calls this: it is what turns a failure into an error."""
    failed: list[tuple[str, Exception]] = []
    try:
        await revoke_user(redis_client, user_id)
    except Exception as exc:  # noqa: BLE001 - reported to the caller, after the SSH kill has run
        failed.append(("web_sessions", exc))
    settings = get_settings()
    try:
        tok = mint("identity-service", "terminal-service", settings.service_jwt_secret)
        async with httpx.AsyncClient(base_url=settings.terminal_service_url, timeout=5.0) as client:
            resp = await client.post(
                "/api/v1/internal/ssh/sessions/terminate-by-user",
                params={"target_user_id": user_id},
                headers={"X-Service-Token": tok},
            )
        if resp.status_code >= 400:
            raise RuntimeError(f"terminal-service answered {resp.status_code} to the SSH kill")
    except Exception as exc:  # noqa: BLE001 - reported to the caller
        failed.append(("ssh_sessions", exc))
    return failed


async def _end_user_access(session: AsyncSession, target_user_id: str, /, *, finish=None, **audit) -> None:
    """Everything an account still holds stops now (_revoke_all), and the action's audit
    entry is written WHATEVER the outcome. The one place this is done, called on every
    way an account stops: deactivation (update_user), delete_user and deprovision_user,
    each AFTER it has committed is_active=false; and on a password reset (update_user),
    after the new hash is committed.

    A revocation that did not go through is never reported as done: the entry says
    result="failure" and names what failed (details.revocation_failed), then the first
    error is raised, after both revocations have run. The account is already disabled;
    repeating the call runs both again. `finish` (delete_user's row removal) runs only
    once everything is revoked, before the "success" entry."""
    failed = await _revoke_all(target_user_id)
    if failed:
        details = {**(audit.get("details") or {}), "revocation_failed": [which for which, _ in failed]}
        await log_action(session, **{**audit, "details": details}, result="failure")
        raise failed[0][1]
    if finish is not None:
        await finish()
    await log_action(session, **audit, result="success")


@router.put("/users/{user_id}", response_model=UserOut, dependencies=[Depends(require_admin)])
async def update_user(
    user_id: str,
    payload: UserUpdate,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
    actor_role: str = Header(default="user", alias="X-User-Role"),
):
    result = await session.execute(select(ZAUser).where(ZAUser.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")

    actor = await _real_actor(session, actor_id)
    # Protect a superadmin target from takeover by a plain admin (password/deactivate/role).
    if payload.password or payload.is_active is not None or payload.role_ids is not None or payload.role_id is not None:
        _guard_superadmin_target(await _target_is_superadmin(session, user_id), actor.role)

    # The same for every rank (H-1): what the request would really CHANGE. The edit form
    # sends the whole account back, so a value equal to the stored one is not a change.
    _names, current_role_ids = await _user_roles(session, user_id)
    roles_change = payload.role_ids is not None and set(payload.role_ids) != set(current_role_ids)
    role_id_change = payload.role_id is not None and payload.role_id != user.role_id
    if (payload.password or roles_change or role_id_change
            or (payload.is_active is not None and payload.is_active != user.is_active)
            or (payload.allowed_ips is not None and list(payload.allowed_ips) != list(user.allowed_ips or []))
            or (payload.ip_restriction_enabled is not None
                and payload.ip_restriction_enabled != user.ip_restriction_enabled)
            # The mail address receives the account's one-time codes; single-session and the
            # service-account flag change how it may sign in. The display name is what
            # approvers, mail and the audit trail show for the account: renaming one at or
            # above your own rank is impersonation material, refused like the rest.
            or (payload.email is not None and payload.email != user.email)
            or (payload.display_name is not None and payload.display_name != user.display_name)
            or (payload.single_session_enabled is not None
                and payload.single_session_enabled != user.single_session_enabled)
            or (payload.is_service_account is not None
                and payload.is_service_account != user.is_service_account)):
        await _guard_target(session, user_id, actor)
    if payload.role_ids is not None:
        _guard_superadmin_bind(payload.role_ids, await _superadmin_role_id(session), actor.role)
    await _guard_grant(
        session,
        [r for r in (payload.role_ids or []) if r not in current_role_ids]
        + ([payload.role_id] if role_id_change else []),
        actor)

    if payload.display_name is not None:
        user.display_name = payload.display_name
    if payload.email is not None:
        user.email = payload.email
    if payload.role_id is not None:
        user.role_id = payload.role_id
    if payload.role_ids is not None:
        await _set_user_roles(session, user.id, payload.role_ids)
        # keep legacy role_id pointing at the first assigned role
        user.role_id = payload.role_ids[0] if payload.role_ids else None
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.password:
        user.password_hash = hash_password(payload.password)
    if payload.allowed_ips is not None:
        user.allowed_ips = payload.allowed_ips
    if payload.ip_restriction_enabled is not None:
        user.ip_restriction_enabled = payload.ip_restriction_enabled
    if payload.single_session_enabled is not None:
        user.single_session_enabled = payload.single_session_enabled
    if payload.is_service_account is not None:
        user.is_service_account = payload.is_service_account
        user.account_type = "service" if payload.is_service_account else "human"

    # Guard before commit: a role change or deactivation must not zero the superadmins.
    await session.flush()
    await _guard_last_superadmin(session)
    await session.commit()
    await session.refresh(user)
    # Deactivated, or a password somebody just reset: what the account already holds must
    # stop working too — its open sessions, any elevation window and its live SSH sessions
    # (api-gateway does not re-check is_active, and a reset is how an intruder is put out).
    audit = dict(user_id=actor_id, username=actor_name or "", action="user.update",
                 resource_type="user", resource_id=user.id)
    if payload.is_active is False or payload.password:
        await _end_user_access(session, user.id, **audit)
    else:
        await log_action(session, **audit, result="success")
    return await _user_out(session, user)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_superadmin)])
async def delete_user(
    user_id: str,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    await _guard_real_superadmin(await _real_actor(session, actor_id))
    result = await session.execute(select(ZAUser).where(ZAUser.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")
    if user.zabbix_userid:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Zabbix-synced users cannot be deleted from SeyalRun — remove the user in Zabbix and re-sync instead",
        )
    if user_id == actor_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="cannot delete your own account")

    username = user.username
    audit = dict(user_id=actor_id, username=actor_name or "", action="user.delete",
                 resource_type="user", resource_id=user_id, details={"username": username})

    # Deactivate first, and commit: from here no login can mint a session for this
    # account (create_session re-reads is_active), so what _end_user_access revokes next
    # is all there will ever be. Only then is the row deleted. If the revocation fails
    # the row is still there, disabled, and the delete can simply be repeated; deleting
    # first would leave a retry answering 404 with the account's sessions alive.
    # A deleted (here: deactivated) user may have been someone's only path to superadmin
    # via a group grant they were the last active member of — guard before commit, same
    # as update_user.
    user.is_active = False
    await session.flush()
    await _guard_last_superadmin(session)
    await session.commit()

    async def remove_row() -> None:
        # ZAUserRole and ZAUserGroupMember are association *objects* with composite
        # primary keys (user_id is part of the PK, not a plain FK column), so
        # SQLAlchemy's ORM cascade tries to null out user_id instead of deleting the
        # row and fails — same issue delete_host already works around for
        # ZAHostGroupMember. Delete them explicitly first.
        roles_result = await session.execute(select(ZAUserRole).where(ZAUserRole.user_id == user_id))
        for row in roles_result.scalars().all():
            await session.delete(row)
        members_result = await session.execute(select(ZAUserGroupMember).where(ZAUserGroupMember.user_id == user_id))
        for row in members_result.scalars().all():
            await session.delete(row)
        await session.delete(user)
        await session.commit()

    # a deleted account keeps no web or SSH session either
    await _end_user_access(session, user_id, finish=remove_row, **audit)


@router.post("/users/{user_id}/deprovision", status_code=status.HTTP_204_NO_CONTENT)
async def deprovision_user(
    user_id: str,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
    actor_scopes: str = Header(default="", alias="X-User-Scopes"),
):
    """PCI DSS Phase C — deprovisioning webhook (checklist item: "external trigger
    (HR system, ticketing) -> immediate account disable, target <=24h SLA"). Gated
    on the caller's PAT carrying the "deprovision" scope specifically (not just
    require_admin) — an HR/ticketing integration authenticates with a dedicated
    token scoped to nothing but this action, auditable and revocable independently
    of any admin's own session. (The underlying account a scoped PAT is issued
    against must still hold a role with "users" write capability at the
    api-gateway RBAC layer — same as any PAT — this check narrows what that one
    token can actually do once a request reaches here.)"""
    if "deprovision" not in [s.strip() for s in actor_scopes.split(",") if s.strip()]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="token missing required 'deprovision' scope")

    result = await session.execute(select(ZAUser).where(ZAUser.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")
    # The token acts as the account it was issued for: it cannot disable an account at
    # or above that account's own real role (a superadmin's token can disable anyone).
    await _guard_target(session, user_id, await _real_actor(session, actor_id))

    user.is_active = False
    await session.flush()
    await _guard_last_superadmin(session)
    await session.commit()
    # Its web sessions, any elevation window and its live SSH sessions end with it.
    await _end_user_access(
        session, user_id,
        user_id=actor_id or "external", username=actor_name or "deprovisioning-webhook",
        action="user.deprovision", resource_type="user", resource_id=user_id,
        details={"username": user.username},
    )


@router.post("/users/{user_id}/mfa/reset", dependencies=[Depends(require_superadmin)])
async def reset_user_mfa(
    user_id: str,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    """Recovery path for a lost authenticator/mailbox: clears the target's MFA
    enrollment entirely so they can re-enroll from scratch. require_superadmin
    checks the literal X-User-Role header, which is safe here (not the vouched-role
    bypass fixed elsewhere this session) because api-gateway's downstream_role()
    only ever elevates a write up to "admin", never "superadmin" — so a genuine
    X-User-Role: superadmin can only come from an actual superadmin session."""
    # (Docstring = the OpenAPI description, kept as published.) The header is no longer
    # the authority: the caller's real roles are read from the database as well.
    await _guard_real_superadmin(await _real_actor(session, actor_id))
    result = await session.execute(select(ZAUser).where(ZAUser.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")

    user.totp_secret = ""
    user.totp_secret_dek = None
    user.totp_enabled = False
    user.mfa_method = None
    await session.commit()

    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="user.mfa_reset",
        resource_type="user", resource_id=user_id, details={"username": user.username},
        result="success",
    )
    return {"mfa_method": None}


@router.get("/users/lockouts", dependencies=[Depends(require_admin)])
async def list_login_lockouts(session: AsyncSession = Depends(get_session)):
    """Usernames currently locked out by the login brute-force lockout (5 failures ->
    15 min, per username+IP). Collapsed to one entry per username."""
    from .._lockout import list_locked

    return await list_locked(session)


@router.post("/users/lockouts/{username}/unlock", dependencies=[Depends(require_admin)])
async def unlock_login_lockout(
    username: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    """Admin unlock: clears every IP row of the username's lockout state. This is not an
    account-wide lock/unlock - it only removes the throttle."""
    # (Docstring = the OpenAPI description, kept as published.) The TOTP guard's lock and
    # failure counter of the account(s) with that username are cleared as well; the spent
    # time steps are not, so an already-used code stays refused. Two limits on that part:
    #  - never the caller's own account: a signed-in, TOTP-locked admin must not be able to
    #    lift their own lock and keep guessing (their login lockout rows are cleared as before);
    #  - a superadmin's only by a superadmin (_guard_superadmin_target), refused before
    #    anything is cleared so the action is never half done.
    from sqlalchemy import func

    from .. import _totpguard as guard
    from .._lockout import clear_username

    # Whether the caller is a superadmin comes from their real roles, not from X-User-Role.
    actor = await _real_actor(session, actor_id)
    # The lockout is keyed by the lowercased username; match the account(s) the same way.
    ids = (await session.execute(
        select(ZAUser.id).where(func.lower(ZAUser.username) == (username or "").lower()).order_by(ZAUser.id)
    )).scalars().all()
    others = [uid for uid in ids if uid != actor_id]
    for uid in others:
        _guard_superadmin_target(await _target_is_superadmin(session, uid), actor.role)
    # And for every rank: lifting the lock of an account at or above the caller's own is a
    # change to that account. All of them are judged before anything is cleared.
    for uid in others:
        await _guard_target(session, uid, actor)
    removed = await clear_username(session, username)
    for uid in others:
        await guard.admin_clear(redis_client, uid)
    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="user.login_unlock",
        resource_type="user", resource_id=username, details={"username": username, "rows_cleared": removed},
        result="success",
    )
    return {"username": username, "cleared": removed}


@router.get("/users/groups", response_model=list[UserGroupOut], dependencies=[Depends(current_user_id)])
async def list_groups(session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(ZAUserGroup))
    return result.scalars().all()


@router.post("/users/groups", response_model=UserGroupOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
async def create_group(payload: UserGroupCreate, session: AsyncSession = Depends(get_session)):
    if (await session.execute(select(ZAUserGroup).where(ZAUserGroup.name == payload.name))).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="group name already exists")
    group = ZAUserGroup(name=payload.name, description=payload.description)
    session.add(group)
    await session.commit()
    await session.refresh(group)
    return group


@router.put("/users/groups/{group_id}", response_model=UserGroupOut, dependencies=[Depends(require_admin)])
async def update_group(
    group_id: str,
    payload: UserGroupCreate,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
):
    result = await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))
    group = result.scalar_one_or_none()
    if group is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    if (payload.name, payload.description) != (group.name, group.description):
        await _guard_group_settings(session, group_id, await _real_actor(session, actor_id))
    dup = await session.execute(select(ZAUserGroup).where(ZAUserGroup.name == payload.name, ZAUserGroup.id != group_id))
    if dup.scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="group name already exists")
    # zabbix_usrgrpid is sync-managed and not part of this payload — never touched here.
    group.name = payload.name
    group.description = payload.description
    await session.commit()
    await session.refresh(group)
    return group


@router.delete("/users/groups/{group_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_superadmin)])
async def delete_group(
    group_id: str,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    await _guard_real_superadmin(await _real_actor(session, actor_id))
    result = await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))
    group = result.scalar_one_or_none()
    if group is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    if group.zabbix_usrgrpid:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Zabbix-synced groups cannot be deleted from SeyalRun — remove the group in Zabbix and re-sync instead",
        )

    name = group.name

    # ZAGroupRole and ZAUserGroupMember are association objects with composite
    # primary keys — same explicit-delete workaround as delete_user/delete_host.
    grouproles_result = await session.execute(select(ZAGroupRole).where(ZAGroupRole.group_id == group_id))
    for row in grouproles_result.scalars().all():
        await session.delete(row)
    members_result = await session.execute(select(ZAUserGroupMember).where(ZAUserGroupMember.group_id == group_id))
    for row in members_result.scalars().all():
        await session.delete(row)

    await session.delete(group)
    await session.flush()
    # A deleted group may have carried a superadmin grant to its last active member.
    await _guard_last_superadmin(session)
    await session.commit()

    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="usergroup.delete",
        resource_type="user_group", resource_id=group_id, details={"name": name},
        result="success",
    )


@router.post("/users/sync-from-zabbix", dependencies=[Depends(require_admin)])
async def sync_users_from_zabbix(
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    """Pull Zabbix usergroups + users into SeyalRun — same upsert-by-Zabbix-id pattern as
    inventory-service's host sync. Groups upsert by zabbix_usrgrpid, users by zabbix_userid.

    Provisions REAL login accounts for new users (a random one-time password each, returned
    once, with a forced change at first login). Sync NEVER touches an EXISTING user's
    password, role, or active flag, with one exception: an account an earlier version created
    with the public shipped default, still waiting for its first password change, gets a
    random one too. Sync NEVER assigns a role automatically — role assignment (direct, or via
    a synced group) stays an explicit, separate admin action.
    Group membership sync is additive only, mirroring host-group sync: it never removes a
    membership an admin set up by hand.
    """
    from .._pwpolicy import DEFAULT_SEED_PASSWORD, generate_initial_password
    from .settings import get_integration_value

    # The answer carries sign-in passwords, and a synced group may already grant any role,
    # so only a real superadmin runs this: the vouched X-User-Role is not enough.
    await _guard_real_superadmin(await _real_actor(session, actor_id))

    integration = await get_integration_value(session)
    zbx_api_url = (integration.get("zabbix_api_url") or "").strip()
    zbx_api_token = (integration.get("zabbix_api_token") or "").strip()
    if not zbx_api_url or not zbx_api_token:
        return {"synced_users": 0, "synced_groups": 0, "skipped": 0,
                "note": "Zabbix API URL/token not configured (set them in Settings → Integration)"}

    api_url = zbx_api_url.rstrip("/") + "/api_jsonrpc.php"
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {zbx_api_token}"}

    async with httpx.AsyncClient(timeout=15) as client:
        gresp = await client.post(api_url, headers=headers, json={
            "jsonrpc": "2.0", "method": "usergroup.get", "id": 1,
            "params": {"output": ["usrgrpid", "name"]},
        })
        gresp.raise_for_status()
        gdata = gresp.json()
        if "error" in gdata:
            raise HTTPException(status_code=502, detail=f"Zabbix API error: {gdata['error'].get('data', gdata['error'])}")

        uresp = await client.post(api_url, headers=headers, json={
            "jsonrpc": "2.0", "method": "user.get", "id": 2,
            "params": {"output": ["userid", "username"], "selectUsrgrps": ["usrgrpid"]},
        })
        uresp.raise_for_status()
        udata = uresp.json()
        if "error" in udata:
            raise HTTPException(status_code=502, detail=f"Zabbix API error: {udata['error'].get('data', udata['error'])}")

    zbx_groups = gdata.get("result", [])
    zbx_users = udata.get("result", [])

    # 1. Upsert usergroups by zabbix_usrgrpid — adopt a same-named existing group rather
    # than duplicate it (matches the host-group sync precedent in inventory-service).
    group_by_zid: dict[str, ZAUserGroup] = {}
    synced_groups = 0
    for zg in zbx_groups:
        result = await session.execute(select(ZAUserGroup).where(ZAUserGroup.zabbix_usrgrpid == zg["usrgrpid"]))
        grp = result.scalar_one_or_none()
        if grp:
            grp.name = zg["name"]
        else:
            existing = await session.execute(select(ZAUserGroup).where(ZAUserGroup.name == zg["name"]))
            grp = existing.scalar_one_or_none()
            if grp:
                grp.zabbix_usrgrpid = zg["usrgrpid"]
            else:
                grp = ZAUserGroup(name=zg["name"], zabbix_usrgrpid=zg["usrgrpid"])
                session.add(grp)
        await session.flush()
        group_by_zid[zg["usrgrpid"]] = grp
        synced_groups += 1

    # 2. Upsert users by zabbix_userid, skipping Zabbix's built-in "guest" pseudo-account.
    # Adopting a same-named existing account (rather than duplicating) also self-heals the
    # separate zabbix_sso plugin, which stores the Zabbix *username* in this same column —
    # syncing corrects it to the real numeric Zabbix userid going forward.
    synced_users, skipped = 0, 0
    new_accounts: list[dict] = []
    seed_admin = get_settings().seed_admin_username  # keeps its documented first-run password
    for zu in zbx_users:
        if zu.get("username") == "guest":
            skipped += 1
            continue
        result = await session.execute(select(ZAUser).where(ZAUser.zabbix_userid == zu["userid"]))
        user = result.scalar_one_or_none()
        if user is None:
            existing = await session.execute(select(ZAUser).where(ZAUser.username == zu["username"]))
            user = existing.scalar_one_or_none()
            if user:
                user.zabbix_userid = zu["userid"]
            else:
                # One random password per account, returned once in this response. A
                # shared literal here meant every synced account could be taken over by
                # anyone who knew the default, until its owner first logged in.
                initial_password = generate_initial_password()
                user = ZAUser(
                    username=zu["username"],
                    display_name=zu["username"],
                    zabbix_userid=zu["userid"],
                    password_hash=hash_password(initial_password),
                    must_change_password=True,
                    is_active=True,
                )
                session.add(user)
                new_accounts.append({"username": zu["username"], "default_password": initial_password})
            await session.flush()
        elif (user.must_change_password and user.username != seed_admin
                and verify_password(DEFAULT_SEED_PASSWORD, user.password_hash)):
            initial_password = generate_initial_password()
            user.password_hash = hash_password(initial_password)
            new_accounts.append({"username": user.username, "default_password": initial_password})

        # 3. Group membership — additive only.
        for zg in (zu.get("usrgrps") or []):
            grp = group_by_zid.get(zg["usrgrpid"])
            if grp is None:
                continue
            link = await session.execute(
                select(ZAUserGroupMember).where(
                    ZAUserGroupMember.user_id == user.id, ZAUserGroupMember.group_id == grp.id,
                )
            )
            if not link.scalar_one_or_none():
                session.add(ZAUserGroupMember(user_id=user.id, group_id=grp.id))
        synced_users += 1

    await session.commit()
    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="user.zabbix_sync", resource_type="user",
        details={"synced_users": synced_users, "synced_groups": synced_groups,
                 "passwords_issued_for": [a["username"] for a in new_accounts]},
        result="success",
    )
    return {
        "synced_users": synced_users, "synced_groups": synced_groups, "skipped": skipped,
        "new_accounts": new_accounts,
    }


@router.get("/users/groups/{group_id}/members", dependencies=[Depends(current_user_id)])
async def get_group_members(group_id: str, session: AsyncSession = Depends(get_session)):
    if (await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))).scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    rows = await session.execute(select(ZAUserGroupMember.user_id).where(ZAUserGroupMember.group_id == group_id))
    return [{"user_id": uid} for (uid,) in rows.all()]


@router.put("/users/groups/{group_id}/members", dependencies=[Depends(require_admin)])
async def set_group_members(
    group_id: str,
    payload: GroupMembersUpdate,
    session: AsyncSession = Depends(get_session),
    actor_role: str = Header(default="user", alias="X-User-Role"),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
):
    result = await session.execute(select(ZAUserGroup).where(ZAUserGroup.id == group_id))
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="group not found")
    actor = await _real_actor(session, actor_id)

    # Membership IS a privilege vector (group→role). If this group grants superadmin,
    # only a superadmin may change who's in it — else an admin could add themselves and
    # inherit superadmin, or remove the last superadmin-granting member and cause lockout.
    sid = await _superadmin_role_id(session)
    grants_super = sid is not None and (await session.execute(
        select(ZAGroupRole).where(ZAGroupRole.group_id == group_id, ZAGroupRole.role_id == sid)
    )).scalar_one_or_none() is not None
    if grants_super and not actor.is_super:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="only a superadmin may change members of a superadmin-granting group")
    # The same for every rank (H-1): the group's roles, and each account whose
    # membership would change (joining or leaving changes that account's roles and
    # the group policies it is under).
    await _guard_group(session, group_id, actor)
    current_members = await _group_member_ids(session, group_id)
    moved = [u for u in dict.fromkeys(list(payload.user_ids) + current_members)
             if (u in payload.user_ids) != (u in current_members)]
    await _guard_users(session, moved, actor, _DENY_MEMBER)

    existing = await session.execute(select(ZAUserGroupMember).where(ZAUserGroupMember.group_id == group_id))
    for member in existing.scalars().all():
        await session.delete(member)
    await session.flush()
    for user_id in dict.fromkeys(payload.user_ids):
        session.add(ZAUserGroupMember(user_id=user_id, group_id=group_id))
    await session.flush()
    await _guard_last_superadmin(session)  # raises 409 → not committed
    await session.commit()
    return {"group_id": group_id, "user_ids": payload.user_ids}
