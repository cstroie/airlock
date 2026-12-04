"""Staff permissions by role (SPEC § 3.2). The only place that maps roles to rights.

``admin`` manages configuration and accounts and sees no patient data unless the same
person also holds another role.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum

from airlock.portal.models import Role


class Perm(StrEnum):
    STAFF_HOME = "staff.home"
    PATIENT_VIEW = "patient.view"
    TICKET_ISSUE = "ticket.issue"
    IDENTITY_DESK = "identity.desk"
    IDENTITY_REMOTE = "identity.remote"
    RESTRICTION_VIEW = "restriction.view"
    RESTRICTION_PLACE = "restriction.place"
    RESTRICTION_LIFT_REQUEST = "restriction.lift_request"
    RESTRICTION_LIFT_APPROVE = "restriction.lift_approve"
    HOLD_MANAGE = "hold.manage"
    RELEASE_EXCEPTION = "release.exception"
    UPLOAD_REVIEW = "upload.review"
    UPLOAD_INGEST = "upload.ingest"
    UPLOAD_LINK = "upload.link"
    ORTHO_REPORT_ATTACH = "ortho_report.attach"
    MEDIA_DESK = "media.desk"
    REQUEST_VIEW = "request.view"
    REQUEST_APPROVE = "request.approve"
    REQUEST_EXTEND = "request.extend"
    THIRD_PARTY_CREATE = "third_party.create"
    THIRD_PARTY_APPROVE = "third_party.approve"
    PROVIDER_ADMIN = "provider.admin"
    INDICATORS_READ = "indicators.read"
    AUDIT_READ = "audit.read"
    STAFF_ADMIN = "staff.admin"
    SETTINGS_ADMIN = "settings.admin"


ROLE_PERMS: dict[Role, frozenset[Perm]] = {
    Role.FRONT_DESK: frozenset(
        {
            Perm.PATIENT_VIEW,
            Perm.TICKET_ISSUE,
            Perm.IDENTITY_DESK,
            Perm.RESTRICTION_VIEW,
            Perm.RESTRICTION_PLACE,
            Perm.RESTRICTION_LIFT_REQUEST,
            Perm.MEDIA_DESK,
            Perm.REQUEST_VIEW,
            Perm.UPLOAD_INGEST,
            Perm.UPLOAD_LINK,
        }
    ),
    Role.VERIFIER: frozenset({Perm.PATIENT_VIEW, Perm.IDENTITY_REMOTE, Perm.RESTRICTION_VIEW}),
    Role.RADIOLOGY: frozenset(
        {
            Perm.PATIENT_VIEW,
            Perm.HOLD_MANAGE,
            Perm.RELEASE_EXCEPTION,
            Perm.UPLOAD_REVIEW,
            Perm.UPLOAD_LINK,
            Perm.ORTHO_REPORT_ATTACH,
            Perm.RESTRICTION_VIEW,
            Perm.REQUEST_VIEW,
            Perm.REQUEST_APPROVE,
            Perm.REQUEST_EXTEND,
        }
    ),
    Role.RELEASE_OFFICER: frozenset({Perm.PATIENT_VIEW, Perm.THIRD_PARTY_CREATE}),
    Role.HEAD: frozenset(
        {
            Perm.PATIENT_VIEW,
            Perm.RESTRICTION_VIEW,
            Perm.RESTRICTION_LIFT_APPROVE,
            Perm.THIRD_PARTY_APPROVE,
            Perm.INDICATORS_READ,
            Perm.REQUEST_VIEW,
            Perm.REQUEST_EXTEND,
        }
    ),
    Role.PROVIDER_ADMIN: frozenset({Perm.PROVIDER_ADMIN, Perm.STAFF_HOME}),
    Role.AUDITOR: frozenset({Perm.AUDIT_READ, Perm.INDICATORS_READ}),
    Role.ADMIN: frozenset({Perm.STAFF_ADMIN, Perm.SETTINGS_ADMIN}),
}

# Every staff member reaches the home page.
for _role in Role:
    ROLE_PERMS[_role] = ROLE_PERMS[_role] | {Perm.STAFF_HOME}


def permissions(roles: Iterable[Role]) -> frozenset[Perm]:
    out: frozenset[Perm] = frozenset()
    for role in roles:
        out |= ROLE_PERMS.get(role, frozenset())
    return out


def roles_with(perm: Perm) -> frozenset[Role]:
    return frozenset(role for role, perms in ROLE_PERMS.items() if perm in perms)
