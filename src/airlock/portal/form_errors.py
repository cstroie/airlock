"""Error code → name of the form control it concerns (WCAG 3.3.1, M11b).

Pages show one error message (``partials/error.html``). When the code names a field here,
the message carries ``data-field``; ``static/js/form-error.js`` then marks that control
``aria-invalid``, ties it to the message with ``aria-describedby`` and adds a link that
moves focus to it. Codes not listed concern the form as a whole (wrong password, limits).
"""

from __future__ import annotations

ERROR_FIELDS: dict[str, str] = {
    "account.bad_email": "email",
    "account.name_invalid": "display_name",
    "account.close_confirm": "understood",
    "account.name_required": "name",
    "account.phone_taken": "phone",
    "exception.bad_category": "category",
    "exception.motivation_required": "motivation",
    "grant.reason_required": "reason",
    "hold.reason_required": "reason",
    "password.mismatch": "confirm",
    "provider.bad_code": "code",
    "provider.bad_email": "email",
    "provider.name_required": "name",
    "release.bad_basis": "legal_basis",
    "release.bad_delivery": "delivery",
    "release.email_required": "email",
    "release.motivation_required": "motivation",
    "release.recipient_required": "recipient_name",
    "remote.bad_patient_key": "patient_key",
    "remote.birth_date_mismatch": "birth_date",
    "request.bad_media": "media",
    "request.bad_variant": "variant",
    "request.too_many_studies": "study[]",
    "staff.bad_username": "username",
    "staff.name_required": "username",
    "staff.totp.invalid": "code",
    "ticket.bad_desk": "desk",
    "ticket.bad_document": "id_document",
    "ticket.bad_phone": "phone",
    "ticket.bad_relation": "relation",
    "ticket.bad_scope": "scope",
    "ticket.receiver_required": "receiver_name",
    "upload.bad_birth_date": "birth",
    "upload.bad_cnp": "id_value",
    "upload.bad_hospital_id": "id_value",
    "upload.bad_id_kind": "id_kind",
    "upload.bad_name": "family",
}


def error_field(code: str | None) -> str | None:
    return ERROR_FIELDS.get(code) if code else None
