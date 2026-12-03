"""Public site: ticket redemption, requester accounts and login, the requester's visits.

Ticket redemption (SPEC § 4.1, method T), on the server-side session:
code + proof of work → SMS to the phone confirmed at the desk → (``phone``) →
new account, or the password of the account that already owns that phone → ``mfa``
with a visit grant. Login: phone + password → SMS code → ``mfa``.
The session token is replaced whenever the level changes.
"""

from __future__ import annotations

import time
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, ratelimit
from airlock.portal.access.deps import RequesterContext, client_ip, public, requester
from airlock.portal.crypto import hash_password, password_problems, verify_password
from airlock.portal.database import DB
from airlock.portal.models import AccountRecovery, Requester, Ticket, WebSession
from airlock.portal.services import otp, passkeys, recovery, requesters, retrieval, tickets
from airlock.portal.services.codes import mask_phone, normalise_phone, pow_challenge, pow_ok, ticket_key
from airlock.portal.services.errors import RuleViolation
from airlock.portal.sessions import AuthLevel, Sessions
from airlock.portal.templating import render
from airlock.shared.db import utcnow

router = APIRouter()

PreLogin = Annotated[WebSession | None, Depends(public(session_csrf=True))]
Account = Annotated[RequesterContext, Depends(requester())]
CodeCells = Annotated[list[str], Form(alias="code[]")]

TICKET_PER_IP = ratelimit.Limit(10, timedelta(hours=1))


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _sessions(request: Request) -> Sessions:
    sessions: Sessions = request.app.state.sessions
    return sessions


def _key(request: Request) -> bytes:
    return ticket_key(_settings(request).ticket_key.get_secret_value())


def _locale(request: Request) -> str:
    locale: str = request.scope.get("state", {}).get("locale", "ro")
    return locale


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _ua(request: Request) -> str | None:
    return request.headers.get("user-agent")


def _who(ctx: RequesterContext) -> dict[str, str]:
    return {"name": ctx.requester.display_name, "csrf": ctx.session.csrf_token}


def _ensure_session(request: Request, db: Session, ws: WebSession | None) -> tuple[WebSession, str | None]:
    if ws is not None:
        return ws, None
    return _sessions(request).start(db, ip=client_ip(request))


def _joined(cells: list[str]) -> str:
    return "".join(c.strip() for c in cells[:16])[:16]


def _message(request: Request, title: str, text: str, status_code: int) -> HTMLResponse:
    return render(request, "message.html", status_code=status_code, title=title, text=text, who=None)


# -- home and ticket entry -----------------------------------------------------------------------


def _home(
    request: Request, db: Session, ws: WebSession | None, *, error: str | None = None, status_code: int = 200
) -> Response:
    ws, token = _ensure_session(request, db, ws)
    settings = _settings(request)
    challenge = (
        pow_challenge(_key(request), ws.id, ws.pow_seq, settings.pow_bits, int(time.time()))
        if settings.pow_bits
        else ""
    )
    response = render(
        request,
        "home.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        pow=challenge,
        error=error,
        who=None,
    )
    if token:
        _sessions(request).set_cookie(response, token)
    return response


@router.get("/", name="home", response_class=HTMLResponse)
def home(request: Request, db: DB, ws: PreLogin) -> Response:
    if ws is not None and ws.auth_level == AuthLevel.MFA:
        return _see_other(str(request.url_for("visits")))
    return _home(request, db, ws)


@router.post("/ticket", name="ticket_start")
def ticket_start(
    request: Request,
    db: DB,
    ws: PreLogin,
    code: CodeCells,
    pow_value: Annotated[str, Form(alias="pow", max_length=128)] = "",
    pow_nonce: Annotated[str, Form(max_length=32)] = "",
    website: Annotated[str, Form(max_length=200)] = "",  # honeypot: people never see it
) -> Response:
    assert ws is not None  # the CSRF check needs a session
    ip = client_ip(request) or "-"
    settings = _settings(request)
    proof = not settings.pow_bits or pow_ok(
        _key(request), ws.id, ws.pow_seq, pow_value, pow_nonce, now=int(time.time())
    )
    ws.pow_seq += 1  # each challenge counts once, solved or not
    if website or not proof:
        return _home(request, db, ws, error="ticket.check_failed", status_code=400)
    if not ratelimit.hit(db, f"ticket-ip:{ip}", TICKET_PER_IP):
        return _home(request, db, ws, error="ticket.too_many", status_code=429)
    ticket = tickets.find(db, _key(request), _joined(code))
    if ticket is None:
        rec = recovery.find(db, _key(request), _joined(code))
        if rec is not None:
            return _recovery_start(request, db, ws, rec)
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="ticket.code_wrong",
            ip=ip,
            user_agent=_ua(request),
        )
        return _home(request, db, ws, error="ticket.invalid", status_code=400)
    try:
        challenge = otp.send(
            db,
            purpose="ticket",
            subject_key=f"ticket:{ticket.id}",
            phone=ticket.phone_e164,
            locale=_locale(request),
            settings=settings,
        )
    except RuleViolation as exc:
        return _home(request, db, ws, error=exc.code, status_code=429)
    ws.pending_ticket_id, ws.otp_challenge_id = ticket.id, challenge.id
    return _see_other(str(request.url_for("ticket_sms")))


def _pending_ticket(db: Session, ws: WebSession | None, level: str) -> Ticket | None:
    if ws is None or ws.auth_level != level or ws.pending_ticket_id is None:
        return None
    ticket = db.get(Ticket, ws.pending_ticket_id)
    return ticket if ticket is not None and tickets.redeemable(ticket) else None


def _sms_page(
    request: Request, db: Session, ws: WebSession, ticket: Ticket, error: str | None, status_code: int = 200
) -> HTMLResponse:
    return render(
        request,
        "ticket_sms.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        error=error,
        phone=mask_phone(ticket.phone_e164),
        ticket=ticket,
        wait=otp.resend_wait(db, ws.otp_challenge_id),
        who=None,
    )


@router.get("/ticket/sms", name="ticket_sms", response_class=HTMLResponse)
def ticket_sms_form(request: Request, db: DB, ws: PreLogin) -> Response:
    ticket = _pending_ticket(db, ws, AuthLevel.NONE)
    if ticket is None or ws is None:
        return _see_other(str(request.url_for("home")))
    return _sms_page(request, db, ws, ticket, None)


@router.post("/ticket/sms", name="ticket_sms_post")
def ticket_sms(request: Request, db: DB, ws: PreLogin, code: CodeCells) -> Response:
    ticket = _pending_ticket(db, ws, AuthLevel.NONE)
    if ticket is None or ws is None:
        return _see_other(str(request.url_for("home")))
    if not otp.check(db, ws.otp_challenge_id, _joined(code), purpose="ticket"):
        if tickets.wrong_code(db, ticket, client_ip(request)):
            ws.pending_ticket_id = ws.otp_challenge_id = None
            return _message(request, "ticket.locked.title", "ticket.locked.text", 400)
        return _sms_page(request, db, ws, ticket, "sms.invalid", 400)
    owner = requesters.by_phone(db, ticket.phone_e164)
    _ws, token = _sessions(request).elevate(
        db,
        ws,
        subject_id=owner.id if owner is not None and owner.active else None,
        auth_level=AuthLevel.PHONE,
        ip=client_ip(request),
        pending_ticket_id=ticket.id,
    )
    response = _see_other(str(request.url_for("ticket_account")))
    _sessions(request).set_cookie(response, token)
    return response


@router.post("/ticket/sms/resend", name="ticket_sms_resend")
def ticket_sms_resend(request: Request, db: DB, ws: PreLogin) -> Response:
    ticket = _pending_ticket(db, ws, AuthLevel.NONE)
    if ticket is None or ws is None:
        return _see_other(str(request.url_for("home")))
    if otp.resend_wait(db, ws.otp_challenge_id) == 0:
        try:
            challenge = otp.send(
                db,
                purpose="ticket",
                subject_key=f"ticket:{ticket.id}",
                phone=ticket.phone_e164,
                locale=_locale(request),
                settings=_settings(request),
            )
        except RuleViolation as exc:
            return _sms_page(request, db, ws, ticket, exc.code, 429)
        ws.otp_challenge_id = challenge.id
    return _see_other(str(request.url_for("ticket_sms")))


# -- account for the ticket ------------------------------------------------------------------------


def _account_page(
    request: Request,
    ws: WebSession,
    ticket: Ticket,
    owner: Requester | None,
    *,
    error: str | None = None,
    status_code: int = 200,
    form: dict[str, str] | None = None,
) -> HTMLResponse:
    return render(
        request,
        "ticket_account.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        error=error,
        existing=owner is not None,
        phone=mask_phone(ticket.phone_e164),
        form=form or {"name": ticket.receiver_name, "email": ""},
        who=None,
    )


def _owner(db: Session, ws: WebSession) -> Requester | None:
    owner = db.get(Requester, ws.subject_id) if ws.subject_id else None
    return owner if owner is not None and owner.active else None


@router.get("/ticket/account", name="ticket_account", response_class=HTMLResponse)
def ticket_account_form(request: Request, db: DB, ws: PreLogin) -> Response:
    ticket = _pending_ticket(db, ws, AuthLevel.PHONE)
    if ticket is None or ws is None:
        return _see_other(str(request.url_for("home")))
    return _account_page(request, ws, ticket, _owner(db, ws))


@router.post("/ticket/account", name="ticket_account_post")
def ticket_account(
    request: Request,
    db: DB,
    ws: PreLogin,
    password: Annotated[str, Form(max_length=256)],
    confirm: Annotated[str, Form(max_length=256)] = "",
    name: Annotated[str, Form(max_length=200)] = "",
    email: Annotated[str, Form(max_length=254)] = "",
) -> Response:
    ticket = _pending_ticket(db, ws, AuthLevel.PHONE)
    if ticket is None or ws is None:
        return _see_other(str(request.url_for("home")))
    ip = client_ip(request)
    owner = _owner(db, ws)
    settings = _settings(request)
    form = {"name": name, "email": email}
    account: Requester | None = None
    if owner is not None:
        key = f"login-r:{owner.id}:{ip}"
        if ratelimit.locked_until(db, key):
            return _account_page(request, ws, ticket, owner, error="login.locked", status_code=429)
        if not verify_password(owner.password_hash, password):
            ratelimit.failure(db, key, ratelimit.LOGIN)
            return _account_page(request, ws, ticket, owner, error="login.invalid", status_code=401)
        ratelimit.success(db, key)
        account = owner
    elif password != confirm:
        return _account_page(request, ws, ticket, None, error="password.mismatch", status_code=400, form=form)
    try:
        with db.begin_nested():  # account and grant together, or neither
            if account is None:
                account = requesters.create(
                    db,
                    display_name=name,
                    phone=ticket.phone_e164,
                    email=email,
                    password=password,
                    locale=_locale(request),
                    ip=ip,
                )
            tickets.redeem(db, ticket, account, tz=settings.timezone, ip=ip)
    except RuleViolation as exc:
        if exc.code.startswith(("password.", "account.")):
            return _account_page(request, ws, ticket, owner, error=exc.code, status_code=400, form=form)
        _sessions(request).end(db, ws)
        response = _message(request, "ticket.refused.title", exc.code, 403)
        _sessions(request).clear_cookie(response)
        return response
    return _complete_login(request, db, ws, account)


def _complete_login(request: Request, db: Session, ws: WebSession, account: Requester) -> Response:
    _ws, token = _sessions(request).elevate(
        db, ws, subject_id=account.id, auth_level=AuthLevel.MFA, ip=client_ip(request)
    )
    account.last_login_at = utcnow()
    audit.record(
        db,
        actor_type="requester",
        actor_id=account.id,
        action="requester.login",
        ip=client_ip(request),
        user_agent=_ua(request),
    )
    response = _see_other(str(request.url_for("visits")))
    _sessions(request).set_cookie(response, token)
    return response


# -- account recovery (desk code, SPEC § 4.2) ------------------------------------------------------


def _recovery_start(request: Request, db: Session, ws: WebSession, rec: AccountRecovery) -> Response:
    try:
        challenge = otp.send(
            db,
            purpose="recover",
            subject_key=f"recovery:{rec.id}",
            phone=rec.phone_e164,
            locale=_locale(request),
            settings=_settings(request),
        )
    except RuleViolation as exc:
        return _home(request, db, ws, error=exc.code, status_code=429)
    ws.pending_recovery_id, ws.otp_challenge_id = rec.id, challenge.id
    return _see_other(str(request.url_for("recover")))


def _pending_recovery(db: Session, ws: WebSession | None) -> AccountRecovery | None:
    if ws is None or ws.auth_level != AuthLevel.NONE or ws.pending_recovery_id is None:
        return None
    rec = db.get(AccountRecovery, ws.pending_recovery_id)
    return rec if rec is not None and recovery.usable(rec) else None


def _recover_page(
    request: Request,
    db: Session,
    ws: WebSession,
    rec: AccountRecovery,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    return render(
        request,
        "recover.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        error=error,
        phone=mask_phone(rec.phone_e164),
        wait=otp.resend_wait(db, ws.otp_challenge_id),
        who=None,
    )


@router.get("/recover", name="recover", response_class=HTMLResponse)
def recover_form(request: Request, db: DB, ws: PreLogin) -> Response:
    rec = _pending_recovery(db, ws)
    if rec is None or ws is None:
        return _see_other(str(request.url_for("home")))
    return _recover_page(request, db, ws, rec)


@router.post("/recover", name="recover_post")
def recover(
    request: Request,
    db: DB,
    ws: PreLogin,
    code: CodeCells,
    password: Annotated[str, Form(max_length=256)],
    confirm: Annotated[str, Form(max_length=256)],
) -> Response:
    rec = _pending_recovery(db, ws)
    if rec is None or ws is None:
        return _see_other(str(request.url_for("home")))
    ip = client_ip(request)
    # The password first: a rejected password must not use up the SMS code.
    problem = "password.mismatch" if password != confirm else recovery.password_problem(db, rec, password)
    if problem:
        return _recover_page(request, db, ws, rec, problem, 400)
    if not otp.check(db, ws.otp_challenge_id, _joined(code), purpose="recover"):
        if recovery.wrong_code(db, rec, ip):
            ws.pending_recovery_id = ws.otp_challenge_id = None
            return _message(request, "recovery.locked.title", "recovery.locked.text", 400)
        return _recover_page(request, db, ws, rec, "sms.invalid", 400)
    try:
        account = recovery.complete(db, rec, password, ip=ip)
    except RuleViolation as exc:
        return _recover_page(request, db, ws, rec, exc.code, 400)
    _sessions(request).end_all(db, account.id)  # every other device is signed out
    return _complete_login(request, db, ws, account)


@router.post("/recover/resend", name="recover_resend")
def recover_resend(request: Request, db: DB, ws: PreLogin) -> Response:
    rec = _pending_recovery(db, ws)
    if rec is None or ws is None:
        return _see_other(str(request.url_for("home")))
    if otp.resend_wait(db, ws.otp_challenge_id) == 0:
        try:
            challenge = otp.send(
                db,
                purpose="recover",
                subject_key=f"recovery:{rec.id}",
                phone=rec.phone_e164,
                locale=_locale(request),
                settings=_settings(request),
            )
        except RuleViolation as exc:
            return _recover_page(request, db, ws, rec, exc.code, 429)
        ws.otp_challenge_id = challenge.id
    return _see_other(str(request.url_for("recover")))


# -- login -----------------------------------------------------------------------------------------


def _login_page(
    request: Request,
    db: Session,
    ws: WebSession | None,
    *,
    error: str | None = None,
    status_code: int = 200,
    phone: str = "",
) -> Response:
    ws, token = _ensure_session(request, db, ws)
    response = render(
        request, "login.html", status_code=status_code, csrf=ws.csrf_token, error=error, phone=phone, who=None
    )
    if token:
        _sessions(request).set_cookie(response, token)
    return response


@router.get("/login", name="login", response_class=HTMLResponse)
def login_form(request: Request, db: DB, ws: PreLogin) -> Response:
    if ws is not None and ws.auth_level == AuthLevel.MFA:
        return _see_other(str(request.url_for("visits")))
    return _login_page(request, db, ws)


@router.post("/login", name="login_post")
def login(
    request: Request,
    db: DB,
    ws: PreLogin,
    phone: Annotated[str, Form(max_length=32)],
    password: Annotated[str, Form(max_length=256)],
) -> Response:
    ip = client_ip(request) or "-"
    settings = _settings(request)
    number = normalise_phone(phone, settings.sms_allowed_prefixes) or phone.strip()[:32]
    key = f"login-r:{number}:{ip}"
    if ratelimit.locked_until(db, key) or not ratelimit.hit(
        db, f"login-r-acct:{number}", ratelimit.LOGIN_ACCOUNT
    ):
        return _login_page(request, db, ws, error="login.locked", status_code=429, phone=phone)
    account = requesters.by_phone(db, number)
    ok = verify_password(account.password_hash if account else None, password)
    if not ok or account is None or not account.active:
        ratelimit.failure(db, key, ratelimit.LOGIN)
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="requester.login_failed",
            ip=ip,
            user_agent=_ua(request),
        )
        return _login_page(request, db, ws, error="login.invalid", status_code=401, phone=phone)
    ratelimit.success(db, key)
    new_ws, token = _sessions(request).elevate(
        db, ws, subject_id=account.id, auth_level=AuthLevel.PASSWORD, ip=ip
    )
    # A passkey or the authenticator app, when the person set one up (D49); else the SMS code.
    response: Response
    if passkeys.keys(db, "requester", account.id):
        response = _see_other(str(request.url_for("login_key")))
    elif account.totp_secret_enc is not None:
        response = _see_other(str(request.url_for("login_totp")))
    else:
        response = send_login_sms(request, db, new_ws, account)
    _sessions(request).set_cookie(response, token)
    return response


def send_login_sms(request: Request, db: Session, ws: WebSession, account: Requester) -> Response:
    try:
        challenge = otp.send(
            db,
            purpose="login",
            subject_key=f"requester:{account.id}",
            phone=account.phone_e164,
            locale=account.locale,
            settings=_settings(request),
        )
        ws.otp_challenge_id = challenge.id
    except RuleViolation as exc:
        return _login_sms_page(request, db, ws, account, exc.code, 429)
    return _see_other(str(request.url_for("login_sms")))


def _pending_login(db: Session, ws: WebSession | None) -> Requester | None:
    if ws is None or ws.auth_level != AuthLevel.PASSWORD or ws.subject_id is None:
        return None
    account = db.get(Requester, ws.subject_id)
    return account if account is not None and account.active else None


def _login_sms_page(
    request: Request,
    db: Session,
    ws: WebSession,
    account: Requester,
    error: str | None,
    status_code: int = 200,
) -> HTMLResponse:
    return render(
        request,
        "login_sms.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        error=error,
        phone=mask_phone(account.phone_e164 or "0000"),
        wait=otp.resend_wait(db, ws.otp_challenge_id),
        who=None,
    )


@router.get("/login/sms", name="login_sms", response_class=HTMLResponse)
def login_sms_form(request: Request, db: DB, ws: PreLogin) -> Response:
    account = _pending_login(db, ws)
    if account is None or ws is None:
        return _see_other(str(request.url_for("login")))
    return _login_sms_page(request, db, ws, account, None)


@router.post("/login/sms", name="login_sms_post")
def login_sms(request: Request, db: DB, ws: PreLogin, code: CodeCells) -> Response:
    account = _pending_login(db, ws)
    if account is None or ws is None:
        return _see_other(str(request.url_for("login")))
    key = f"otp-r:{account.id}"
    if ratelimit.locked_until(db, key):
        _sessions(request).end(db, ws)
        response = _see_other(str(request.url_for("login")))
        _sessions(request).clear_cookie(response)
        return response
    if not otp.check(db, ws.otp_challenge_id, _joined(code), purpose="login"):
        ratelimit.failure(db, key, ratelimit.TOTP)
        return _login_sms_page(request, db, ws, account, "sms.invalid", 401)
    ratelimit.success(db, key)
    return _complete_login(request, db, ws, account)


@router.post("/login/sms/resend", name="login_sms_resend")
def login_sms_resend(request: Request, db: DB, ws: PreLogin) -> Response:
    account = _pending_login(db, ws)
    if account is None or ws is None:
        return _see_other(str(request.url_for("login")))
    if otp.resend_wait(db, ws.otp_challenge_id) == 0:
        try:
            challenge = otp.send(
                db,
                purpose="login",
                subject_key=f"requester:{account.id}",
                phone=account.phone_e164,
                locale=account.locale,
                settings=_settings(request),
            )
        except RuleViolation as exc:
            return _login_sms_page(request, db, ws, account, exc.code, 429)
        ws.otp_challenge_id = challenge.id
    return _see_other(str(request.url_for("login_sms")))


@router.post("/logout", name="logout")
def logout(request: Request, db: DB, ctx: Account) -> Response:
    _sessions(request).end(db, ctx.session)
    audit.record(
        db,
        actor_type="requester",
        actor_id=ctx.requester.id,
        action="requester.logout",
        ip=client_ip(request),
    )
    response = _see_other(str(request.url_for("home")))
    _sessions(request).clear_cookie(response)
    return response


# -- the requester's pages -------------------------------------------------------------------------


@router.get("/visits", name="visits", response_class=HTMLResponse)
def visits(request: Request, db: DB, ctx: Account) -> HTMLResponse:
    settings = _settings(request)
    views = requesters.visible(
        db, ctx.requester.id, now=utcnow(), tz=settings.timezone, window_years=settings.window_years
    )
    audit.record(
        db,
        actor_type="requester",
        actor_id=ctx.requester.id,
        action="requester.visits_view",
        ip=client_ip(request),
        details={"patients": [str(v.patient.id) for v in views]},
    )
    return render(
        request,
        "visits.html",
        views=views,
        short_name=requesters.short_name,
        requestable=retrieval.REQUESTABLE,
        my_requests=retrieval.for_requester(db, ctx.requester.id, limit=20),
        account=ctx.requester,
        who=_who(ctx),
    )


@router.get("/email/verify", name="email_verify", response_class=HTMLResponse)
def email_verify(request: Request, db: DB, _ws: PreLogin, t: str = "") -> HTMLResponse:
    ok = requesters.verify_email(db, t[:100]) is not None
    if ok:
        return _message(request, "email.verified.title", "email.verified.text", 200)
    return _message(request, "email.invalid.title", "email.invalid.text", 400)


# -- the requester's account (SPEC § 4.2) ------------------------------------------------------------


def _account_settings(
    request: Request,
    ctx: RequesterContext,
    *,
    section: str | None = None,
    error: str | None = None,
    done: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    account = ctx.requester
    return render(
        request,
        "account.html",
        status_code=status_code,
        account=account,
        phone=mask_phone(account.phone_e164) if account.phone_e164 else "—",
        section=section,
        error=error,
        done=done,
        who=_who(ctx),
    )


def _password_ok(request: Request, db: Session, ctx: RequesterContext, password: str) -> str | None:
    """None when the password is right; else the error code. Shares the login lockout."""
    key = f"login-r:{ctx.requester.id}:{client_ip(request)}"
    if ratelimit.locked_until(db, key):
        return "login.locked"
    if not verify_password(ctx.requester.password_hash, password):
        ratelimit.failure(db, key, ratelimit.LOGIN)
        return "login.invalid"
    ratelimit.success(db, key)
    return None


@router.get("/account", name="account", response_class=HTMLResponse)
def account_page(request: Request, ctx: Account) -> HTMLResponse:
    return _account_settings(request, ctx)


@router.post("/account/email", name="account_email")
def account_email(
    request: Request, db: DB, ctx: Account, email: Annotated[str, Form(max_length=254)]
) -> Response:
    address = email.strip().lower()
    if not requesters.EMAIL_RE.fullmatch(address):
        return _account_settings(request, ctx, section="email", error="account.bad_email", status_code=400)
    requesters.start_email_verification(db, ctx.requester, address)
    audit.record(
        db,
        actor_type="requester",
        actor_id=ctx.requester.id,
        action="account.email_change",
        ip=client_ip(request),
    )
    return _account_settings(request, ctx, done="account.page.email_sent")


@router.post("/account/password", name="account_password")
def account_password(
    request: Request,
    db: DB,
    ctx: Account,
    current: Annotated[str, Form(max_length=256)],
    password: Annotated[str, Form(max_length=256)],
    confirm: Annotated[str, Form(max_length=256)],
) -> Response:
    def again(code: str, status_code: int = 400) -> HTMLResponse:
        return _account_settings(request, ctx, section="password", error=code, status_code=status_code)

    wrong = _password_ok(request, db, ctx, current)
    if wrong:
        return again(wrong, 429 if wrong == "login.locked" else 401)
    if password != confirm:
        return again("password.mismatch")
    account = ctx.requester
    problems = password_problems(
        password,
        context=(
            *account.display_name.split(),
            (account.phone_e164 or "")[-6:],
            (account.email or "").split("@")[0],
        ),
    )
    if problems:
        return again(problems[0])
    account.password_hash = hash_password(password)
    _sessions(request).end_all(db, account.id)
    audit.record(
        db,
        actor_type="requester",
        actor_id=account.id,
        action="account.password_change",
        ip=client_ip(request),
    )
    _ws, token = _sessions(request).start(
        db, subject_id=account.id, auth_level=AuthLevel.MFA, ip=client_ip(request)
    )
    response = _see_other(str(request.url_for("account")))
    _sessions(request).set_cookie(response, token)
    return response


@router.post("/account/close", name="account_close")
def account_close(
    request: Request,
    db: DB,
    ctx: Account,
    password: Annotated[str, Form(max_length=256)],
    understood: Annotated[str, Form(max_length=1)] = "",
) -> Response:
    wrong = _password_ok(request, db, ctx, password)
    if wrong:
        return _account_settings(
            request, ctx, section="close", error=wrong, status_code=429 if wrong == "login.locked" else 401
        )
    if not understood:
        return _account_settings(
            request, ctx, section="close", error="account.close_confirm", status_code=400
        )
    account_id = ctx.requester.id
    recovery.close(db, ctx.requester, ip=client_ip(request))
    _sessions(request).end_all(db, account_id)
    response = _message(request, "account.closed.title", "account.closed.text", 200)
    _sessions(request).clear_cookie(response)
    return response
