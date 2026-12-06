-- Airlock portal: one MariaDB account per process (ADR 0017, SECURITY § 5).
--
-- Authentication is unix_socket: the database account has the same name as the Unix user
-- the process runs as, so no database password exists anywhere on disk. Connect with
--   mariadb+pymysql://airlock-public@localhost/airlock?unix_socket=/run/mysqld/mysqld.sock
--
-- Run as the MariaDB root user AFTER `alembic upgrade head` (table-level grants need the
-- tables), and again after any migration that adds a table. Idempotent.
--
-- The rule that matters most: no web account may UPDATE or DELETE audit_log. The chain
-- (portal/audit.py) detects tampering; these grants prevent it from the web tier.

CREATE DATABASE IF NOT EXISTS airlock CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci;

CREATE USER IF NOT EXISTS 'airlock-migrate'@'localhost'   IDENTIFIED VIA unix_socket;
CREATE USER IF NOT EXISTS 'airlock-admin'@'localhost'     IDENTIFIED VIA unix_socket;
CREATE USER IF NOT EXISTS 'airlock-public'@'localhost'    IDENTIFIED VIA unix_socket;
CREATE USER IF NOT EXISTS 'airlock-staff'@'localhost'     IDENTIFIED VIA unix_socket;
CREATE USER IF NOT EXISTS 'airlock-bridgeapi'@'localhost' IDENTIFIED VIA unix_socket;
CREATE USER IF NOT EXISTS 'airlock-backup'@'localhost'    IDENTIFIED VIA unix_socket;

-- Schema owner: used only by `alembic upgrade` during a deployment.
GRANT ALL PRIVILEGES ON airlock.* TO 'airlock-migrate'@'localhost';

-- Backups: consistent dump with --single-transaction; reads everything, writes nothing.
GRANT SELECT, SHOW VIEW, TRIGGER, LOCK TABLES, EVENT ON airlock.* TO 'airlock-backup'@'localhost';
GRANT BINLOG MONITOR, RELOAD ON *.* TO 'airlock-backup'@'localhost';

-- Audit log, all writers: append and read only. audit_head is the locked chain tip.
GRANT SELECT, INSERT ON airlock.audit_log  TO 'airlock-public'@'localhost', 'airlock-staff'@'localhost',
                                              'airlock-bridgeapi'@'localhost', 'airlock-admin'@'localhost';
GRANT SELECT, UPDATE ON airlock.audit_head TO 'airlock-public'@'localhost', 'airlock-staff'@'localhost',
                                              'airlock-bridgeapi'@'localhost', 'airlock-admin'@'localhost';

-- Sessions and rate counters: owned by the web processes.
GRANT SELECT, INSERT, UPDATE, DELETE ON airlock.web_session  TO 'airlock-public'@'localhost', 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON airlock.rate_counter TO 'airlock-public'@'localhost', 'airlock-staff'@'localhost';

-- Public vhost: requesters manage their own account; everything clinical is read-only.
GRANT SELECT, INSERT, UPDATE ON airlock.requester TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.patient           TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.study             TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.access_grant      TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.grant_accession   TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.restriction       TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.study_hold        TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.release_exception TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT ON airlock.job       TO 'airlock-public'@'localhost';

-- Staff vhost: decisions about access. M15 (SPEC D98): administrators create accounts and edit roles from the
-- staff site (permission staff.admin, fresh password check, audited), so this account may write both tables.
GRANT SELECT, INSERT, UPDATE ON airlock.staff TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, DELETE ON airlock.staff_role TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.requester         TO 'airlock-staff'@'localhost';
GRANT SELECT ON airlock.patient                           TO 'airlock-staff'@'localhost';
GRANT SELECT ON airlock.study                             TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.access_grant      TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT ON airlock.grant_accession           TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.restriction       TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.study_hold        TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.release_exception TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT ON airlock.job                       TO 'airlock-staff'@'localhost';

-- Bridge API vhost: catalogue sync from the internal bridge and the job queue.
GRANT SELECT, INSERT, UPDATE ON airlock.patient TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.study   TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.job     TO 'airlock-bridgeapi'@'localhost';

-- airlock-admin CLI (console on the portal host): staff accounts and housekeeping.
GRANT SELECT, INSERT, UPDATE ON airlock.staff        TO 'airlock-admin'@'localhost';
GRANT SELECT, INSERT, DELETE ON airlock.staff_role   TO 'airlock-admin'@'localhost';
GRANT SELECT, DELETE ON airlock.web_session          TO 'airlock-admin'@'localhost';

-- M2: bridge channel. Nonces of signed requests (replay guard), purged by airlock-admin.
GRANT SELECT, INSERT ON airlock.bridge_nonce TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, DELETE ON airlock.bridge_nonce TO 'airlock-admin'@'localhost';
-- Metrics (counts only) read by the bridge API process.
GRANT SELECT ON airlock.web_session  TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT ON airlock.rate_counter TO 'airlock-bridgeapi'@'localhost';
-- Nightly reconcile scheduling (airlock-admin schedule-reconcile).
GRANT SELECT ON airlock.patient       TO 'airlock-admin'@'localhost';
GRANT SELECT ON airlock.access_grant  TO 'airlock-admin'@'localhost';
GRANT SELECT, INSERT ON airlock.job   TO 'airlock-admin'@'localhost';

-- M3: tickets, SMS codes, notifications.
CREATE USER IF NOT EXISTS 'airlock-notify'@'localhost' IDENTIFIED VIA unix_socket;
-- Staff issues and revokes tickets; reads requesters to check restrictions by phone.
GRANT SELECT, INSERT, UPDATE ON airlock.ticket   TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT ON airlock.ticket_accession TO 'airlock-staff'@'localhost';
-- Public redeems tickets: visit grants, SMS codes, queued messages (no gateway credentials).
GRANT SELECT, UPDATE ON airlock.ticket            TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.ticket_accession          TO 'airlock-public'@'localhost';
GRANT INSERT ON airlock.access_grant              TO 'airlock-public'@'localhost';
GRANT INSERT ON airlock.grant_accession           TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.otp_challenge TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT ON airlock.notification      TO 'airlock-public'@'localhost';
-- Sender process: reads due messages, marks them sent and wipes their parameters.
GRANT SELECT, UPDATE ON airlock.notification TO 'airlock-notify'@'localhost';
-- Housekeeping: expired SMS codes and old delivered messages.
GRANT SELECT, DELETE ON airlock.otp_challenge TO 'airlock-admin'@'localhost';
GRANT SELECT, DELETE ON airlock.notification  TO 'airlock-admin'@'localhost';
-- Metrics (counts only).
GRANT SELECT ON airlock.ticket       TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT ON airlock.notification TO 'airlock-bridgeapi'@'localhost';

-- M4: release and retrieval.
-- Public: requests, file metadata and download counters; reads holds, exceptions, reports.
GRANT SELECT, INSERT, UPDATE ON airlock.retrieval_request TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT ON airlock.request_study             TO 'airlock-public'@'localhost';
GRANT SELECT, UPDATE ON airlock.pack                      TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.preview                           TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.report_file                       TO 'airlock-public'@'localhost';
-- Staff: decisions, extensions, desk requests, orthopedic reports.
GRANT SELECT, INSERT, UPDATE ON airlock.retrieval_request TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT ON airlock.request_study             TO 'airlock-staff'@'localhost';
GRANT SELECT, UPDATE ON airlock.pack                      TO 'airlock-staff'@'localhost';
GRANT SELECT ON airlock.preview                           TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.report_file       TO 'airlock-staff'@'localhost';
GRANT UPDATE ON airlock.study                             TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT ON airlock.notification              TO 'airlock-staff'@'localhost';
-- Bridge API: deliveries, readiness, failures, withdrawal cancels requests.
GRANT SELECT, UPDATE ON airlock.retrieval_request         TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT ON airlock.request_study                     TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.pack              TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.preview           TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.report_file       TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT ON airlock.requester                         TO 'airlock-bridgeapi'@'localhost';
GRANT INSERT ON airlock.notification                      TO 'airlock-bridgeapi'@'localhost';
-- Housekeeping: expiry and purge of packs and previews.
GRANT SELECT, UPDATE ON airlock.retrieval_request         TO 'airlock-admin'@'localhost';
GRANT SELECT, UPDATE ON airlock.pack                      TO 'airlock-admin'@'localhost';
GRANT SELECT, UPDATE ON airlock.preview                   TO 'airlock-admin'@'localhost';

-- M5a: desk verification, recovery, closure.
-- Staff issues recovery codes; public redeems them and closes accounts (revokes the
-- holder's own grants, cancels the holder's open requests).
GRANT SELECT, INSERT, UPDATE ON airlock.account_recovery TO 'airlock-staff'@'localhost';
GRANT SELECT, UPDATE ON airlock.account_recovery         TO 'airlock-public'@'localhost';
GRANT UPDATE ON airlock.access_grant                     TO 'airlock-public'@'localhost';

-- M5b: identity documents sent from home (method R). Public writes sealed documents it
-- cannot read; staff (verifier) reads, decides and deletes them.
GRANT SELECT, INSERT, UPDATE, DELETE ON airlock.identity_submission TO 'airlock-public'@'localhost';
GRANT INSERT, DELETE ON airlock.identity_document                   TO 'airlock-public'@'localhost';
GRANT SELECT (id, submission_id, kind, content_type, size, created_at) ON airlock.identity_document TO 'airlock-public'@'localhost';
GRANT SELECT, UPDATE ON airlock.identity_submission                 TO 'airlock-staff'@'localhost';
GRANT SELECT, DELETE ON airlock.identity_document                   TO 'airlock-staff'@'localhost';

-- Third-party release (M5c, SPEC § 9). The supporting document (document_enc, deferred in
-- the ORM) is staff-only; the public site updates only the PIN fields, the bridge API sets the link when the pack arrives.
GRANT SELECT, INSERT, UPDATE ON airlock.third_party_release TO 'airlock-staff'@'localhost';
GRANT SELECT (id, request_id, recipient_kind, recipient_institution, recipient_person, recipient_email, recipient_phone, legal_basis, motivation, document_type, document_size, delivery, confidential, needs_approval, locale, created_by, created_at, approved_by, approved_at, token_hash, pin_hash, pin_attempts, locked_at, link_sent_at, opened_at) ON airlock.third_party_release TO 'airlock-public'@'localhost';
GRANT UPDATE (pin_attempts, locked_at, opened_at) ON airlock.third_party_release TO 'airlock-public'@'localhost';
GRANT SELECT (id, request_id, recipient_kind, recipient_institution, recipient_person, recipient_email, recipient_phone, legal_basis, motivation, document_type, document_size, delivery, confidential, needs_approval, locale, created_by, created_at, approved_by, approved_at, token_hash, pin_hash, pin_attempts, locked_at, link_sent_at, opened_at) ON airlock.third_party_release TO 'airlock-bridgeapi'@'localhost';
GRANT UPDATE (token_hash, pin_hash, link_sent_at) ON airlock.third_party_release TO 'airlock-bridgeapi'@'localhost';

-- M6a: uploads (SPEC § 10). The public site creates and fills uploads (patients, provider
-- links); staff ingest CDs and manage links; the bridge API reads scanned files and
-- records results; the admin account scans and expires them.
GRANT SELECT, INSERT, UPDATE ON airlock.upload           TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.upload_file      TO 'airlock-public'@'localhost';
GRANT SELECT, UPDATE ON airlock.upload_link              TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.upload           TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.upload_file      TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.upload_link      TO 'airlock-staff'@'localhost';
GRANT SELECT, UPDATE ON airlock.upload                   TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT ON airlock.upload_file                      TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, UPDATE ON airlock.upload                   TO 'airlock-admin'@'localhost';
GRANT SELECT, UPDATE ON airlock.upload_file              TO 'airlock-admin'@'localhost';
GRANT SELECT ON airlock.upload_link                      TO 'airlock-admin'@'localhost';

-- M7a: provider accounts. Staff (provider_admin) register institutions and users; the
-- public site signs providers in (password, TOTP, last login).
GRANT SELECT, INSERT, UPDATE ON airlock.provider_institution TO 'airlock-staff'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.provider_user        TO 'airlock-staff'@'localhost';
GRANT SELECT ON airlock.provider_institution                 TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.provider_user                        TO 'airlock-public'@'localhost';
GRANT UPDATE (password_hash, must_change_password, totp_secret_enc, totp_last_step, last_login_at) ON airlock.provider_user TO 'airlock-public'@'localhost';

-- M8: ROeID sign-in. The public site runs the flow and links identities; the bridge API
-- reads the sealed identity for matching and records the result; admin purges flows.
GRANT SELECT, INSERT, UPDATE, DELETE ON airlock.eid_flow  TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT, UPDATE ON airlock.eid_identity      TO 'airlock-public'@'localhost';
GRANT SELECT, UPDATE ON airlock.eid_flow                  TO 'airlock-bridgeapi'@'localhost';
GRANT SELECT, DELETE ON airlock.eid_flow                  TO 'airlock-admin'@'localhost';
GRANT SELECT, DELETE ON airlock.eid_identity              TO 'airlock-staff'@'localhost';

-- M9: monthly indicators (airlock-admin indicators): aggregates read from these tables.
GRANT SELECT ON airlock.ticket              TO 'airlock-admin'@'localhost';
GRANT SELECT ON airlock.requester           TO 'airlock-admin'@'localhost';
GRANT SELECT ON airlock.study               TO 'airlock-admin'@'localhost';
GRANT SELECT ON airlock.third_party_release TO 'airlock-admin'@'localhost';
GRANT SELECT ON airlock.restriction         TO 'airlock-admin'@'localhost';
GRANT SELECT ON airlock.eid_identity        TO 'airlock-admin'@'localhost';

-- M9: WebAuthn security keys (staff) and passkeys (requesters), and their one-time challenges.
GRANT SELECT, INSERT, UPDATE, DELETE ON airlock.webauthn_credential TO 'airlock-staff'@'localhost', 'airlock-public'@'localhost';
GRANT SELECT, INSERT, DELETE ON airlock.webauthn_challenge          TO 'airlock-staff'@'localhost', 'airlock-public'@'localhost';
GRANT SELECT, DELETE ON airlock.webauthn_credential                 TO 'airlock-admin'@'localhost';
GRANT SELECT, DELETE ON airlock.webauthn_challenge                  TO 'airlock-admin'@'localhost';

-- M10: airlock-admin preflight compares the schema revision with the code.
GRANT SELECT ON airlock.alembic_version TO 'airlock-public'@'localhost', 'airlock-staff'@'localhost',
    'airlock-bridgeapi'@'localhost', 'airlock-admin'@'localhost', 'airlock-notify'@'localhost';

-- M11: staging outbox. The sender keeps messages to synthetic numbers when
-- AIRLOCK_NOTIFY_SMS_BACKEND=staging and prunes them after 24 hours; the staff site shows
-- them when AIRLOCK_STAGING=true. The table stays empty in production.
GRANT SELECT, INSERT, DELETE ON airlock.staging_message TO 'airlock-notify'@'localhost';
GRANT SELECT ON airlock.staging_message                 TO 'airlock-staff'@'localhost';

-- M15: operational parameters kept in the database (SPEC D98). Staff writes them; every process reads them.
GRANT SELECT, INSERT, UPDATE, DELETE ON airlock.setting TO 'airlock-staff'@'localhost';
GRANT SELECT ON airlock.setting TO 'airlock-public'@'localhost', 'airlock-bridgeapi'@'localhost', 'airlock-admin'@'localhost';

-- M16: share with the doctor (SPEC D99). The public site creates, opens and revokes shares; staff and the
-- bridge never touch them (the audit log is the staff's view). The notify account reads nothing: the email
-- carries the link, queued by the public site.
GRANT SELECT, INSERT, UPDATE ON airlock.doctor_share        TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT         ON airlock.doctor_share_study  TO 'airlock-public'@'localhost';
GRANT SELECT, INSERT         ON airlock.doctor_share_event  TO 'airlock-public'@'localhost';
GRANT SELECT ON airlock.doctor_share, airlock.doctor_share_study, airlock.doctor_share_event TO 'airlock-admin'@'localhost';
