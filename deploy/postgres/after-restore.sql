-- Ends every access that a restored backup brings back (D102). restore.sh runs it before the database gets its real name.
-- On another platform, run it as a superuser in one transaction, before a server starts:
--   psql --single-transaction -v ON_ERROR_STOP=1 -f after-restore.sql "<connection string of the restored database>"
--
-- A backup is older than the last sign-out, revocation, and token rotation. Without this file, an ended session and a
-- used refresh token work again. A second run changes nothing, but writes one more audit event.

-- D34: tell each client that its sign-ins ended. This reads the active families, so it runs before they are revoked.
INSERT INTO backchannel_logouts (id, tenant_id, client_pk, user_id, sid, created_at, attempts, next_attempt_at)
SELECT gen_random_uuid(), f.tenant_id, f.client_pk, f.user_id, f.sid, now(), 0, now()
FROM   (SELECT DISTINCT tenant_id, client_pk, user_id, sid
        FROM   token_families
        WHERE  revoked_at IS NULL AND sid IS NOT NULL) AS f
JOIN   clients AS c ON c.tenant_id = f.tenant_id AND c.id = f.client_pk
WHERE  c.backchannel_logout_uri IS NOT NULL;

-- Unfinished flows. Each one is single-use, and the backup does not know which ones were used.
DELETE FROM authorization_requests;
DELETE FROM webauthn_challenges;
DELETE FROM email_outbox;
-- The rows stay, because the mail limits count them (D61).
UPDATE email_challenges SET expires_at = now() WHERE expires_at > now();

WITH ended_sessions AS (
    UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL RETURNING 1
), revoked_families AS (
    UPDATE token_families SET revoked_at = now(), revoked_reason = 'admin' WHERE revoked_at IS NULL RETURNING 1
), deleted_codes AS (
    DELETE FROM authorization_codes WHERE family_id IS NULL RETURNING 1
)
INSERT INTO audit_events (id, tenant_id, occurred_at, type, correlation_id, data)
SELECT gen_random_uuid(), NULL, now(), 'database.restored', 'restore-' || gen_random_uuid(), jsonb_build_object(
    'sessions_ended', (SELECT count(*) FROM ended_sessions)::text,
    'families_revoked', (SELECT count(*) FROM revoked_families)::text,
    'codes_deleted', (SELECT count(*) FROM deleted_codes)::text);
