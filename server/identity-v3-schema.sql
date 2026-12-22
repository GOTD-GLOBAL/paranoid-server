-- RFC-0027 identity-login-v3 additions. Applied only by `identity_v3::initialize` to an
-- EMPTY database, after the unchanged self-service v2 base schema. Never a migration.
CREATE TABLE id_meta (
 id SMALLINT PRIMARY KEY CHECK(id=1), version SMALLINT NOT NULL CHECK(version=3),
 genesis TEXT NOT NULL, program TEXT NOT NULL,
 start_window BIGINT NOT NULL DEFAULT 0, starts BIGINT NOT NULL DEFAULT 0 CHECK(starts >= 0),
 success_window BIGINT NOT NULL DEFAULT 0, successes BIGINT NOT NULL DEFAULT 0 CHECK(successes >= 0),
 -- RFC-0028 server-wide directory budget: fixed 3600 s window; the server's capacity gives the number.
 directory_window BIGINT NOT NULL DEFAULT 0, directory_count BIGINT NOT NULL DEFAULT 0 CHECK(directory_count >= 0)
);
-- RFC-0028 columns: `visible` (member directory opt-out, default visible), `proof` (canonical
-- JSON {challenge, owner_signature} of the enroll/replace commit that activated the current
-- generation, written in that same transaction), `card` (the member's own signed contact
-- card for the current credential, NULL until published and after every replacement), and
-- the per-member fixed 3600 s directory budget (at most 60 requests).
CREATE TABLE id_memberships (
 membership TEXT PRIMARY KEY, identity TEXT NOT NULL UNIQUE, owner TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL UNIQUE, state TEXT NOT NULL CHECK(state IN ('active','banned')),
 generation BIGINT NOT NULL CHECK(generation >= 1),
 account TEXT NOT NULL UNIQUE REFERENCES ss_accounts(account),
 operation TEXT NOT NULL UNIQUE, intent TEXT NOT NULL, result TEXT NOT NULL, last_replace BIGINT,
 visible BOOLEAN NOT NULL DEFAULT true,
 proof TEXT NOT NULL CHECK(octet_length(proof) BETWEEN 2 AND 8192),
 card TEXT CHECK(card IS NULL OR octet_length(card) BETWEEN 2 AND 4096),
 directory_window BIGINT NOT NULL DEFAULT 0, directory_count BIGINT NOT NULL DEFAULT 0 CHECK(directory_count BETWEEN 0 AND 60),
 -- ADR-0027: `identity` is the address of the nickname's registry record and `owner` the
 -- device key of that record which proved the current binding, at this generation of
 -- the record. Both change only by a later `replace` that proves a newer record.
 record_generation BIGINT NOT NULL CHECK(record_generation >= 1),
 -- The newest generation of the record the server has seen in the registry
 -- (`registry_feed`). A login proved for an older one was proved from a
 -- reading that is out of date, and is refused.
 record_floor BIGINT NOT NULL DEFAULT 0 CHECK(record_floor >= 0),
 -- A number from `id_bound_seq`, taken whenever the membership gets a binding.
 -- The registry feed uses it to notice a login that landed during a pass.
 bound_seq BIGINT NOT NULL DEFAULT 0
);
CREATE SEQUENCE id_bound_seq;
-- ADR-0027: the last finalized transaction of the registry program whose changes are
-- applied to the memberships (NULL before the first pass and while the program has no
-- transactions), and when that pass ended.
CREATE TABLE id_registry_feed (
 id SMALLINT PRIMARY KEY CHECK(id=1), cursor TEXT,
 -- The slot of that transaction: a login is proved from a registry reading
 -- that is not older.
 slot BIGINT CHECK(slot IS NULL OR slot >= 0),
 read_at BIGINT NOT NULL DEFAULT 0 CHECK(read_at >= 0)
);
INSERT INTO id_registry_feed(id) VALUES(1);
-- Lifetime transport bindings, including retired tombstones. Never deleted or reused.
-- `membership` is NULL for the tombstones of a deleted account (issue #162) and for
-- linked devices (ADR-0069), whose member `id_devices` names.
CREATE TABLE id_bindings (
 account TEXT PRIMARY KEY REFERENCES ss_accounts(account),
 membership TEXT REFERENCES id_memberships(membership),
 generation BIGINT NOT NULL CHECK(generation >= 1), operation TEXT NOT NULL UNIQUE,
 root TEXT NOT NULL UNIQUE, device TEXT NOT NULL UNIQUE, auth TEXT NOT NULL UNIQUE,
 fingerprint TEXT NOT NULL UNIQUE, olm TEXT NOT NULL UNIQUE, retired BOOLEAN NOT NULL,
 UNIQUE(membership, generation)
);
-- Operations that changed a membership without a new binding: the renewals of a member
-- whose recovery words changed (ADR-0027). Like the operation of a binding, an operation
-- listed here is never used again, also after its membership was renewed again, replaced
-- or deleted. Never deleted. Nothing but the operation is kept for good: no time, and
-- `membership` becomes NULL when the membership row goes, whichever build deletes it.
CREATE TABLE IF NOT EXISTS public.id_operations (
 operation TEXT PRIMARY KEY,
 membership TEXT REFERENCES public.id_memberships(membership) ON DELETE SET NULL
);
-- A ban revokes the member's transport accounts in the same transaction, so every v2
-- gate that checks ss_accounts.mode also blocks it. There is no unban. The ban procedure
-- must take `ss_meta FOR UPDATE` first (same order as commit). This guards application
-- SQL only; a database owner can still disable triggers or edit ss_accounts directly.
CREATE FUNCTION id_membership_state_guard() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 IF TG_OP = 'INSERT' AND NEW.state <> 'active' THEN
  RAISE EXCEPTION 'identity-v3 memberships start active';
 END IF;
 IF TG_OP = 'UPDATE' AND OLD.state = 'banned' THEN
  IF NEW.state <> 'banned' THEN
   RAISE EXCEPTION 'identity-v3 has no unban';
  END IF;
  IF NEW.account <> OLD.account THEN
   RAISE EXCEPTION 'banned membership cannot change account';
  END IF;
 END IF;
 IF NEW.state = 'banned' THEN
  UPDATE public.ss_accounts SET mode='revoked'
   WHERE account IN (OLD.account, NEW.account);
 END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER id_membership_state AFTER INSERT OR UPDATE OF state, account ON id_memberships
 FOR EACH ROW EXECUTE FUNCTION id_membership_state_guard();
-- A revoked transport account of an identity-v3 binding never becomes active again.
CREATE FUNCTION id_account_mode_guard() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 IF OLD.mode = 'revoked' AND NEW.mode <> 'revoked' THEN
  RAISE EXCEPTION 'revoked transport account cannot be reactivated';
 END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER id_account_mode BEFORE UPDATE OF mode ON ss_accounts
 FOR EACH ROW EXECUTE FUNCTION id_account_mode_guard();
