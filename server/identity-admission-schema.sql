-- ADR-0018 invitations of a closed server. Applied by `identity_v3::initialize` to a new
-- database and again at every start, so a database created before invitations existed
-- gets the table. Idempotent; an existing table only gains the columns of ADR-0030.
--
-- `code` is the SHA-256 of the invitation code: the code itself is returned once, when
-- the invitation is created, and is not stored. An invitation for one person admits
-- exactly one enrollment: `state` goes from `open` to `used` in the transaction that
-- creates the membership, or to `revoked` by the administrator. There is no way back
-- to `open`.
--
-- ADR-0030: an invitation admits `places` people, and `taken` of them have joined. One
-- for many stays `open` while places are left and becomes `used`, with the time in
-- `used`, in the transaction that takes the last one; it never names a membership. The
-- two columns are added to a table created before them; every invitation of that time
-- is one for a single person. The check that tied `used` to a membership is replaced
-- with one that knows both kinds: a build from before ADR-0030 cannot write a
-- membership into an invitation for many, so it admits nobody by one.
--
-- `issuer` is the owner address of the administrator who created the invitation. Only
-- the invitations of the present administrator admit anybody: when a server starts
-- with another administrator, the open invitations of the former one are revoked.
CREATE TABLE IF NOT EXISTS public.id_invitations (
 invitation TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, issuer TEXT NOT NULL,
 created BIGINT NOT NULL, expires BIGINT NOT NULL CHECK(expires > created),
 state TEXT NOT NULL CHECK(state IN ('open','used','revoked')),
 membership TEXT UNIQUE REFERENCES public.id_memberships(membership),
 used BIGINT,
 CHECK((state = 'used') = (membership IS NOT NULL)),
 CHECK((state = 'used') = (used IS NOT NULL))
);
ALTER TABLE public.id_invitations
 ADD COLUMN IF NOT EXISTS places BIGINT NOT NULL DEFAULT 1 CHECK(places BETWEEN 1 AND 100000),
 ADD COLUMN IF NOT EXISTS taken BIGINT NOT NULL DEFAULT 0 CHECK(taken >= 0);
DO $$
DECLARE earlier record;
BEGIN
 -- Once: a table that has the new check is left alone, and only the check of
 -- before ADR-0030, by its whole definition, gives way to it.
 IF NOT EXISTS (SELECT 1 FROM pg_constraint
  WHERE conrelid = 'public.id_invitations'::regclass AND conname = 'id_invitations_member') THEN
  -- The definition is compared as the server prints it without quoting
  -- every identifier, whatever this database or role is set to.
  PERFORM set_config('quote_all_identifiers', 'off', true);
  FOR earlier IN SELECT conname FROM pg_constraint
   WHERE conrelid = 'public.id_invitations'::regclass AND contype = 'c'
    AND pg_get_constraintdef(oid) = 'CHECK (((state = ''used''::text) = (membership IS NOT NULL)))' LOOP
   EXECUTE format('ALTER TABLE public.id_invitations DROP CONSTRAINT %I', earlier.conname);
  END LOOP;
  ALTER TABLE public.id_invitations ADD CONSTRAINT id_invitations_member CHECK (
   CASE WHEN places = 1 THEN (state = 'used') = (membership IS NOT NULL) ELSE membership IS NULL END);
 END IF;
END $$;

-- ADR-0089: an invitation may name a stay, the days a person it admits is a
-- member. The enrollment that takes a place of it writes the membership's end
-- into `leaves`; `account_deletion::end_stays` deletes the account when it has
-- come. `id_stays_spent` holds the record address of every membership with an
-- end that was deleted, whoever deleted it, and nothing else of it: the table
-- writes it itself when the row goes, so a build from before stays keeps it too.
-- That address gets no membership again: the table refuses the row, whichever
-- invitation, role or build of the server asks for it.
--
-- A build from before stays reads none of this and would admit a member without
-- an end. It admits nobody by such an invitation: a place of one is taken, or
-- the invitation becomes `used` (the builds from before `taken`), only in a
-- transaction that has set `paranoid.stays`, which the build that writes the
-- end does (`admission::spend`).
ALTER TABLE public.id_invitations
 ADD COLUMN IF NOT EXISTS stay BIGINT CHECK(stay BETWEEN 1 AND 365);
ALTER TABLE public.id_memberships
 ADD COLUMN IF NOT EXISTS leaves BIGINT CHECK(leaves > 0);
CREATE INDEX IF NOT EXISTS id_memberships_leaves ON public.id_memberships(leaves)
 WHERE leaves IS NOT NULL AND state = 'active';
CREATE TABLE IF NOT EXISTS public.id_stays_spent (identity TEXT PRIMARY KEY);
CREATE OR REPLACE FUNCTION public.id_invitation_stay_guard() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 IF NEW.stay IS NOT NULL
  AND (NEW.taken > OLD.taken OR (NEW.state = 'used' AND OLD.state IS DISTINCT FROM 'used'))
  AND current_setting('paranoid.stays', true) IS DISTINCT FROM 'on' THEN
  RAISE EXCEPTION 'an invitation with a stay admits only with its end';
 END IF;
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.id_membership_stay_guard() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 IF EXISTS (SELECT 1 FROM public.id_stays_spent WHERE identity = NEW.identity) THEN
  RAISE EXCEPTION 'the stay of this nickname is spent';
 END IF;
 RETURN NEW;
END; $$;
CREATE OR REPLACE FUNCTION public.id_membership_stay_spent() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 IF OLD.leaves IS NOT NULL THEN
  INSERT INTO public.id_stays_spent(identity) VALUES (OLD.identity) ON CONFLICT DO NOTHING;
 END IF;
 RETURN OLD;
END; $$;
DROP TRIGGER IF EXISTS id_membership_spent ON public.id_memberships;
CREATE TRIGGER id_membership_spent BEFORE DELETE ON public.id_memberships
 FOR EACH ROW EXECUTE FUNCTION public.id_membership_stay_spent();
DROP TRIGGER IF EXISTS id_membership_stay ON public.id_memberships;
CREATE TRIGGER id_membership_stay BEFORE INSERT ON public.id_memberships
 FOR EACH ROW EXECUTE FUNCTION public.id_membership_stay_guard();
DROP TRIGGER IF EXISTS id_invitation_stay ON public.id_invitations;
-- Not `UPDATE OF taken`: the trigger must not hold the column in place.
CREATE TRIGGER id_invitation_stay BEFORE UPDATE ON public.id_invitations
 FOR EACH ROW EXECUTE FUNCTION public.id_invitation_stay_guard();
