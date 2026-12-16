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
