-- Idempotently set profiles.rating default to 0 and reset untouched legacy 1500 accounts.
ALTER TABLE profiles ALTER COLUMN rating SET DEFAULT 0;

DO $$
BEGIN
    IF to_regclass('public.rating_history') IS NOT NULL THEN
        UPDATE profiles p
        SET rating = 0
        WHERE p.rating = 1500
          AND NOT EXISTS (
              SELECT 1 FROM contest_registrations cr
              WHERE cr.user_id = p.user_id
                AND cr.rating_delta IS NOT NULL
          )
          AND NOT EXISTS (
              SELECT 1 FROM rating_history rh
              WHERE rh.user_id = p.user_id
          );
    ELSE
        UPDATE profiles p
        SET rating = 0
        WHERE p.rating = 1500
          AND NOT EXISTS (
              SELECT 1 FROM contest_registrations cr
              WHERE cr.user_id = p.user_id
                AND cr.rating_delta IS NOT NULL
          );
    END IF;
END $$;
