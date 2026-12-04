-- ============================================================================
-- TYYOJ Incremental Migration 004:
--   1. Drop unused contest_security_events telemetry table
--   2. Normalize HTML-entity-encoded ampersands in existing profiles.about bios
-- ============================================================================

DROP TABLE IF EXISTS contest_security_events CASCADE;

UPDATE profiles
SET about = REPLACE(about, '&amp;', '&')
WHERE about LIKE '%&amp;%'
  AND about !~* '&amp;(lt|gt|quot|apos|#)';
