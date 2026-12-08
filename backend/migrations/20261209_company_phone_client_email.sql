-- Add encrypted contact fields. Apply once to the existing PostgreSQL database before deploying code that reads them.
-- No plaintext phone or email is stored by this migration.
ALTER TABLE companies ADD COLUMN IF NOT EXISTS company_phone_cipher text;
ALTER TABLE leads ADD COLUMN IF NOT EXISTS client_email_cipher text;
