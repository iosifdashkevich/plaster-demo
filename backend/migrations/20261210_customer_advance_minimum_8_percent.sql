-- Enforce the minimum customer advance for every commission deal.
-- Existing higher deal-specific thresholds are preserved; lower/zero values are raised to 8%.
BEGIN;

UPDATE deal_commission_terms
SET customer_advance_required = GREATEST(
  COALESCE(customer_advance_required, 0),
  ROUND(estimate_amount * 0.08, 2)
)
WHERE estimate_amount > 0
  AND customer_advance_required < ROUND(estimate_amount * 0.08, 2);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'deal_commission_terms_min_advance_8pct'
      AND conrelid = 'deal_commission_terms'::regclass
  ) THEN
    ALTER TABLE deal_commission_terms
      ADD CONSTRAINT deal_commission_terms_min_advance_8pct
      CHECK (customer_advance_required >= ROUND(estimate_amount * 0.08, 2));
  END IF;
END $$;

COMMIT;
