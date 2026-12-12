import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import crypto from "node:crypto";
import pg from "pg";

const connectionString = process.env.TEST_DATABASE_URL;

test("PostgreSQL customer advance migration backfills 8%, preserves higher thresholds and is idempotent", {
  skip: !connectionString
}, async t => {
  const pool = new pg.Pool({
    connectionString,
    max: 1,
    ssl: process.env.TEST_DATABASE_SSL === "true" ? { rejectUnauthorized: true } : false
  });
  const client = await pool.connect();
  const schemaName = "advance_migration_" + crypto.randomUUID().replaceAll("-", "");
  const quotedSchema = '"' + schemaName + '"';

  t.after(async () => {
    try {
      await client.query("RESET search_path");
      await client.query("DROP SCHEMA IF EXISTS " + quotedSchema + " CASCADE");
    } finally {
      client.release();
      await pool.end();
    }
  });

  await client.query("CREATE SCHEMA " + quotedSchema);
  await client.query("SET search_path TO " + quotedSchema + ", public");
  await client.query(`
    CREATE TABLE deal_commission_terms (
      lead_id uuid PRIMARY KEY,
      estimate_amount numeric(14,2) NOT NULL CHECK (estimate_amount > 0),
      customer_advance_required numeric(14,2) NOT NULL
    )
  `);

  const belowThresholdId = crypto.randomUUID();
  const higherThresholdId = crypto.randomUUID();
  const fractionalEstimateId = crypto.randomUUID();
  await client.query(
    `INSERT INTO deal_commission_terms(lead_id, estimate_amount, customer_advance_required)
     VALUES ($1, 100000, 0), ($2, 100000, 12000), ($3, 123.45, 0)`,
    [belowThresholdId, higherThresholdId, fractionalEstimateId]
  );

  const migration = await readFile(
    new URL("../../migrations/20261210_customer_advance_minimum_8_percent.sql", import.meta.url),
    "utf8"
  );
  await client.query(migration);

  const result = await client.query(
    "SELECT lead_id, customer_advance_required FROM deal_commission_terms ORDER BY lead_id",
    []
  );
  const thresholds = new Map(result.rows.map(row => [
    row.lead_id,
    Number(row.customer_advance_required)
  ]));

  assert.equal(thresholds.get(belowThresholdId), 8000);
  assert.equal(thresholds.get(higherThresholdId), 12000);
  assert.equal(thresholds.get(fractionalEstimateId), 9.88);

  await assert.rejects(
    client.query(
      "UPDATE deal_commission_terms SET customer_advance_required = 7999.99 WHERE lead_id = $1",
      [belowThresholdId]
    ),
    /deal_commission_terms_min_advance_8pct/
  );

  // Reapplying the migration must not duplicate the constraint or alter valid values.
  await client.query(migration);
  const repeated = await client.query(
    "SELECT customer_advance_required FROM deal_commission_terms WHERE lead_id = $1",
    [belowThresholdId]
  );
  assert.equal(Number(repeated.rows[0].customer_advance_required), 8000);

  const constraints = await client.query(
    `SELECT count(*)::int AS count
     FROM pg_constraint
     WHERE conrelid = 'deal_commission_terms'::regclass
       AND conname = 'deal_commission_terms_min_advance_8pct'`
  );
  assert.equal(constraints.rows[0].count, 1);
});
