-- CodeCherry Migration 0011: Master Metered AI Wallet, Two-Phase Hold-and-Settle Reservations,
-- Immutable Ledgers, Razorpay Billing & Platform Prepay Tracker.
--
-- Security & Accounting Invariants:
-- 1. ALL monetary values and AI budgets are strictly INTEGER / BIGINT in INR paise (1 INR = 100 paise).
--    Zero FLOAT or REAL columns anywhere.
-- 2. NEVER store raw user source code or prompt text in billing or ledger tables.
-- 3. Available balance = posted - held >= 0 enforced by database CHECK constraints + FOR UPDATE locks.
-- 4. Strict Row Level Security: authenticated users may ONLY SELECT their own rows.
--    ALL INSERT / UPDATE / DELETE mutations are revoked from anon & authenticated roles and execute
--    exclusively server-side via SUPABASE_SECRET_KEY / Postgres pool.
-- 5. user_id is TEXT to seamlessly support both Supabase Auth UUIDs (auth.uid()::text)
--    and Better Auth user IDs (public."user".id).

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- =====================================================================
-- 1. user_wallets
-- =====================================================================
CREATE TABLE IF NOT EXISTS user_wallets (
  user_id TEXT PRIMARY KEY,
  plan TEXT NOT NULL DEFAULT 'free'
    CHECK (plan IN ('free', 'launch_pass', 'pro_monthly')),
  razorpay_customer_id TEXT,
  razorpay_subscription_id TEXT,
  subscription_status TEXT NOT NULL DEFAULT 'none'
    CHECK (subscription_status IN ('none', 'active', 'pending', 'halted', 'cancelled')),
  scans_posted INTEGER NOT NULL DEFAULT 0 CHECK (scans_posted >= 0),
  scans_held INTEGER NOT NULL DEFAULT 0 CHECK (scans_held >= 0),
  fix_unlocks_posted INTEGER NOT NULL DEFAULT 1 CHECK (fix_unlocks_posted >= 0),
  fix_unlocks_held INTEGER NOT NULL DEFAULT 0 CHECK (fix_unlocks_held >= 0),
  chat_posted INTEGER NOT NULL DEFAULT 3 CHECK (chat_posted >= 0),
  chat_held INTEGER NOT NULL DEFAULT 0 CHECK (chat_held >= 0),
  ai_budget_paise_posted BIGINT NOT NULL DEFAULT 500 CHECK (ai_budget_paise_posted >= 0),
  ai_budget_paise_held BIGINT NOT NULL DEFAULT 0 CHECK (ai_budget_paise_held >= 0),
  current_period_end TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_scans_available_non_negative CHECK (scans_posted >= scans_held),
  CONSTRAINT chk_fix_unlocks_available_non_negative CHECK (fix_unlocks_posted >= fix_unlocks_held),
  CONSTRAINT chk_chat_available_non_negative CHECK (chat_posted >= chat_held),
  CONSTRAINT chk_ai_budget_available_non_negative CHECK (ai_budget_paise_posted >= ai_budget_paise_held)
);

CREATE INDEX IF NOT EXISTS idx_user_wallets_rzp_sub
  ON user_wallets (razorpay_subscription_id)
  WHERE razorpay_subscription_id IS NOT NULL;

-- =====================================================================
-- 2. credit_reservations (Two-Phase Hold Tracker + Idempotency)
-- =====================================================================
CREATE TABLE IF NOT EXISTS credit_reservations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  idempotency_key TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES user_wallets(user_id) ON DELETE CASCADE,
  audit_id TEXT,
  credit_type TEXT NOT NULL CHECK (credit_type IN ('scan', 'fix_unlock', 'chat')),
  credits_held INTEGER NOT NULL CHECK (credits_held >= 0),
  budget_paise_held BIGINT NOT NULL CHECK (budget_paise_held >= 0),
  actual_cost_paise BIGINT CHECK (actual_cost_paise IS NULL OR actual_cost_paise >= 0),
  status TEXT NOT NULL DEFAULT 'RESERVED'
    CHECK (status IN ('RESERVED', 'SETTLED', 'RELEASED', 'EXPIRED')),
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '10 minutes'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  closed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_credit_reservations_user_created
  ON credit_reservations (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_credit_reservations_active_expiry
  ON credit_reservations (expires_at)
  WHERE status = 'RESERVED';

-- =====================================================================
-- 3. wallet_ledger (Append-only immutable audit log — NEVER UPDATE rows)
-- =====================================================================
CREATE TABLE IF NOT EXISTS wallet_ledger (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id TEXT NOT NULL REFERENCES user_wallets(user_id) ON DELETE CASCADE,
  idempotency_key TEXT NOT NULL UNIQUE,
  credit_type TEXT NOT NULL CHECK (credit_type IN ('scan', 'fix_unlock', 'chat', 'budget_paise')),
  delta BIGINT NOT NULL,
  balance_after BIGINT NOT NULL CHECK (balance_after >= 0),
  reason TEXT NOT NULL,
  reference_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_wallet_ledger_user_type
  ON wallet_ledger (user_id, credit_type, created_at DESC);

-- Enforce immutability of wallet_ledger at the database layer
CREATE OR REPLACE FUNCTION prevent_wallet_ledger_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'wallet_ledger is append-only and immutable';
END;
$$;

DROP TRIGGER IF EXISTS trg_wallet_ledger_no_update ON wallet_ledger;
CREATE TRIGGER trg_wallet_ledger_no_update
  BEFORE UPDATE OR DELETE ON wallet_ledger
  FOR EACH ROW EXECUTE FUNCTION prevent_wallet_ledger_mutation();

-- =====================================================================
-- 4. ai_usage_ledger (Append-only per-provider-call token telemetry)
-- =====================================================================
CREATE TABLE IF NOT EXISTS ai_usage_ledger (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id TEXT NOT NULL UNIQUE,
  reservation_id UUID REFERENCES credit_reservations(id) ON DELETE SET NULL,
  user_id TEXT NOT NULL REFERENCES user_wallets(user_id) ON DELETE CASCADE,
  audit_id TEXT,
  feature_tag TEXT NOT NULL
    CHECK (feature_tag IN ('pass_a_triage', 'pass_b_review', 'pass_c_judge', 'chat', 'fix_unlock')),
  model_name TEXT NOT NULL,
  rate_card_version TEXT NOT NULL,
  input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
  cached_input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (cached_input_tokens >= 0),
  output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
  cost_paise BIGINT NOT NULL CHECK (cost_paise >= 0),
  was_estimated BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_usage_ledger_user_created
  ON ai_usage_ledger (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_ai_usage_ledger_created
  ON ai_usage_ledger (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_ai_usage_ledger_reservation
  ON ai_usage_ledger (reservation_id);

-- =====================================================================
-- 5. razorpay_transactions (Webhook idempotency & payment proof)
-- =====================================================================
CREATE TABLE IF NOT EXISTS razorpay_transactions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id TEXT NOT NULL REFERENCES user_wallets(user_id) ON DELETE CASCADE,
  razorpay_event_id TEXT NOT NULL UNIQUE,
  razorpay_payment_id TEXT NOT NULL UNIQUE,
  razorpay_order_id TEXT,
  razorpay_subscription_id TEXT,
  plan_key TEXT NOT NULL,
  amount_paise BIGINT NOT NULL CHECK (amount_paise >= 0),
  currency TEXT NOT NULL DEFAULT 'INR',
  status TEXT NOT NULL DEFAULT 'captured'
    CHECK (status IN ('captured', 'refunded', 'failed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_razorpay_transactions_user_created
  ON razorpay_transactions (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_razorpay_transactions_created
  ON razorpay_transactions (created_at DESC);

-- =====================================================================
-- 6. platform_prepay_tracker (Single-row Auto-Reload OFF safety tracker)
-- =====================================================================
CREATE TABLE IF NOT EXISTS platform_prepay_tracker (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  estimated_prepay_paise_remaining BIGINT NOT NULL DEFAULT 100000 CHECK (estimated_prepay_paise_remaining >= 0),
  low_balance_alert_threshold_paise BIGINT NOT NULL DEFAULT 20000 CHECK (low_balance_alert_threshold_paise >= 0),
  last_alert_sent_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO platform_prepay_tracker (id, estimated_prepay_paise_remaining, low_balance_alert_threshold_paise)
VALUES (1, 100000, 20000)
ON CONFLICT (id) DO NOTHING;

-- =====================================================================
-- STRICT ROW LEVEL SECURITY (SELECT own rows only; zero client writes)
-- =====================================================================
ALTER TABLE user_wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE credit_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE wallet_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_usage_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE razorpay_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_prepay_tracker ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  DROP POLICY IF EXISTS user_wallets_owner_select ON user_wallets;
  CREATE POLICY user_wallets_owner_select ON user_wallets
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS credit_reservations_owner_select ON credit_reservations;
  CREATE POLICY credit_reservations_owner_select ON credit_reservations
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS wallet_ledger_owner_select ON wallet_ledger;
  CREATE POLICY wallet_ledger_owner_select ON wallet_ledger
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS ai_usage_ledger_owner_select ON ai_usage_ledger;
  CREATE POLICY ai_usage_ledger_owner_select ON ai_usage_ledger
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS razorpay_transactions_owner_select ON razorpay_transactions;
  CREATE POLICY razorpay_transactions_owner_select ON razorpay_transactions
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS platform_prepay_tracker_deny_all ON platform_prepay_tracker;
END $$;

REVOKE INSERT, UPDATE, DELETE ON user_wallets FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON credit_reservations FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON wallet_ledger FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON ai_usage_ledger FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON razorpay_transactions FROM anon, authenticated;
REVOKE ALL ON platform_prepay_tracker FROM anon, authenticated;

-- =====================================================================
-- HELPER: ensure_user_wallet(p_user_id)
-- Seeds default free starter wallet + matching immutable wallet_ledger rows
-- so SUM(wallet_ledger.delta) ALWAYS equals user_wallets posted balances.
-- =====================================================================
CREATE OR REPLACE FUNCTION ensure_user_wallet(p_user_id TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_inserted BOOLEAN := FALSE;
BEGIN
  INSERT INTO user_wallets (
    user_id,
    plan,
    scans_posted,
    scans_held,
    fix_unlocks_posted,
    fix_unlocks_held,
    chat_posted,
    chat_held,
    ai_budget_paise_posted,
    ai_budget_paise_held,
    updated_at
  )
  VALUES (p_user_id, 'free', 0, 0, 1, 0, 3, 0, 500, 0, NOW())
  ON CONFLICT (user_id) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;

  IF v_inserted THEN
    INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
    VALUES
      (p_user_id, 'starter:' || p_user_id || ':fix_unlock', 'fix_unlock', 1, 1, 'free_tier_starter_grant', 'starter'),
      (p_user_id, 'starter:' || p_user_id || ':chat', 'chat', 3, 3, 'free_tier_starter_grant', 'starter'),
      (p_user_id, 'starter:' || p_user_id || ':budget_paise', 'budget_paise', 500, 500, 'free_tier_starter_grant', 'starter')
    ON CONFLICT (idempotency_key) DO NOTHING;
  END IF;
END;
$$;

-- =====================================================================
-- RPC 1: reserve_credits(...)
-- Consistent lock order: user_wallets -> credit_reservations.
-- =====================================================================
CREATE OR REPLACE FUNCTION reserve_credits(
  p_user_id TEXT,
  p_idempotency_key TEXT,
  p_audit_id TEXT,
  p_credit_type TEXT,
  p_credits_needed INTEGER,
  p_budget_paise_hold BIGINT
)
RETURNS TABLE (
  ok BOOLEAN,
  reservation_id UUID,
  reason TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_wallet user_wallets%ROWTYPE;
  v_existing credit_reservations%ROWTYPE;
  v_avail_credits INTEGER;
  v_avail_budget BIGINT;
  v_new_id UUID;
BEGIN
  IF p_credit_type NOT IN ('scan', 'fix_unlock', 'chat') THEN
    RETURN QUERY SELECT FALSE, NULL::UUID, 'invalid_credit_type';
    RETURN;
  END IF;

  IF p_credits_needed < 0 OR p_budget_paise_hold < 0 THEN
    RETURN QUERY SELECT FALSE, NULL::UUID, 'invalid_amount';
    RETURN;
  END IF;

  PERFORM ensure_user_wallet(p_user_id);

  -- Acquire row lock on user_wallets FIRST (strict lock ordering prevents deadlocks)
  SELECT * INTO v_wallet
  FROM user_wallets
  WHERE user_id = p_user_id
  FOR UPDATE;

  -- Check existing reservation for idempotency_key
  SELECT * INTO v_existing
  FROM credit_reservations
  WHERE idempotency_key = p_idempotency_key
  FOR UPDATE;

  IF FOUND THEN
    IF v_existing.user_id <> p_user_id THEN
      RETURN QUERY SELECT FALSE, NULL::UUID, 'idempotency_key_conflict';
      RETURN;
    END IF;

    IF v_existing.status = 'RESERVED' THEN
      -- Idempotent retry while hold is still active: return existing reservation without double-holding
      RETURN QUERY SELECT TRUE, v_existing.id, 'idempotent_existing_hold';
      RETURN;
    ELSIF v_existing.status = 'SETTLED' THEN
      RETURN QUERY SELECT FALSE, v_existing.id, 'already_settled';
      RETURN;
    END IF;
    -- If previously RELEASED or EXPIRED (e.g. transient provider error), fall through to re-reserve cleanly on same row!
  END IF;

  IF p_credit_type = 'scan' THEN
    v_avail_credits := v_wallet.scans_posted - v_wallet.scans_held;
  ELSIF p_credit_type = 'fix_unlock' THEN
    v_avail_credits := v_wallet.fix_unlocks_posted - v_wallet.fix_unlocks_held;
  ELSE
    v_avail_credits := v_wallet.chat_posted - v_wallet.chat_held;
  END IF;

  v_avail_budget := v_wallet.ai_budget_paise_posted - v_wallet.ai_budget_paise_held;

  IF v_avail_credits < p_credits_needed THEN
    RETURN QUERY SELECT FALSE, NULL::UUID, 'insufficient_credits';
    RETURN;
  END IF;

  IF v_avail_budget < p_budget_paise_hold THEN
    RETURN QUERY SELECT FALSE, NULL::UUID, 'insufficient_ai_budget';
    RETURN;
  END IF;

  IF p_credit_type = 'scan' THEN
    UPDATE user_wallets
    SET scans_held = scans_held + p_credits_needed,
        ai_budget_paise_held = ai_budget_paise_held + p_budget_paise_hold,
        updated_at = NOW()
    WHERE user_id = p_user_id;
  ELSIF p_credit_type = 'fix_unlock' THEN
    UPDATE user_wallets
    SET fix_unlocks_held = fix_unlocks_held + p_credits_needed,
        ai_budget_paise_held = ai_budget_paise_held + p_budget_paise_hold,
        updated_at = NOW()
    WHERE user_id = p_user_id;
  ELSE
    UPDATE user_wallets
    SET chat_held = chat_held + p_credits_needed,
        ai_budget_paise_held = ai_budget_paise_held + p_budget_paise_hold,
        updated_at = NOW()
    WHERE user_id = p_user_id;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE credit_reservations
    SET audit_id = COALESCE(p_audit_id, audit_id),
        credit_type = p_credit_type,
        credits_held = p_credits_needed,
        budget_paise_held = p_budget_paise_hold,
        actual_cost_paise = NULL,
        status = 'RESERVED',
        expires_at = NOW() + INTERVAL '10 minutes',
        closed_at = NULL
    WHERE id = v_existing.id
    RETURNING id INTO v_new_id;

    RETURN QUERY SELECT TRUE, v_new_id, 're_reserved_after_release';
    RETURN;
  END IF;

  INSERT INTO credit_reservations (
    idempotency_key,
    user_id,
    audit_id,
    credit_type,
    credits_held,
    budget_paise_held,
    status,
    expires_at
  )
  VALUES (
    p_idempotency_key,
    p_user_id,
    p_audit_id,
    p_credit_type,
    p_credits_needed,
    p_budget_paise_hold,
    'RESERVED',
    NOW() + INTERVAL '10 minutes'
  )
  RETURNING id INTO v_new_id;

  RETURN QUERY SELECT TRUE, v_new_id, 'reserved';
END;
$$;

-- =====================================================================
-- RPC 2: settle_reservation(...)
-- Atomically transitions RESERVED -> SETTLED, deducts actual cost & credits,
-- releases full hold, decrements platform_prepay_tracker, appends wallet_ledger.
-- =====================================================================
CREATE OR REPLACE FUNCTION settle_reservation(
  p_reservation_id UUID,
  p_actual_cost_paise BIGINT,
  p_credits_consumed INTEGER
)
RETURNS TABLE (
  ok BOOLEAN,
  status TEXT,
  actual_cost_paise BIGINT,
  prepay_remaining_paise BIGINT,
  low_balance_triggered BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_owner_id TEXT;
  v_wallet user_wallets%ROWTYPE;
  v_res credit_reservations%ROWTYPE;
  v_credits_to_deduct INTEGER;
  v_cost_to_deduct BIGINT;
  v_new_credit_bal BIGINT;
  v_new_budget_bal BIGINT;
  v_prepay platform_prepay_tracker%ROWTYPE;
  v_low_triggered BOOLEAN := FALSE;
BEGIN
  -- Lookup owner first without lock, then enforce strict lock order: user_wallets -> credit_reservations
  SELECT user_id INTO v_owner_id
  FROM credit_reservations
  WHERE id = p_reservation_id;

  IF NOT FOUND THEN
    RETURN QUERY SELECT FALSE, 'NOT_FOUND', 0::BIGINT, 0::BIGINT, FALSE;
    RETURN;
  END IF;

  SELECT * INTO v_wallet
  FROM user_wallets
  WHERE user_id = v_owner_id
  FOR UPDATE;

  SELECT * INTO v_res
  FROM credit_reservations
  WHERE id = p_reservation_id
  FOR UPDATE;

  IF v_res.status = 'SETTLED' THEN
    SELECT estimated_prepay_paise_remaining INTO v_prepay.estimated_prepay_paise_remaining
    FROM platform_prepay_tracker WHERE id = 1;
    RETURN QUERY SELECT TRUE, 'SETTLED', COALESCE(v_res.actual_cost_paise, 0), COALESCE(v_prepay.estimated_prepay_paise_remaining, 0), FALSE;
    RETURN;
  END IF;

  IF v_res.status <> 'RESERVED' THEN
    RETURN QUERY SELECT FALSE, v_res.status, COALESCE(v_res.actual_cost_paise, 0), 0::BIGINT, FALSE;
    RETURN;
  END IF;

  v_credits_to_deduct := LEAST(GREATEST(p_credits_consumed, 0), v_res.credits_held);
  v_cost_to_deduct := LEAST(GREATEST(p_actual_cost_paise, 0), v_wallet.ai_budget_paise_posted);

  -- Ensure remaining posted budget stays >= remaining held budget after releasing this hold
  v_cost_to_deduct := LEAST(
    v_cost_to_deduct,
    v_wallet.ai_budget_paise_posted - GREATEST(0, v_wallet.ai_budget_paise_held - v_res.budget_paise_held)
  );

  IF v_res.credit_type = 'scan' THEN
    v_credits_to_deduct := LEAST(
      v_credits_to_deduct,
      v_wallet.scans_posted - GREATEST(0, v_wallet.scans_held - v_res.credits_held)
    );
    UPDATE user_wallets
    SET scans_posted = scans_posted - v_credits_to_deduct,
        scans_held = GREATEST(0, scans_held - v_res.credits_held),
        ai_budget_paise_posted = ai_budget_paise_posted - v_cost_to_deduct,
        ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_res.budget_paise_held),
        updated_at = NOW()
    WHERE user_id = v_owner_id
    RETURNING scans_posted, ai_budget_paise_posted INTO v_new_credit_bal, v_new_budget_bal;
  ELSIF v_res.credit_type = 'fix_unlock' THEN
    v_credits_to_deduct := LEAST(
      v_credits_to_deduct,
      v_wallet.fix_unlocks_posted - GREATEST(0, v_wallet.fix_unlocks_held - v_res.credits_held)
    );
    UPDATE user_wallets
    SET fix_unlocks_posted = fix_unlocks_posted - v_credits_to_deduct,
        fix_unlocks_held = GREATEST(0, fix_unlocks_held - v_res.credits_held),
        ai_budget_paise_posted = ai_budget_paise_posted - v_cost_to_deduct,
        ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_res.budget_paise_held),
        updated_at = NOW()
    WHERE user_id = v_owner_id
    RETURNING fix_unlocks_posted, ai_budget_paise_posted INTO v_new_credit_bal, v_new_budget_bal;
  ELSE
    v_credits_to_deduct := LEAST(
      v_credits_to_deduct,
      v_wallet.chat_posted - GREATEST(0, v_wallet.chat_held - v_res.credits_held)
    );
    UPDATE user_wallets
    SET chat_posted = chat_posted - v_credits_to_deduct,
        chat_held = GREATEST(0, chat_held - v_res.credits_held),
        ai_budget_paise_posted = ai_budget_paise_posted - v_cost_to_deduct,
        ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_res.budget_paise_held),
        updated_at = NOW()
    WHERE user_id = v_owner_id
    RETURNING chat_posted, ai_budget_paise_posted INTO v_new_credit_bal, v_new_budget_bal;
  END IF;

  UPDATE credit_reservations
  SET status = 'SETTLED',
      actual_cost_paise = v_cost_to_deduct,
      closed_at = NOW()
  WHERE id = p_reservation_id;

  IF v_credits_to_deduct > 0 THEN
    INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
    VALUES (
      v_owner_id,
      'settle:' || p_reservation_id::TEXT || ':' || v_res.credit_type,
      v_res.credit_type,
      -v_credits_to_deduct,
      v_new_credit_bal,
      CASE WHEN v_res.credit_type = 'scan' THEN 'audit_settled'
           WHEN v_res.credit_type = 'chat' THEN 'chat_settled'
           ELSE 'fix_unlock_settled' END,
      COALESCE(v_res.audit_id, p_reservation_id::TEXT)
    )
    ON CONFLICT (idempotency_key) DO NOTHING;
  END IF;

  IF v_cost_to_deduct > 0 THEN
    INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
    VALUES (
      v_owner_id,
      'settle:' || p_reservation_id::TEXT || ':budget_paise',
      'budget_paise',
      -v_cost_to_deduct,
      v_new_budget_bal,
      'ai_cost_settled',
      COALESCE(v_res.audit_id, p_reservation_id::TEXT)
    )
    ON CONFLICT (idempotency_key) DO NOTHING;
  END IF;

  -- Decrement platform prepay tracker atomically
  SELECT * INTO v_prepay
  FROM platform_prepay_tracker
  WHERE id = 1
  FOR UPDATE;

  IF FOUND THEN
    UPDATE platform_prepay_tracker
    SET estimated_prepay_paise_remaining = GREATEST(0, estimated_prepay_paise_remaining - v_cost_to_deduct),
        updated_at = NOW()
    WHERE id = 1
    RETURNING * INTO v_prepay;

    IF v_prepay.estimated_prepay_paise_remaining <= v_prepay.low_balance_alert_threshold_paise THEN
      v_low_triggered := TRUE;
    END IF;
  END IF;

  RETURN QUERY SELECT
    TRUE,
    'SETTLED',
    v_cost_to_deduct,
    COALESCE(v_prepay.estimated_prepay_paise_remaining, 0),
    v_low_triggered;
END;
$$;

-- =====================================================================
-- RPC 3: release_reservation(...)
-- Atomically transitions RESERVED -> RELEASED and frees all held balances
-- with ZERO charge to posted balances.
-- =====================================================================
CREATE OR REPLACE FUNCTION release_reservation(
  p_reservation_id UUID,
  p_reason TEXT
)
RETURNS TABLE (
  ok BOOLEAN,
  status TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_owner_id TEXT;
  v_res credit_reservations%ROWTYPE;
BEGIN
  SELECT user_id INTO v_owner_id
  FROM credit_reservations
  WHERE id = p_reservation_id;

  IF NOT FOUND THEN
    RETURN QUERY SELECT FALSE, 'NOT_FOUND';
    RETURN;
  END IF;

  PERFORM 1 FROM user_wallets WHERE user_id = v_owner_id FOR UPDATE;

  SELECT * INTO v_res
  FROM credit_reservations
  WHERE id = p_reservation_id
  FOR UPDATE;

  IF v_res.status IN ('RELEASED', 'EXPIRED') THEN
    RETURN QUERY SELECT TRUE, v_res.status;
    RETURN;
  END IF;

  IF v_res.status <> 'RESERVED' THEN
    RETURN QUERY SELECT FALSE, v_res.status;
    RETURN;
  END IF;

  IF v_res.credit_type = 'scan' THEN
    UPDATE user_wallets
    SET scans_held = GREATEST(0, scans_held - v_res.credits_held),
        ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_res.budget_paise_held),
        updated_at = NOW()
    WHERE user_id = v_owner_id;
  ELSIF v_res.credit_type = 'fix_unlock' THEN
    UPDATE user_wallets
    SET fix_unlocks_held = GREATEST(0, fix_unlocks_held - v_res.credits_held),
        ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_res.budget_paise_held),
        updated_at = NOW()
    WHERE user_id = v_owner_id;
  ELSE
    UPDATE user_wallets
    SET chat_held = GREATEST(0, chat_held - v_res.credits_held),
        ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_res.budget_paise_held),
        updated_at = NOW()
    WHERE user_id = v_owner_id;
  END IF;

  UPDATE credit_reservations
  SET status = 'RELEASED',
      actual_cost_paise = 0,
      closed_at = NOW()
  WHERE id = p_reservation_id;

  -- Record zero-delta release marker for auditability if desired? Skip 0-delta noise or keep clean;
  -- posted balances remain untouched so SUM(wallet_ledger.delta) stays exact.
  RETURN QUERY SELECT TRUE, 'RELEASED';
END;
$$;

-- =====================================================================
-- RPC 4: grant_razorpay_credits(...)
-- Atomically records razorpay_transactions (idempotent on event_id & payment_id),
-- credits user_wallets, and writes immutable wallet_ledger rows.
-- =====================================================================
CREATE OR REPLACE FUNCTION grant_razorpay_credits(
  p_event_id TEXT,
  p_payment_id TEXT,
  p_order_id TEXT,
  p_subscription_id TEXT,
  p_user_id TEXT,
  p_plan_key TEXT,
  p_amount_paise BIGINT,
  p_scans INTEGER,
  p_fix_unlocks INTEGER,
  p_chats INTEGER,
  p_budget_paise BIGINT,
  p_period_end TIMESTAMPTZ
)
RETURNS TABLE (
  ok BOOLEAN,
  duplicate BOOLEAN,
  reason TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_wallet user_wallets%ROWTYPE;
  v_next_plan TEXT;
BEGIN
  PERFORM ensure_user_wallet(p_user_id);

  SELECT * INTO v_wallet
  FROM user_wallets
  WHERE user_id = p_user_id
  FOR UPDATE;

  IF EXISTS (
    SELECT 1 FROM razorpay_transactions
    WHERE razorpay_event_id = p_event_id OR razorpay_payment_id = p_payment_id
  ) THEN
    RETURN QUERY SELECT TRUE, TRUE, 'duplicate_razorpay_event';
    RETURN;
  END IF;

  INSERT INTO razorpay_transactions (
    user_id,
    razorpay_event_id,
    razorpay_payment_id,
    razorpay_order_id,
    razorpay_subscription_id,
    plan_key,
    amount_paise,
    currency,
    status
  )
  VALUES (
    p_user_id,
    p_event_id,
    p_payment_id,
    p_order_id,
    p_subscription_id,
    p_plan_key,
    GREATEST(p_amount_paise, 0),
    'INR',
    'captured'
  );

  v_next_plan := CASE
    WHEN p_plan_key = 'pro_monthly' THEN 'pro_monthly'
    WHEN p_plan_key = 'launch_pass' AND v_wallet.plan = 'free' THEN 'launch_pass'
    ELSE v_wallet.plan
  END;

  UPDATE user_wallets
  SET plan = v_next_plan,
      razorpay_subscription_id = COALESCE(p_subscription_id, razorpay_subscription_id),
      subscription_status = CASE
        WHEN p_subscription_id IS NOT NULL THEN 'active'
        ELSE subscription_status
      END,
      scans_posted = scans_posted + GREATEST(p_scans, 0),
      fix_unlocks_posted = fix_unlocks_posted + GREATEST(p_fix_unlocks, 0),
      chat_posted = chat_posted + GREATEST(p_chats, 0),
      ai_budget_paise_posted = ai_budget_paise_posted + GREATEST(p_budget_paise, 0),
      current_period_end = COALESCE(p_period_end, current_period_end),
      updated_at = NOW()
  WHERE user_id = p_user_id
  RETURNING * INTO v_wallet;

  IF p_scans > 0 THEN
    INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
    VALUES (
      p_user_id,
      'rzp:' || p_event_id || ':scan',
      'scan',
      p_scans,
      v_wallet.scans_posted,
      'razorpay_' || p_plan_key,
      p_payment_id
    )
    ON CONFLICT (idempotency_key) DO NOTHING;
  END IF;

  IF p_fix_unlocks > 0 THEN
    INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
    VALUES (
      p_user_id,
      'rzp:' || p_event_id || ':fix_unlock',
      'fix_unlock',
      p_fix_unlocks,
      v_wallet.fix_unlocks_posted,
      'razorpay_' || p_plan_key,
      p_payment_id
    )
    ON CONFLICT (idempotency_key) DO NOTHING;
  END IF;

  IF p_chats > 0 THEN
    INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
    VALUES (
      p_user_id,
      'rzp:' || p_event_id || ':chat',
      'chat',
      p_chats,
      v_wallet.chat_posted,
      'razorpay_' || p_plan_key,
      p_payment_id
    )
    ON CONFLICT (idempotency_key) DO NOTHING;
  END IF;

  IF p_budget_paise > 0 THEN
    INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
    VALUES (
      p_user_id,
      'rzp:' || p_event_id || ':budget_paise',
      'budget_paise',
      p_budget_paise,
      v_wallet.ai_budget_paise_posted,
      'razorpay_' || p_plan_key,
      p_payment_id
    )
    ON CONFLICT (idempotency_key) DO NOTHING;
  END IF;

  RETURN QUERY SELECT TRUE, FALSE, 'granted';
END;
$$;

-- =====================================================================
-- RPC 5: reap_stale_reservations()
-- Unlocks all expired RESERVED holds from crashed workers and marks EXPIRED.
-- =====================================================================
CREATE OR REPLACE FUNCTION reap_stale_reservations()
RETURNS TABLE (
  reaped_count INTEGER,
  freed_credits BIGINT,
  freed_budget_paise BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_rec RECORD;
  v_locked credit_reservations%ROWTYPE;
  v_count INTEGER := 0;
  v_credits BIGINT := 0;
  v_budget BIGINT := 0;
BEGIN
  FOR v_rec IN
    SELECT id, user_id
    FROM credit_reservations
    WHERE status = 'RESERVED' AND expires_at < NOW()
    ORDER BY expires_at ASC
  LOOP
    -- Strict lock order: user_wallets -> credit_reservations
    PERFORM 1 FROM user_wallets WHERE user_id = v_rec.user_id FOR UPDATE;

    SELECT * INTO v_locked
    FROM credit_reservations
    WHERE id = v_rec.id
      AND status = 'RESERVED'
      AND expires_at < NOW()
    FOR UPDATE SKIP LOCKED;

    IF NOT FOUND THEN
      CONTINUE;
    END IF;

    IF v_locked.credit_type = 'scan' THEN
      UPDATE user_wallets
      SET scans_held = GREATEST(0, scans_held - v_locked.credits_held),
          ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_locked.budget_paise_held),
          updated_at = NOW()
      WHERE user_id = v_locked.user_id;
    ELSIF v_locked.credit_type = 'fix_unlock' THEN
      UPDATE user_wallets
      SET fix_unlocks_held = GREATEST(0, fix_unlocks_held - v_locked.credits_held),
          ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_locked.budget_paise_held),
          updated_at = NOW()
      WHERE user_id = v_locked.user_id;
    ELSE
      UPDATE user_wallets
      SET chat_held = GREATEST(0, chat_held - v_locked.credits_held),
          ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_locked.budget_paise_held),
          updated_at = NOW()
      WHERE user_id = v_locked.user_id;
    END IF;

    UPDATE credit_reservations
    SET status = 'EXPIRED',
        actual_cost_paise = 0,
        closed_at = NOW()
    WHERE id = v_locked.id;

    v_count := v_count + 1;
    v_credits := v_credits + v_locked.credits_held;
    v_budget := v_budget + v_locked.budget_paise_held;
  END LOOP;

  RETURN QUERY SELECT v_count, v_credits, v_budget;
END;
$$;

-- Lock down SECURITY DEFINER RPC execution strictly to server/service_role
REVOKE EXECUTE ON FUNCTION ensure_user_wallet(TEXT) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION reserve_credits(TEXT, TEXT, TEXT, TEXT, INTEGER, BIGINT) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION settle_reservation(UUID, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION release_reservation(UUID, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION grant_razorpay_credits(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, BIGINT, INTEGER, INTEGER, INTEGER, BIGINT, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION reap_stale_reservations() FROM PUBLIC, anon, authenticated;
