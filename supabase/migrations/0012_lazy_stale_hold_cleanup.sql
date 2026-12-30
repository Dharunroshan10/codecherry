-- CodeCherry Migration 0012: Lazy Per-User Stale-Hold Cleanup in reserve_credits()
--
-- Safe to apply on top of 0011_metered_wallet_razorpay.sql (and safe to re-run).
-- Preserves reap_stale_reservations() intact for periodic global sweeps.
--
-- Behavior:
-- - Immediately after locking user_wallets for p_user_id (FOR UPDATE) and BEFORE
--   checking idempotency / available credits / AI budget, reserve_credits() expires
--   any credit_reservations rows belonging to p_user_id where status = 'RESERVED'
--   and expires_at < NOW(), using FOR UPDATE SKIP LOCKED in consistent lock order
--   (user_wallets -> credit_reservations).
-- - Subtracts those freed holds from scans_held, fix_unlocks_held, chat_held, and
--   ai_budget_paise_held clamped with GREATEST(0, ...).
-- - NEVER modifies *_posted columns for expired holds.

-- Fast per-user lookup for expired active holds (near-zero cost when none exist)
CREATE INDEX IF NOT EXISTS idx_credit_reservations_user_active_expiry
  ON credit_reservations (user_id, expires_at ASC, id ASC)
  WHERE status = 'RESERVED';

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
  v_freed_scans INTEGER := 0;
  v_freed_fix_unlocks INTEGER := 0;
  v_freed_chats INTEGER := 0;
  v_freed_budget BIGINT := 0;
  v_expired_count INTEGER := 0;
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

  -- Strict lock order: user_wallets -> credit_reservations (matches reap_stale_reservations)
  SELECT * INTO v_wallet
  FROM user_wallets
  WHERE user_id = p_user_id
  FOR UPDATE;

  -- Lazy per-user stale-hold cleanup BEFORE checking idempotency or available balances.
  -- Uses FOR UPDATE SKIP LOCKED so any concurrent sweep never blocks or double-frees.
  WITH expired_holds AS (
    SELECT id
    FROM credit_reservations
    WHERE user_id = p_user_id
      AND status = 'RESERVED'
      AND expires_at < NOW()
    ORDER BY expires_at ASC, id ASC
    FOR UPDATE SKIP LOCKED
  ),
  marked_expired AS (
    UPDATE credit_reservations r
    SET status = 'EXPIRED',
        actual_cost_paise = 0,
        closed_at = NOW()
    FROM expired_holds e
    WHERE r.id = e.id
    RETURNING r.credit_type, r.credits_held, r.budget_paise_held
  )
  SELECT
    COALESCE(SUM(CASE WHEN credit_type = 'scan' THEN credits_held ELSE 0 END), 0)::INTEGER,
    COALESCE(SUM(CASE WHEN credit_type = 'fix_unlock' THEN credits_held ELSE 0 END), 0)::INTEGER,
    COALESCE(SUM(CASE WHEN credit_type = 'chat' THEN credits_held ELSE 0 END), 0)::INTEGER,
    COALESCE(SUM(budget_paise_held), 0)::BIGINT,
    COUNT(*)::INTEGER
  INTO
    v_freed_scans,
    v_freed_fix_unlocks,
    v_freed_chats,
    v_freed_budget,
    v_expired_count
  FROM marked_expired;

  IF v_expired_count > 0 THEN
    -- Only decrement *_held columns (clamped >= 0). NEVER modify *_posted for unreleased holds.
    UPDATE user_wallets
    SET scans_held = GREATEST(0, scans_held - v_freed_scans),
        fix_unlocks_held = GREATEST(0, fix_unlocks_held - v_freed_fix_unlocks),
        chat_held = GREATEST(0, chat_held - v_freed_chats),
        ai_budget_paise_held = GREATEST(0, ai_budget_paise_held - v_freed_budget),
        updated_at = NOW()
    WHERE user_id = p_user_id
    RETURNING * INTO v_wallet;
  END IF;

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
    -- If previously RELEASED or EXPIRED (including just lazily expired above), fall through to re-reserve cleanly on same row!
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

-- Keep SECURITY DEFINER RPC strictly locked down to server/service_role
REVOKE EXECUTE ON FUNCTION reserve_credits(TEXT, TEXT, TEXT, TEXT, INTEGER, BIGINT) FROM PUBLIC, anon, authenticated;
