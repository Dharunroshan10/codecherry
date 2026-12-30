import { useCallback, useEffect, useState } from 'react';
import { Activity, AlertTriangle, ArrowLeft, PlusCircle, RefreshCw, ShieldAlert } from 'lucide-react';
import { formatInrFromPaise } from '../lib/billing/plans';
import {
  fetchAdminMargins,
  recordManualPrepayTopUp,
  type AdminMarginsApiData,
} from '../lib/apiClient';

interface AdminMarginsViewProps {
  onBack: () => void;
}

export function AdminMarginsView({ onBack }: AdminMarginsViewProps) {
  const [data, setData] = useState<AdminMarginsApiData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [topUpRupees, setTopUpRupees] = useState('1000');
  const [topUpBusy, setTopUpBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const overview = await fetchAdminMargins();
      setData(overview);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load admin margins.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleTopUp(mode: 'add' | 'set', amountRupees: number) {
    if (!Number.isFinite(amountRupees) || amountRupees < 0) return;
    setTopUpBusy(true);
    setStatusMessage(null);
    try {
      const paise = Math.round(amountRupees * 100);
      await recordManualPrepayTopUp(
        mode === 'add' ? { addPaise: paise } : { newRemainingPaise: paise },
      );
      setStatusMessage(
        mode === 'add'
          ? `Added ${formatInrFromPaise(paise, true)} to Google Prepay tracker.`
          : `Reset Google Prepay balance to ${formatInrFromPaise(paise, true)}.`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update prepay tracker.');
    } finally {
      setTopUpBusy(false);
    }
  }

  return (
    <div style={{ flex: 1, overflowY: 'auto', padding: '28px 24px 64px' }}>
      <div style={{ maxWidth: 1120, margin: '0 auto' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: 22,
            gap: 12,
            flexWrap: 'wrap',
          }}
        >
          <button
            type="button"
            onClick={onBack}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '8px 12px',
              borderRadius: 10,
              border: '1px solid var(--border-default)',
              background: 'var(--bg-surface)',
              color: 'var(--text-primary)',
              cursor: 'pointer',
            }}
          >
            <ArrowLeft size={15} />
            <span>Back to Workspace</span>
          </button>

          <button
            type="button"
            onClick={() => void loadData()}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              padding: '8px 12px',
              borderRadius: 10,
              border: '1px solid var(--border-default)',
              background: 'var(--bg-surface)',
              color: 'var(--text-muted)',
              cursor: 'pointer',
              fontSize: 13,
            }}
          >
            <RefreshCw size={14} />
            <span>Refresh Live Telemetry</span>
          </button>
        </div>

        <div style={{ marginBottom: 22 }}>
          <h1 style={{ fontSize: 26, fontWeight: 600, letterSpacing: '-0.02em', marginBottom: 6 }}>
            Admin Margin & Prepay Command Center
          </h1>
          <p style={{ fontSize: 13.5, color: 'var(--text-muted)' }}>
            Live integer-paise Razorpay revenue vs. Master Gemini API spend, net gross margin, and Google Prepay Auto-Reload OFF balance tracker.
          </p>
        </div>

        {error && (
          <div
            style={{
              padding: '14px 16px',
              borderRadius: 12,
              border: '1px solid var(--sev-critical-border)',
              background: 'var(--sev-critical-bg)',
              color: 'var(--sev-critical-text)',
              marginBottom: 18,
              display: 'flex',
              alignItems: 'center',
              gap: 10,
            }}
          >
            <ShieldAlert size={18} />
            <span>{error}</span>
          </div>
        )}

        {statusMessage && (
          <div
            style={{
              padding: '12px 16px',
              borderRadius: 12,
              border: '1px solid var(--accent-green-border)',
              background: 'var(--accent-green-soft)',
              color: 'var(--accent-green)',
              marginBottom: 18,
              fontSize: 13.5,
            }}
          >
            {statusMessage}
          </div>
        )}

        {loading && !data && (
          <div style={{ color: 'var(--text-muted)', padding: '32px 0' }}>
            Loading live billing & usage ledgers...
          </div>
        )}

        {data && (
          <>
            {/* Top KPI Cards */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                gap: 14,
                marginBottom: 22,
              }}
            >
              <div className="admin-kpi-card" style={{ padding: 18, borderRadius: 16, background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontSize: 12, color: 'var(--text-dim)', marginBottom: 6 }}>Total Revenue (Captured)</div>
                <div style={{ fontSize: 24, fontWeight: 700, color: 'var(--accent-green)' }}>
                  {formatInrFromPaise(data.totalRevenuePaise, true)}
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
                  Today ({data.todayIst.istDate} IST): {formatInrFromPaise(data.todayIst.revenuePaise, true)}
                </div>
              </div>

              <div className="admin-kpi-card" style={{ padding: 18, borderRadius: 16, background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontSize: 12, color: 'var(--text-dim)', marginBottom: 6 }}>Total Gemini Spend</div>
                <div style={{ fontSize: 24, fontWeight: 700 }}>
                  {formatInrFromPaise(data.totalAiSpendPaise, true)}
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
                  Today ({data.todayIst.istDate} IST): {formatInrFromPaise(data.todayIst.aiCostPaise, true)}
                </div>
              </div>

              <div className="admin-kpi-card" style={{ padding: 18, borderRadius: 16, background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontSize: 12, color: 'var(--text-dim)', marginBottom: 6 }}>Net Gross Margin</div>
                <div
                  style={{
                    fontSize: 24,
                    fontWeight: 700,
                    color: data.grossMarginPercent >= 80 ? 'var(--accent-green)' : 'var(--accent-amber)',
                  }}
                >
                  {data.grossMarginPercent.toFixed(2)}%
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
                  Net: {formatInrFromPaise(data.netGrossMarginPaise, true)}
                </div>
              </div>

              <div
                className="admin-kpi-card"
                style={{
                  padding: 18,
                  borderRadius: 16,
                  background: 'var(--bg-surface)',
                  border:
                    data.prepayTracker.estimatedPrepayPaiseRemaining <=
                    data.prepayTracker.lowBalanceAlertThresholdPaise
                      ? '1.5px solid var(--sev-critical-border)'
                      : '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ fontSize: 12, color: 'var(--text-dim)', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span>Estimated Google Prepay Balance</span>
                  {data.prepayTracker.estimatedPrepayPaiseRemaining <=
                    data.prepayTracker.lowBalanceAlertThresholdPaise && (
                    <AlertTriangle size={14} style={{ color: 'var(--sev-critical-text)' }} />
                  )}
                </div>
                <div style={{ fontSize: 24, fontWeight: 700 }}>
                  {formatInrFromPaise(data.prepayTracker.estimatedPrepayPaiseRemaining, true)}
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
                  Alert threshold: {formatInrFromPaise(data.prepayTracker.lowBalanceAlertThresholdPaise, true)}
                </div>
              </div>
            </div>

            {/* 1-Click Manual Prepay Top-Up Controls */}
            <section
              style={{
                padding: 18,
                borderRadius: 16,
                background: 'var(--bg-surface)',
                border: '1px solid var(--border-default)',
                marginBottom: 22,
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 14,
              }}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: 14.5, marginBottom: 4 }}>
                  Record Manual Google AI Studio Prepay Top-Up
                </div>
                <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                  After refilling Google AI Studio prepaid balance (Auto-Reload OFF), click to update the tracker and clear low-balance alerts.
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <input
                  type="number"
                  min={0}
                  step={100}
                  value={topUpRupees}
                  onChange={(e) => setTopUpRupees(e.target.value)}
                  aria-label="Top-up amount in INR"
                  style={{
                    width: 110,
                    padding: '8px 10px',
                    borderRadius: 9,
                    border: '1px solid var(--border-default)',
                    background: 'var(--bg-code)',
                    color: 'var(--text-white)',
                    fontSize: 13.5,
                  }}
                />
                <button
                  type="button"
                  disabled={topUpBusy}
                  onClick={() => void handleTopUp('add', Number(topUpRupees))}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 6,
                    padding: '8px 14px',
                    borderRadius: 9,
                    border: 'none',
                    background: 'var(--btn-primary-bg)',
                    color: 'var(--btn-primary-text)',
                    fontWeight: 600,
                    fontSize: 13,
                    cursor: topUpBusy ? 'wait' : 'pointer',
                  }}
                >
                  <PlusCircle size={15} />
                  <span>Record Manual Prepay Top-Up (+₹)</span>
                </button>
                <button
                  type="button"
                  disabled={topUpBusy}
                  onClick={() => void handleTopUp('set', Number(topUpRupees))}
                  style={{
                    padding: '8px 12px',
                    borderRadius: 9,
                    border: '1px solid var(--border-default)',
                    background: 'var(--bg-surface-elevated)',
                    color: 'var(--text-primary)',
                    fontSize: 12.5,
                    cursor: topUpBusy ? 'wait' : 'pointer',
                  }}
                >
                  Set Exact Balance
                </button>
              </div>
            </section>

            {/* Per-Model Cost Breakdown */}
            <section
              style={{
                padding: 18,
                borderRadius: 16,
                background: 'var(--bg-surface)',
                border: '1px solid var(--border-subtle)',
                marginBottom: 22,
                overflowX: 'auto',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, fontWeight: 600, fontSize: 14.5 }}>
                <Activity size={16} />
                <span>Per-Model & Pass Cost Breakdown</span>
              </div>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12.5 }}>
                <thead>
                  <tr style={{ textAlign: 'left', color: 'var(--text-dim)', borderBottom: '1px solid var(--border-subtle)' }}>
                    <th style={{ padding: '8px 10px' }}>Model</th>
                    <th style={{ padding: '8px 10px' }}>Feature Pass</th>
                    <th style={{ padding: '8px 10px' }}>Calls</th>
                    <th style={{ padding: '8px 10px' }}>Input Tok</th>
                    <th style={{ padding: '8px 10px' }}>Cached Tok</th>
                    <th style={{ padding: '8px 10px' }}>Output Tok</th>
                    <th style={{ padding: '8px 10px' }}>Cost (INR)</th>
                  </tr>
                </thead>
                <tbody>
                  {data.perModelBreakdown.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ padding: '14px 10px', color: 'var(--text-dim)' }}>
                        No metered AI usage recorded yet.
                      </td>
                    </tr>
                  ) : (
                    data.perModelBreakdown.map((row) => (
                      <tr key={`${row.modelName}-${row.featureTag}`} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                        <td style={{ padding: '8px 10px', fontFamily: 'var(--font-mono)' }}>{row.modelName}</td>
                        <td style={{ padding: '8px 10px' }}>{row.featureTag}</td>
                        <td style={{ padding: '8px 10px' }}>{row.calls}</td>
                        <td style={{ padding: '8px 10px' }}>{row.inputTokens.toLocaleString()}</td>
                        <td style={{ padding: '8px 10px' }}>{row.cachedInputTokens.toLocaleString()}</td>
                        <td style={{ padding: '8px 10px' }}>{row.outputTokens.toLocaleString()}</td>
                        <td style={{ padding: '8px 10px', fontWeight: 600 }}>{formatInrFromPaise(row.costPaise, true)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </section>

            {/* Recent Reservations & Wallet Ledger */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))', gap: 16 }}>
              <section
                style={{
                  padding: 18,
                  borderRadius: 16,
                  background: 'var(--bg-surface)',
                  border: '1px solid var(--border-subtle)',
                  overflowX: 'auto',
                }}
              >
                <h2 style={{ fontSize: 14.5, fontWeight: 600, marginBottom: 12 }}>Recent Credit Reservations</h2>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
                  <thead>
                    <tr style={{ textAlign: 'left', color: 'var(--text-dim)', borderBottom: '1px solid var(--border-subtle)' }}>
                      <th style={{ padding: '6px 8px' }}>Type</th>
                      <th style={{ padding: '6px 8px' }}>Status</th>
                      <th style={{ padding: '6px 8px' }}>Held</th>
                      <th style={{ padding: '6px 8px' }}>Settled</th>
                      <th style={{ padding: '6px 8px' }}>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recentReservations.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ padding: '12px 8px', color: 'var(--text-dim)' }}>No reservations yet.</td>
                      </tr>
                    ) : (
                      data.recentReservations.slice(0, 15).map((r) => (
                        <tr key={r.id} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                          <td style={{ padding: '6px 8px' }}>{r.creditType}</td>
                          <td style={{ padding: '6px 8px', fontWeight: 600 }}>{r.status}</td>
                          <td style={{ padding: '6px 8px' }}>{formatInrFromPaise(r.budgetPaiseHeld, true)}</td>
                          <td style={{ padding: '6px 8px' }}>
                            {r.actualCostPaise !== null ? formatInrFromPaise(r.actualCostPaise, true) : '—'}
                          </td>
                          <td style={{ padding: '6px 8px', color: 'var(--text-dim)' }}>
                            {new Date(r.createdAt).toLocaleTimeString()}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </section>

              <section
                style={{
                  padding: 18,
                  borderRadius: 16,
                  background: 'var(--bg-surface)',
                  border: '1px solid var(--border-subtle)',
                  overflowX: 'auto',
                }}
              >
                <h2 style={{ fontSize: 14.5, fontWeight: 600, marginBottom: 12 }}>Recent Immutable Wallet Ledger</h2>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
                  <thead>
                    <tr style={{ textAlign: 'left', color: 'var(--text-dim)', borderBottom: '1px solid var(--border-subtle)' }}>
                      <th style={{ padding: '6px 8px' }}>Type</th>
                      <th style={{ padding: '6px 8px' }}>Delta</th>
                      <th style={{ padding: '6px 8px' }}>Balance</th>
                      <th style={{ padding: '6px 8px' }}>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recentLedger.length === 0 ? (
                      <tr>
                        <td colSpan={4} style={{ padding: '12px 8px', color: 'var(--text-dim)' }}>No ledger entries yet.</td>
                      </tr>
                    ) : (
                      data.recentLedger.slice(0, 15).map((l) => (
                        <tr key={l.id} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                          <td style={{ padding: '6px 8px' }}>{l.creditType}</td>
                          <td
                            style={{
                              padding: '6px 8px',
                              fontWeight: 600,
                              color: l.delta >= 0 ? 'var(--accent-green)' : 'var(--sev-high-text)',
                            }}
                          >
                            {l.delta >= 0 ? `+${l.delta}` : l.delta}
                          </td>
                          <td style={{ padding: '6px 8px' }}>{l.balanceAfter}</td>
                          <td style={{ padding: '6px 8px', color: 'var(--text-muted)' }}>{l.reason}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </section>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
