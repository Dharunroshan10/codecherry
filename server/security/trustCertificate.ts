import crypto from 'node:crypto';
import type { SeverityLevel, TrustCertificate } from '../types.ts';

function getSigningSecret(): string {
  return (
    process.env.SESSION_SECRET?.trim() ||
    process.env.BETTER_AUTH_SECRET?.trim() ||
    'codecherry-public-cert-v2'
  );
}

function canonicalPayload(cert: Omit<TrustCertificate, 'signatureHmac' | 'badgeMarkdown'>): string {
  return [
    cert.certificateId,
    cert.targetLabel,
    cert.commitSha,
    cert.score,
    cert.grade,
    cert.status,
    cert.criticalCount,
    cert.highCount,
    cert.attackChainCount,
    cert.verifiedFixesCount,
    cert.issuedAt,
  ].join('|');
}

function computeGrade(
  score: number,
  criticalCount: number,
  highCount: number,
): TrustCertificate['grade'] {
  if (score >= 95 && criticalCount === 0 && highCount === 0) return 'A+';
  if (score >= 88 && criticalCount === 0 && highCount === 0) return 'A';
  if (score >= 75 && criticalCount === 0) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function issueTrustCertificate(params: {
  auditId: string;
  targetLabel: string;
  commitSha: string;
  score: number;
  counts: Record<SeverityLevel, number>;
  attackChainCount: number;
  verifiedFixesCount: number;
  issuedAt?: string;
}): TrustCertificate {
  const safeScore = Math.max(0, Math.min(100, Math.round(params.score)));
  const criticalCount = params.counts.CRITICAL ?? 0;
  const highCount = params.counts.HIGH ?? 0;
  const grade = computeGrade(safeScore, criticalCount, highCount);
  const status: TrustCertificate['status'] =
    criticalCount === 0 && safeScore >= 75 ? 'PASS' : 'ACTION_REQUIRED';
  const issuedAt = params.issuedAt ?? new Date().toISOString();
  const certificateId = `cc-cert-${crypto
    .createHash('sha256')
    .update(`${params.auditId}:${params.commitSha}:${safeScore}`)
    .digest('hex')
    .slice(0, 12)}`;

  const unsigned = {
    certificateId,
    targetLabel: params.targetLabel.slice(0, 120),
    commitSha: params.commitSha.slice(0, 40),
    score: safeScore,
    grade,
    status,
    criticalCount,
    highCount,
    attackChainCount: params.attackChainCount,
    verifiedFixesCount: params.verifiedFixesCount,
    issuedAt,
  };

  const signatureHmac = crypto
    .createHmac('sha256', getSigningSecret())
    .update(canonicalPayload(unsigned))
    .digest('hex');

  const badgeMarkdown = `[![CodeCherry Security ${grade} (${safeScore}/100)](/api/certificates/${encodeURIComponent(
    params.auditId,
  )}/badge.svg)](/api/certificates/${encodeURIComponent(params.auditId)}/badge.svg)`;

  return {
    ...unsigned,
    signatureHmac,
    badgeMarkdown,
  };
}

export function verifyTrustCertificate(cert: TrustCertificate): boolean {
  const expected = crypto
    .createHmac('sha256', getSigningSecret())
    .update(canonicalPayload(cert))
    .digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(cert.signatureHmac || '', 'utf8');
  if (a.byteLength !== b.byteLength) return false;
  return crypto.timingSafeEqual(a, b);
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function renderTrustBadgeSvg(cert: Pick<TrustCertificate, 'grade' | 'score' | 'status'>): string {
  const rightColor =
    cert.grade === 'A+' || cert.grade === 'A'
      ? '#0E6B47'
      : cert.grade === 'B'
        ? '#1D4ED8'
        : cert.grade === 'C'
          ? '#B45309'
          : '#B3362B';
  const leftText = 'CodeCherry Security';
  const rightText = escapeXml(`${cert.grade} · ${cert.score}/100`);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="232" height="24" role="img" aria-label="${leftText}: ${rightText}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>
    <stop offset="1" stop-opacity=".12"/>
  </linearGradient>
  <clipPath id="r"><rect width="232" height="24" rx="5" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="136" height="24" fill="#18181B"/>
    <rect x="136" width="96" height="24" fill="${rightColor}"/>
    <rect width="232" height="24" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif" font-size="11.5" font-weight="600">
    <text x="68" y="16">${leftText}</text>
    <text x="184" y="16">${rightText}</text>
  </g>
</svg>`;
}
