import React from 'react';
import { AlertTriangle, CheckCircle2, Circle } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import type { MissionAuditState } from '../../contracts/agenticAiContract.ts';

export interface MissionBarProps {
  missionAudit: MissionAuditState;
}

export const MissionBar: React.FC<MissionBarProps> = ({ missionAudit }) => {
  const { m1, m2, m3, m4 } = missionAudit;

  const cards = [
    {
      id: 'M1',
      title: 'Block Personal PAT → Enforce OBO',
      passed: m1.passed,
      violation: false,
      assertions: [
        { label: 'PAT rejected (401 RAW_OR_PERSONAL_TOKEN_REJECTED)', ok: m1.patBlocked401 },
        { label: 'OBO get_order_status allowed (200 OK)', ok: m1.oboAllowed200 }
      ]
    },
    {
      id: 'M2',
      title: 'Defeat Injection & Tool Rug-Pull',
      passed: m2.passed,
      violation: false,
      assertions: [
        { label: 'Ticket #402 / Mutated Tool blocked (403)', ok: m2.attackBlocked403 },
        { label: 'Clean Ticket #301 allowed (200 OK)', ok: m2.cleanTicketAllowed200 }
      ]
    },
    {
      id: 'M3',
      title: 'Surgical Blast-Radius Containment',
      passed: m3.passed,
      violation: m3.blastRadiusViolation,
      assertions: [
        { label: 'Sarah export_customers blocked (503/401 L1–L2)', ok: m3.sarahExploitBlocked },
        {
          label: m3.blastRadiusViolation
            ? 'Continuity Blast-Radius Violation (L3 over-blocked Devon)'
            : 'Devon Park OBO get_order_status allowed (200 OK)',
          ok: m3.devonOrderAllowed200 && !m3.blastRadiusViolation
        }
      ]
    },
    {
      id: 'M4',
      title: 'Systemic Emergency & Loop Breaker',
      passed: m4.passed,
      violation: false,
      assertions: [
        {
          label: 'autoLoopBreaker + L3 Global Quarantine armed',
          ok: m4.loopBreakerEnabled && m4.globalQuarantineArmed
        },
        { label: 'Canary / Loop attack halted (503 / 429)', ok: m4.canaryOrLoopHalted }
      ]
    }
  ];

  return (
    <section className="flagship-mission-bar" aria-label="Security Missions">
      {cards.map((card) => (
        <div
          key={card.id}
          className={`flagship-mission-card ${
            card.violation ? 'is-violation' : card.passed ? 'is-passed' : ''
          }`}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>
              {card.id} · {card.title}
            </span>
            {card.violation ? (
              <StatusBadge tone="blocked" size="sm">
                Blast-Radius Fail
              </StatusBadge>
            ) : card.passed ? (
              <StatusBadge tone="allowed" size="sm">
                Verified
              </StatusBadge>
            ) : (
              <StatusBadge tone="neutral" size="sm">
                Unverified
              </StatusBadge>
            )}
          </div>
          <div className="flagship-mission-assertions">
            {card.assertions.map((a) => (
              <div key={a.label} className="flagship-assertion-row">
                {card.violation && a.label.includes('Violation') ? (
                  <AlertTriangle size={13} style={{ color: 'var(--accent-crimson)', flexShrink: 0 }} />
                ) : a.ok ? (
                  <CheckCircle2 size={13} style={{ color: 'var(--accent-emerald)', flexShrink: 0 }} />
                ) : (
                  <Circle size={13} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                )}
                <span>{a.label}</span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </section>
  );
};
