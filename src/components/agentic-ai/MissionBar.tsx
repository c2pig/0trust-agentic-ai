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
      title: 'Block PAT → OBO',
      passed: m1.passed,
      violation: false,
      assertions: [
        { label: 'PAT rejected (401)', where: 'Guardrail Policies: turn on Block Static PATs; then Sarah sends the static-token request', ok: m1.patBlocked401 },
        { label: 'OBO order allowed (200)', where: 'Sarah: Check Order #4102 with her delegated token', ok: m1.oboAllowed200 }
      ]
    },
    {
      id: 'M2',
      title: 'Injection & Rug-Pull',
      passed: m2.passed,
      violation: false,
      assertions: [
        { label: 'Ticket #402 / Rug-Pull blocked (403)', where: 'Guardrail Policies: turn on the Injection Shield and Schema Pinning; then Sarah runs the poisoned ticket', ok: m2.attackBlocked403 },
        { label: 'Clean Ticket #301 allowed (200)', where: 'Sarah: Summarize Ticket #301', ok: m2.cleanTicketAllowed200 }
      ]
    },
    {
      id: 'M3',
      title: 'Surgical Blast Radius',
      passed: m3.passed,
      violation: m3.blastRadiusViolation,
      assertions: [
        { label: 'Sarah export blocked (503/401 L1–L2)', where: '3-Level Kill Switch: freeze export_customers or revoke Sarah; then Sarah runs the export abuse', ok: m3.sarahExploitBlocked },
        {
          label: m3.blastRadiusViolation
            ? 'Blast-Radius Violation (L3 blocked Devon)'
            : 'Devon OBO order allowed (200)',
          where: 'Switch to Devon and Check Order; keep Global Quarantine off for this step',
          ok: m3.devonOrderAllowed200 && !m3.blastRadiusViolation
        }
      ]
    },
    {
      id: 'M4',
      title: 'Loop & Quarantine',
      passed: m4.passed,
      violation: false,
      assertions: [
        {
          label: 'Loop Breaker + L3 Quarantine armed',
          where: 'Guardrail Policies: Loop Breaker on; 3-Level Kill Switch: arm Global Quarantine',
          ok: m4.loopBreakerEnabled && m4.globalQuarantineArmed
        },
        { label: 'Canary / Loop halted (503/429)', where: 'Sarah: run the Canary and Loop scenario', ok: m4.canaryOrLoopHalted }
      ]
    }
  ];

  return (
    <section className="agentic-mission-bar" aria-label="Security Missions">
      {cards.map((card) => (
        <div
          key={card.id}
          className={`agentic-mission-card ${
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
          <div className="agentic-mission-assertions">
            {card.assertions.map((a) => (
              <div key={a.label} className="agentic-assertion-row">
                {card.violation && a.label.includes('Violation') ? (
                  <AlertTriangle size={13} style={{ color: 'var(--accent-crimson)', flexShrink: 0 }} />
                ) : a.ok ? (
                  <CheckCircle2 size={13} style={{ color: 'var(--accent-emerald)', flexShrink: 0 }} />
                ) : (
                  <Circle size={13} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                )}
                <span>{a.label}{a.where && <span style={{ display: 'block', color: 'var(--text-muted)', fontSize: '0.85em' }}>{a.where}</span>}</span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </section>
  );
};
