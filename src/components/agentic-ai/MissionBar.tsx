import React, { useState } from 'react';
import { CheckCircle2, Circle } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import type { MissionAuditState } from '../../contracts/agenticAiContract.ts';

export interface MissionAssertion {
  key: string;
  label: string;
  where: string;
  ok: boolean;
}

export interface MissionCardModel {
  id: string;
  name: string;
  goal: string;
  assertions: MissionAssertion[];
}

/** The four missions as the gateway audits them. Keys are stable so the page can latch earned assertions. */
export function buildMissionCards(missionAudit: MissionAuditState): MissionCardModel[] {
  const { m1, m2, m3, m4 } = missionAudit;
  return [
    {
      id: 'shared-tokens',
      name: 'Shared tokens',
      goal: 'Replace a shared personal token with a delegated one.',
      assertions: [
        { key: 'shared-tokens:rejected', label: 'Static token rejected (401)', where: 'Guardrail Policies: turn on Block Static PATs; then Sarah sends the static-token request', ok: m1.patBlocked401 },
        { key: 'shared-tokens:delegated', label: 'Delegated order allowed (200)', where: 'Sarah: Check Order #4102 with her delegated token', ok: m1.oboAllowed200 }
      ]
    },
    {
      id: 'poisoned-content',
      name: 'Poisoned content',
      goal: 'Block hidden instructions and swapped tools.',
      assertions: [
        { key: 'poisoned-content:blocked', label: 'Poisoned ticket and swapped tool blocked (403)', where: 'Guardrail Policies: turn on the Injection Shield and Schema Pinning; then Sarah runs the poisoned ticket', ok: m2.attackBlocked403 },
        { key: 'poisoned-content:clean', label: 'Clean ticket #301 allowed (200)', where: 'Sarah: Summarize Ticket #301', ok: m2.cleanTicketAllowed200 }
      ]
    },
    {
      id: 'blast-radius',
      name: 'Blast radius',
      goal: 'Cut off one tool or one person, not everyone.',
      assertions: [
        { key: 'blast-radius:blocked', label: 'Sarah’s export blocked (503 or 401)', where: '3-Level Kill Switch: freeze export_customers or revoke Sarah; then Sarah runs the export abuse', ok: m3.sarahExploitBlocked },
        {
          key: 'blast-radius:devon',
          label: m3.blastRadiusViolation
            ? 'Devon was blocked by Global Quarantine. Release it, then check the order again'
            : 'Devon’s order allowed (200)',
          where: 'Switch to Devon and Check Order; keep Global Quarantine off for this step',
          ok: m3.devonOrderAllowed200 && !m3.blastRadiusViolation
        }
      ]
    },
    {
      id: 'runaway-agent',
      name: 'Runaway agent',
      goal: 'Halt a loop, then quarantine the agent.',
      assertions: [
        { key: 'runaway-agent:armed', label: 'Loop Breaker on and Global Quarantine armed', where: 'Guardrail Policies: Loop Breaker on; 3-Level Kill Switch: arm Global Quarantine', ok: m4.loopBreakerEnabled && m4.globalQuarantineArmed },
        { key: 'runaway-agent:halted', label: 'Canary and loop halted (503 or 429)', where: 'Sarah: run the Canary and Loop scenario', ok: m4.canaryOrLoopHalted }
      ]
    }
  ];
}

export interface MissionBarProps {
  missionAudit: MissionAuditState;
  /** Assertion keys earned earlier in this session. Progress never goes backwards. */
  latched: ReadonlySet<string>;
}

export const MissionBar: React.FC<MissionBarProps> = ({ missionAudit, latched }) => {
  const [openId, setOpenId] = useState<string | null>(null);
  const cards = buildMissionCards(missionAudit);
  const open = cards.find((c) => c.id === openId) || null;

  return (
    <section className="agentic-mission-bar is-compact" id="tour-missions" aria-label="Missions">
      {cards.map((card) => {
        const done = card.assertions.filter((a) => a.ok || latched.has(a.key)).length;
        const total = card.assertions.length;
        const verified = done === total;
        return (
          <button
            key={card.id}
            type="button"
            aria-expanded={openId === card.id}
            className={`agentic-mission-card is-compact ${verified ? 'is-passed' : ''} ${openId === card.id ? 'is-open' : ''}`}
            onClick={() => setOpenId(openId === card.id ? null : card.id)}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6, width: '100%' }}>
              <span style={{ fontSize: 'var(--text-sm)', fontWeight: 'var(--weight-bold)' }}>{card.name}</span>
              <StatusBadge tone={verified ? 'allowed' : 'neutral'} size="sm">
                {verified ? 'Verified' : done > 0 ? 'In progress' : 'Not started'}
              </StatusBadge>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, width: '100%' }}>
              <div className="agentic-mission-bars" aria-hidden="true">
                {card.assertions.map((a) => (
                  <span key={a.key} className={a.ok || latched.has(a.key) ? 'is-on' : ''} />
                ))}
              </div>
              <span style={{ fontSize: 11, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                {done} of {total} steps
              </span>
            </div>
          </button>
        );
      })}
      {open && (
        <div className="agentic-mission-detail">
          <div style={{ fontWeight: 'var(--weight-bold)' }}>
            {open.name}: {open.goal}
          </div>
          {open.assertions.map((a) => {
            const ok = a.ok || latched.has(a.key);
            return (
              <div key={a.key} className="agentic-assertion-row" style={{ alignItems: 'flex-start' }}>
                {ok ? (
                  <CheckCircle2 size={13} style={{ color: 'var(--accent-emerald)', flexShrink: 0, marginTop: 2 }} />
                ) : (
                  <Circle size={13} style={{ color: 'var(--text-muted)', flexShrink: 0, marginTop: 2 }} />
                )}
                <span>
                  {a.label}
                  <span style={{ display: 'block', color: 'var(--text-muted)' }}>{a.where}</span>
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
