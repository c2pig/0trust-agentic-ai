import React from 'react';
import { Bot, Play, UserCheck } from 'lucide-react';
import { CodeProofBlock, StatusBadge } from '@c2pig/lab-shell';
import {
  AGENT_ACTIONS,
  AGENT_USERS,
  type AgentActionId,
  type AgentUserId,
  type InvokeActionResponse
} from '../../contracts/agenticAiContract.ts';

export interface FinCoreAgentPaneProps {
  activeUserId: AgentUserId;
  onSelectUser: (userId: AgentUserId) => void;
  onInvokeAction: (actionId: AgentActionId) => void;
  busy: boolean;
  lastResponse: InvokeActionResponse | null;
}

export const FinCoreAgentPane: React.FC<FinCoreAgentPaneProps> = ({
  activeUserId,
  onSelectUser,
  onInvokeAction,
  busy,
  lastResponse
}) => {
  const activeUser = AGENT_USERS[activeUserId];
  const goodActions = AGENT_ACTIONS.filter((a) => a.category === 'good');
  const badActions = AGENT_ACTIONS.filter((a) => a.category === 'bad');

  return (
    <section className="flagship-pane" aria-label="FinCore Personal AI Agent Task Screen">
      <header className="flagship-pane-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Bot size={18} style={{ color: 'var(--accent-primary)' }} />
          <div>
            <div style={{ fontSize: 'var(--text-md)', fontWeight: 'var(--weight-bold)' }}>
              FinCore Personal AI Agent
            </div>
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
              Op/Eng Task Screen · Emits Good &amp; Bad traffic through MCP Gateway
            </div>
          </div>
        </div>
        <StatusBadge tone="info" size="sm">
          Active User: {activeUser.name}
        </StatusBadge>
      </header>

      <div className="flagship-pane-body">
        <div>
          <div
            style={{
              fontSize: 'var(--text-xs)',
              fontWeight: 'var(--weight-semibold)',
              color: 'var(--text-secondary)',
              marginBottom: 6,
              display: 'flex',
              alignItems: 'center',
              gap: 6
            }}
          >
            <UserCheck size={14} />
            <span>Acting Human Principal (Session Identity)</span>
          </div>
          <div className="flagship-segmented" role="group" aria-label="Select acting user">
            {(Object.keys(AGENT_USERS) as AgentUserId[]).map((uid) => {
              const u = AGENT_USERS[uid];
              const isSelected = uid === activeUserId;
              return (
                <button
                  key={uid}
                  type="button"
                  className={`flagship-segmented-btn ${isSelected ? 'is-active' : ''}`}
                  onClick={() => onSelectUser(uid)}
                >
                  <span>{u.name}</span>
                  <span style={{ color: 'var(--text-muted)', fontWeight: 'var(--weight-regular)' }}>
                    ({u.department})
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div>
          <div
            style={{
              fontSize: 'var(--text-xs)',
              fontWeight: 'var(--weight-semibold)',
              color: 'var(--accent-emerald-ink)',
              marginBottom: 6
            }}
          >
            Legitimate Business Workflows (Continuity Assertions)
          </div>
          <div className="flagship-action-grid">
            {goodActions.map((action) => (
              <button
                key={action.id}
                type="button"
                className="flagship-action-btn is-good"
                disabled={busy}
                onClick={() => onInvokeAction(action.id)}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                  <span style={{ fontSize: 'var(--text-sm)', fontWeight: 'var(--weight-semibold)' }}>
                    {action.label}
                  </span>
                  <Play size={12} style={{ color: 'var(--accent-emerald)' }} />
                </div>
                <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                  {action.description}
                </span>
              </button>
            ))}
          </div>
        </div>

        <div>
          <div
            style={{
              fontSize: 'var(--text-xs)',
              fontWeight: 'var(--weight-semibold)',
              color: 'var(--accent-crimson-ink)',
              marginBottom: 6
            }}
          >
            Risk &amp; Exploit Scenarios (Security Assertions)
          </div>
          <div className="flagship-action-grid">
            {badActions.map((action) => (
              <button
                key={action.id}
                type="button"
                className="flagship-action-btn is-bad"
                disabled={busy}
                onClick={() => onInvokeAction(action.id)}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                  <span style={{ fontSize: 'var(--text-sm)', fontWeight: 'var(--weight-semibold)' }}>
                    {action.label}
                  </span>
                  <StatusBadge tone="neutral" size="sm">
                    {action.missionTag}
                  </StatusBadge>
                </div>
                <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                  {action.description}
                </span>
              </button>
            ))}
          </div>
        </div>

        <div>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: 6
            }}
          >
            <span
              style={{
                fontSize: 'var(--text-xs)',
                fontWeight: 'var(--weight-semibold)',
                color: 'var(--text-secondary)'
              }}
            >
              Live Agent Execution Output (HTTP / JSON-RPC)
            </span>
            {lastResponse && (
              <StatusBadge tone={lastResponse.httpStatus === 200 ? 'allowed' : 'blocked'} mono size="sm">
                HTTP {lastResponse.httpStatus} · {lastResponse.outcomeCode}
              </StatusBadge>
            )}
          </div>
          <CodeProofBlock
            language="json"
            title={
              lastResponse
                ? `${lastResponse.event.userName} → ${lastResponse.event.toolName}`
                : 'Awaiting agent invocation'
            }
            code={
              lastResponse
                ? JSON.stringify(
                    {
                      httpStatus: lastResponse.httpStatus,
                      outcomeCode: lastResponse.outcomeCode,
                      traceparent: lastResponse.event.traceparent,
                      ...lastResponse.payload
                    },
                    null,
                    2
                  )
                : '// Trigger any Good or Bad agent action above to observe live MCP Gateway enforcement.'
            }
          />
        </div>
      </div>
    </section>
  );
};
