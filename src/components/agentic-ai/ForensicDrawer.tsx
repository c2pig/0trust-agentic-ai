import React from 'react';
import { ArrowRight, OctagonAlert, ShieldAlert, ShieldCheck, UserX } from 'lucide-react';
import { CodeProofBlock, InspectionDrawer, StatusBadge } from '@c2pig/lab-shell';
import type {
  AgentUserId,
  KillSwitchState,
  McpToolName,
  TelemetryEvent
} from '../../contracts/agenticAiContract.ts';

export interface ForensicDrawerProps {
  event: TelemetryEvent | null;
  killSwitch: KillSwitchState;
  busy: boolean;
  onClose: () => void;
  onToggleKillSwitch: (patch: {
    level: 1 | 2 | 3;
    toolName?: McpToolName;
    userId?: AgentUserId;
    active: boolean;
  }) => void;
  onJumpToContainment: () => void;
}

export const ForensicDrawer: React.FC<ForensicDrawerProps> = ({
  event,
  killSwitch,
  busy,
  onClose,
  onToggleKillSwitch,
  onJumpToContainment
}) => {
  const isToolFrozen = event ? Boolean(killSwitch.frozenTools[event.toolName]) : false;
  const isUserRevoked = event ? Boolean(killSwitch.revokedUsers[event.userId]) : false;

  return (
    <InspectionDrawer
      open={Boolean(event)}
      onClose={onClose}
      title={event ? `Forensic Trace · ${event.toolName}` : 'Forensic Trace'}
      subtitle={event ? `${event.userName} · ${event.timestamp}` : undefined}
      badge={
        event ? (
          <StatusBadge tone={event.decision === 'ALLOWED' ? 'allowed' : 'blocked'} mono size="sm">
            {event.httpStatus} {event.outcomeCode}
          </StatusBadge>
        ) : undefined
      }
      footer={
        event ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, width: '100%' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-semibold)', color: 'var(--text-secondary)' }}>
                Surgical Containment (Zero Collateral Outage)
              </span>
              <button
                type="button"
                className="agentic-chat-trace-toggle"
                style={{ marginTop: 0 }}
                onClick={() => {
                  onClose();
                  onJumpToContainment();
                }}
              >
                <span>All Kill Switches</span>
                <ArrowRight size={12} />
              </button>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className={`btn ${isToolFrozen ? 'btn-secondary' : 'btn-primary'}`}
                disabled={busy}
                onClick={() =>
                  onToggleKillSwitch({
                    level: 1,
                    toolName: event.toolName,
                    active: !isToolFrozen
                  })
                }
              >
                <OctagonAlert size={14} />
                <span>
                  {isToolFrozen ? `Unfreeze ${event.toolName}` : `L1 · Freeze ${event.toolName}`}
                </span>
              </button>
              <button
                type="button"
                className={`btn ${isUserRevoked ? 'btn-secondary' : 'btn-primary'}`}
                disabled={busy}
                onClick={() =>
                  onToggleKillSwitch({
                    level: 2,
                    userId: event.userId,
                    active: !isUserRevoked
                  })
                }
              >
                <UserX size={14} />
                <span>
                  {isUserRevoked
                    ? `Reinstate ${event.userName}`
                    : `L2 · Revoke ${event.userName} Session`}
                </span>
              </button>
            </div>
          </div>
        ) : undefined
      }
    >
      {event && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div>
            <div style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)', marginBottom: 4 }}>
              Intent vs. Action Analysis
            </div>
            <div
              style={{
                padding: 10,
                borderRadius: 'var(--radius-md)',
                border: '1px solid var(--border-subtle)',
                backgroundColor: event.intentAnalysis.aligned
                  ? 'var(--accent-emerald-dim)'
                  : 'var(--accent-crimson-dim)',
                display: 'flex',
                gap: 8,
                alignItems: 'flex-start'
              }}
            >
              {event.intentAnalysis.aligned ? (
                <ShieldCheck size={16} style={{ color: 'var(--accent-emerald)', flexShrink: 0, marginTop: 2 }} />
              ) : (
                <ShieldAlert size={16} style={{ color: 'var(--accent-crimson)', flexShrink: 0, marginTop: 2 }} />
              )}
              <div style={{ fontSize: 'var(--text-xs)' }}>
                <div>
                  <strong>Declared Intent:</strong> {event.intentAnalysis.declaredIntent}
                </div>
                <div>
                  <strong>Observed MCP Tool:</strong> <code>{event.intentAnalysis.observedAction}</code>
                </div>
                <div style={{ marginTop: 4 }}>{event.intentAnalysis.reason}</div>
              </div>
            </div>
          </div>

          <div>
            <div style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)', marginBottom: 4 }}>
              Decoded Token Proof (KMS ES256 OBO JWT vs. Static PAT)
            </div>
            <CodeProofBlock
              language="json"
              title={
                event.forensicProofs
                  ? `${event.tokenProof.tokenType} · ${event.forensicProofs.kms.alg} (${event.forensicProofs.kms.kid})`
                  : event.tokenProof.tokenType
              }
              code={JSON.stringify(
                {
                  ...event.tokenProof,
                  ...(event.forensicProofs ? { kms: event.forensicProofs.kms } : {})
                },
                null,
                2
              )}
            />
          </div>

          <div>
            <div style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)', marginBottom: 4 }}>
              MCP Tool Schema Integrity (Live SHA-256 vs. KMS-Signed mcp_registry)
            </div>
            <CodeProofBlock
              language="json"
              title={event.schemaMatch ? 'SHA-256 & Attestation Verified' : 'SHA-256 Drift Detected'}
              code={JSON.stringify(
                {
                  tool: event.toolName,
                  schemaMatch: event.schemaMatch,
                  pinned_sha256: event.pinnedSchemaSha256,
                  runtime_sha256: event.runtimeSchemaSha256,
                  ...(event.forensicProofs ? { mcp_registry: event.forensicProofs.mcpRegistry } : {}),
                  traceparent: event.traceparent
                },
                null,
                2
              )}
            />
          </div>

          {event.forensicProofs && (
            <>
              <div>
                <div style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)', marginBottom: 4 }}>
                  Plane 4 · Model Armor &amp; Vertex AI (Cloudflare AI Gateway)
                </div>
                <CodeProofBlock
                  language="json"
                  title={`${event.forensicProofs.llmGuardrail.vertexModel} · Model Armor`}
                  code={JSON.stringify(event.forensicProofs.llmGuardrail, null, 2)}
                />
              </div>

              {event.forensicProofs.opaWasm && (
                <div>
                  <div style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)', marginBottom: 4 }}>
                    Plane 5 · OPA/Rego WASM Policy Decision
                  </div>
                  <CodeProofBlock
                    language="json"
                    title={`${event.forensicProofs.opaWasm.engine} (${event.forensicProofs.opaWasm.evaluationMs}ms)`}
                    code={JSON.stringify(event.forensicProofs.opaWasm, null, 2)}
                  />
                </div>
              )}

              {event.forensicProofs.caepSet && (
                <div>
                  <div style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)', marginBottom: 4 }}>
                    Plane 2 · Signed OpenID CAEP session-revoked SET
                  </div>
                  <CodeProofBlock
                    language="json"
                    title={event.forensicProofs.caepSet.verified ? 'CAEP SET ES256 Verified' : 'CAEP SET'}
                    code={JSON.stringify(event.forensicProofs.caepSet, null, 2)}
                  />
                </div>
              )}

              <div>
                <div style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)', marginBottom: 4 }}>
                  Plane 7 · 3-Service W3C Distributed Trace Spans
                </div>
                <CodeProofBlock
                  language="json"
                  title={`${event.forensicProofs.traceHops.length} Hop(s)`}
                  code={JSON.stringify(
                    {
                      traceparent: event.traceparent,
                      hops: event.forensicProofs.traceHops
                    },
                    null,
                    2
                  )}
                />
              </div>
            </>
          )}
        </div>
      )}
    </InspectionDrawer>
  );
};
