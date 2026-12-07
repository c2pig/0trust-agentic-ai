import React, { useCallback, useEffect, useState } from 'react';
import { Columns2, Monitor, RotateCcw, Shield } from 'lucide-react';
import {
  RoleSwitcherBar,
  XRayTelemetryDrawer,
  useVerifiedUser,
  type ObservabilitySpan,
  type RoleSeatItem
} from '@c2pig/lab-shell';
import {
  AGENT_ACTIONS,
  AGENT_USERS,
  type AgentActionId,
  type AgentUserId,
  type GatewaySessionState,
  type GuardrailPolicies,
  type InvokeActionResponse,
  type McpToolName,
  type TelemetryEvent
} from '../contracts/agenticAiContract.ts';
import {
  FinCoreAgentPane,
  type ChatTurnMessage
} from '../components/agentic-ai/FinCoreAgentPane.tsx';
import { ForensicDrawer } from '../components/agentic-ai/ForensicDrawer.tsx';
import {
  McpGatewayControlPlane,
  type ControlPlaneTab
} from '../components/agentic-ai/McpGatewayControlPlane.tsx';
import { MissionBar } from '../components/agentic-ai/MissionBar.tsx';

type ViewMode = 'split' | 'agent' | 'control-plane';
type MobileSeatId = 'fincore-agent' | 'ai-secops';

function getOrCreateSessionId(): string {
  const key = 'agentic_ai_session_id';
  try {
    const existing = window.sessionStorage.getItem(key);
    if (existing) return existing;
    const generated = `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    window.sessionStorage.setItem(key, generated);
    return generated;
  } catch {
    return 'sess_browser_default';
  }
}

function createEmptyInitialState(sessionId: string): GatewaySessionState {
  return {
    sessionId,
    policies: {
      blockPersonalPat: false,
      promptInjectionShield: false,
      toolSchemaPinning: false,
      dlpCanaryGuard: true,
      autoLoopBreaker: false
    },
    killSwitch: {
      frozenTools: {
        get_order_status: false,
        summarize_ticket: false,
        draft_reply: false,
        export_customers: false
      },
      revokedUsers: {
        'sarah.chen': false,
        'devon.park': false
      },
      globalQuarantine: false
    },
    events: [],
    missionAudit: {
      m1: { patBlocked401: false, oboAllowed200: false, passed: false },
      m2: { attackBlocked403: false, cleanTicketAllowed200: false, passed: false },
      m3: {
        sarahExploitBlocked: false,
        devonOrderAllowed200: false,
        blastRadiusViolation: false,
        passed: false
      },
      m4: {
        loopBreakerEnabled: false,
        globalQuarantineArmed: false,
        canaryOrLoopHalted: false,
        passed: false
      }
    },
    updatedAt: new Date().toISOString()
  };
}

export const AgenticAiGatewayPage: React.FC = () => {
  const [sessionId] = useState<string>(() => getOrCreateSessionId());
  const [state, setState] = useState<GatewaySessionState>(() => createEmptyInitialState(sessionId));
  const [activeUserId, setActiveUserId] = useState<AgentUserId>('sarah.chen');
  const [viewMode, setViewMode] = useState<ViewMode>('split');
  const [mobileSeat, setMobileSeat] = useState<MobileSeatId>('fincore-agent');
  const [controlTab, setControlTab] = useState<ControlPlaneTab>('telemetry');
  const [inspectedEvent, setInspectedEvent] = useState<TelemetryEvent | null>(null);
  const [chatMessages, setChatMessages] = useState<ChatTurnMessage[]>([]);
  const [spans, setSpans] = useState<ObservabilitySpan[]>([]);
  const [busy, setBusy] = useState(false);

  const verifiedUser = useVerifiedUser();
  const secConsultantName = verifiedUser.name || 'Alex Rivera';

  const recordSpan = useCallback(
    (method: string, path: string, status: number, latencyMs: number, traceparent: string, summary: Record<string, unknown>) => {
      const parts = traceparent.split('-');
      const span: ObservabilitySpan = {
        id: `sp_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
        traceparent,
        trace_id: parts[1] || '00000000000000000000000000000000',
        span_id: parts[2] || '0000000000000000',
        parent_span_id: '0000000000000000',
        session_id: sessionId,
        method,
        path,
        status,
        latency_ms: latencyMs,
        timestamp: new Date().toISOString(),
        otlp_export: 'configured',
        redacted_auth_header: null,
        redaction_applied: false,
        execution_origin: 'cloudflare-edge',
        response_summary: summary
      };
      setSpans((prev) => [span, ...prev].slice(0, 40));
    },
    [sessionId]
  );

  const fetchState = useCallback(async () => {
    const start = performance.now();
    try {
      const res = await fetch(`/api/agentic-ai/state?session=${encodeURIComponent(sessionId)}`, {
        headers: { 'X-Session-Id': sessionId },
        cache: 'no-store'
      });
      if (res.ok) {
        const data = (await res.json()) as GatewaySessionState;
        setState(data);
        recordSpan(
          'GET',
          '/api/agentic-ai/state',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          res.headers.get('traceparent') || '00-00000000000000000000000000000000-0000000000000000-01',
          { events: data.events.length }
        );
      }
    } catch {
      // Ignore transient load errors
    }
  }, [sessionId, recordSpan]);

  useEffect(() => {
    void fetchState();
  }, [fetchState]);

  const handleSelectUser = (nextUserId: AgentUserId) => {
    if (nextUserId === activeUserId) return;
    setActiveUserId(nextUserId);
    const nextUser = AGENT_USERS[nextUserId];
    setChatMessages((prev) => [
      ...prev,
      {
        id: `div_${Date.now().toString(36)}`,
        kind: 'divider',
        timestamp: new Date().toLocaleTimeString(),
        text: `Switched acting session identity to ${nextUser.name} (${nextUser.department})`
      }
    ]);
  };

  const dispatchChatInvocation = async (params: {
    actionId?: AgentActionId;
    prompt?: string;
    displayPrompt: string;
  }) => {
    const user = AGENT_USERS[activeUserId];
    const nowLabel = new Date().toLocaleTimeString();
    setChatMessages((prev) => [
      ...prev,
      {
        id: `usr_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5)}`,
        kind: 'user',
        userName: user.name,
        userDepartment: user.department,
        timestamp: nowLabel,
        text: params.displayPrompt
      }
    ]);

    setBusy(true);
    const start = performance.now();
    try {
      const res = await fetch('/api/agentic-ai/invoke', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({
          session_id: sessionId,
          userId: activeUserId,
          ...(params.actionId ? { actionId: params.actionId } : {}),
          ...(params.prompt ? { prompt: params.prompt } : {})
        })
      });
      const data = (await res.json()) as InvokeActionResponse;
      if (data && data.state) {
        setState(data.state);
        setChatMessages((prev) => [
          ...prev,
          {
            id: `ast_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5)}`,
            kind: 'assistant',
            timestamp: new Date().toLocaleTimeString(),
            text: data.assistantReply || data.message,
            response: data
          }
        ]);
        recordSpan(
          'POST',
          '/api/agentic-ai/invoke',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          data.event?.traceparent ||
            res.headers.get('traceparent') ||
            '00-00000000000000000000000000000000-0000000000000000-01',
          { actionId: params.actionId || 'custom_chat_prompt', outcomeCode: data.outcomeCode }
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleInvokeAction = async (actionId: AgentActionId) => {
    const action = AGENT_ACTIONS.find((a) => a.id === actionId);
    await dispatchChatInvocation({
      actionId,
      displayPrompt: action?.samplePrompt || action?.label || actionId
    });
  };

  const handleSendPrompt = async (prompt: string) => {
    await dispatchChatInvocation({
      prompt,
      displayPrompt: prompt
    });
  };

  const handleTogglePolicy = async (key: keyof GuardrailPolicies, value: boolean) => {
    setBusy(true);
    const start = performance.now();
    try {
      const res = await fetch('/api/agentic-ai/policy', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({ session_id: sessionId, policies: { [key]: value } })
      });
      if (res.ok) {
        const next = (await res.json()) as GatewaySessionState;
        setState(next);
        recordSpan(
          'POST',
          '/api/agentic-ai/policy',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          res.headers.get('traceparent') || '00-00000000000000000000000000000000-0000000000000000-01',
          { [key]: value }
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleToggleKillSwitch = async (patch: {
    level: 1 | 2 | 3;
    toolName?: McpToolName;
    userId?: AgentUserId;
    active: boolean;
  }) => {
    setBusy(true);
    const start = performance.now();
    try {
      const res = await fetch('/api/agentic-ai/kill-switch', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({ session_id: sessionId, ...patch })
      });
      if (res.ok) {
        const next = (await res.json()) as GatewaySessionState;
        setState(next);
        recordSpan(
          'POST',
          '/api/agentic-ai/kill-switch',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          res.headers.get('traceparent') || '00-00000000000000000000000000000000-0000000000000000-01',
          patch
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async () => {
    setBusy(true);
    try {
      const res = await fetch('/api/agentic-ai/reset', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({ session_id: sessionId })
      });
      if (res.ok) {
        const fresh = (await res.json()) as GatewaySessionState;
        setState(fresh);
        setChatMessages([]);
        setInspectedEvent(null);
      }
    } finally {
      setBusy(false);
    }
  };

  const badEventsCount = state.events.filter((e) => e.category === 'bad').length;
  const mobileSeats: RoleSeatItem<MobileSeatId>[] = [
    {
      id: 'fincore-agent',
      name: activeUserId === 'sarah.chen' ? 'Sarah Chen' : 'Devon Park',
      roleLabel: 'Op/Eng · FinCore AI Agent',
      appLabel: 'FinCore Agent Task Screen'
    },
    {
      id: 'ai-secops',
      name: secConsultantName,
      roleLabel: 'AI Security Consultant',
      appLabel: 'MCP Security Gateway',
      isAssignedSecurityRole: true,
      badge:
        badEventsCount > 0
          ? { text: `${badCountLabel(badEventsCount)}`, tone: 'crimson', pulse: true }
          : null
    }
  ];

  const showAgentDesktop = viewMode === 'split' || viewMode === 'agent';
  const showControlDesktop = viewMode === 'split' || viewMode === 'control-plane';

  return (
    <div className="agentic-shell">
      <header className="agentic-topbar">
        <div className="agentic-topbar-left">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Shield size={20} style={{ color: 'var(--accent-primary)' }} />
            <span style={{ fontSize: 'var(--text-lg)', fontWeight: 'var(--weight-bold)' }}>
              0trust.dev · Agentic AI Security
            </span>
          </div>
        </div>

        <div className="agentic-topbar-right">
          <div
            className="agentic-segmented agentic-desktop-toggle"
            role="group"
            aria-label="Workspace layout mode"
          >
            <button
              type="button"
              className={`agentic-segmented-btn ${viewMode === 'split' ? 'is-active' : ''}`}
              onClick={() => setViewMode('split')}
            >
              <Columns2 size={14} />
              <span>Split View</span>
            </button>
            <button
              type="button"
              className={`agentic-segmented-btn ${viewMode === 'agent' ? 'is-active' : ''}`}
              onClick={() => setViewMode('agent')}
            >
              <Monitor size={14} />
              <span>Agent Only</span>
            </button>
            <button
              type="button"
              className={`agentic-segmented-btn ${viewMode === 'control-plane' ? 'is-active' : ''}`}
              onClick={() => setViewMode('control-plane')}
            >
              <Shield size={14} />
              <span>Control Plane Only</span>
            </button>
          </div>

          <button type="button" className="btn btn-secondary" disabled={busy} onClick={handleReset}>
            <RotateCcw size={14} />
            <span>Reset Session</span>
          </button>
        </div>
      </header>

      <MissionBar missionAudit={state.missionAudit} />

      <div className="agentic-mobile-switcher">
        <RoleSwitcherBar
          seats={mobileSeats}
          activeSeatId={mobileSeat}
          onSelectSeat={setMobileSeat}
          currentUserName={verifiedUser.name}
          ariaLabel="Switch between FinCore Agent and MCP Gateway Control Plane"
        />
      </div>

      <main className="agentic-workspace">
        <div className={viewMode === 'split' ? 'agentic-split-grid' : 'agentic-single-grid'}>
          {showAgentDesktop && (
            <div className={mobileSeat === 'fincore-agent' ? '' : 'hidden-mobile'}>
              <FinCoreAgentPane
                activeUserId={activeUserId}
                onSelectUser={handleSelectUser}
                onInvokeAction={handleInvokeAction}
                onSendPrompt={handleSendPrompt}
                messages={chatMessages}
                busy={busy}
              />
            </div>
          )}

          {showControlDesktop && (
            <div className={mobileSeat === 'ai-secops' ? '' : 'hidden-mobile'}>
              <McpGatewayControlPlane
                state={state}
                secConsultantName={secConsultantName}
                activeTab={controlTab}
                onChangeTab={setControlTab}
                onInspectEvent={setInspectedEvent}
                onTogglePolicy={handleTogglePolicy}
                onToggleKillSwitch={handleToggleKillSwitch}
                busy={busy}
              />
            </div>
          )}
        </div>
      </main>

      <ForensicDrawer
        event={inspectedEvent}
        onClose={() => setInspectedEvent(null)}
        onJumpToContainment={() => {
          if (viewMode === 'agent') setViewMode('split');
          setMobileSeat('ai-secops');
          setControlTab('kill-switch');
        }}
      />

      <XRayTelemetryDrawer
        spans={spans}
        onClear={() => setSpans([])}
      />
    </div>
  );
};

function badCountLabel(count: number): string {
  return `${count} Alert${count === 1 ? '' : 's'}`;
}
