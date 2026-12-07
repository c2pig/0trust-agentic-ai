import React from 'react';
import { LabLeaseGuard } from '@c2pig/lab-shell';
import { AgenticAiGatewayPage } from './pages/AgenticAiGatewayPage.tsx';

export default function App(): React.ReactElement {
  return (
    <LabLeaseGuard
      labSlug="agentic-ai"
      labTitle="Agentic AI & MCP Security Gateway"
    >
      <AgenticAiGatewayPage />
    </LabLeaseGuard>
  );
}
