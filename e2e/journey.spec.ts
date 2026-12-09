import { expect, test } from '@playwright/test';

test('agentic-ai lab loads behind Access, shows the lease screen, and the API answers', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  // The E2E service token skips the router lease (router PR 118), so the API answers directly.
  const api = await request.get('/api/agentic-ai/state');
  expect(api.status(), 'state API reachable with the E2E token').toBe(200);

  await page.goto('/agentic-ai');
  // The lab shell shows the lease screen (Turnstile-protected) before the panes, which an automated client cannot pass.
  await expect(page.getByRole('heading', { name: 'Agentic AI & MCP Security Gateway' })).toBeVisible({ timeout: 30_000 });
  expect(errors).toEqual([]);
});
