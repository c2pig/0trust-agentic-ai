import { expect, test } from '@playwright/test';

test('agentic-ai lab loads behind Access, shows the lease screen, and the API answers', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  // The E2E service token skips the router lease (router PR 118), so the API answers directly.
  // A cold Cloud Run instance can exceed the router's 15s limit on the first call, so poll until it is warm.
  await expect
    .poll(async () => (await request.get('/api/agentic-ai/state')).status(), { timeout: 90_000, intervals: [1_000, 5_000, 10_000] })
    .toBe(200);

  await page.goto('/agentic-ai');
  // The lab shell shows the lease screen (Turnstile-protected) before the panes, which an automated client cannot pass.
  const title = 'Agentic AI & MCP Security Gateway';
  await expect(
    page.getByText(title).first(),
    `lease screen title missing; page text: ${(await page.locator('body').innerText().catch(() => '')).slice(0, 300)}`
  ).toBeVisible({ timeout: 30_000 });
  expect(errors).toEqual([]);
});
