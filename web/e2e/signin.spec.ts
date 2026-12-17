import { expect } from '@playwright/test';
import { signIn, test } from './fixtures';

test.use({ seeded: false });

const REJECTED = 'Could not sign in. Check your credentials and try again.';
const THROTTLED = 'Too many sign-in attempts. Wait a minute and try again.';
const UNAVAILABLE = 'Sign-in is unavailable. Try again.';

test('explains a refused sign-in', async ({ page }) => {
  await page.goto('/networking');
  const username = page.getByLabel('Username');
  await username.fill('absent-signin-name');
  await page.getByLabel('Password').fill('synthetic-wrong-password');
  const submit = page.getByRole('button', { name: 'Sign in' });
  const notice = page.getByText(/^(Could not sign in|Too many sign-in attempts|Sign-in is unavailable)/);
  const about = page.getByRole('region', { name: 'About', exact: true });
  const revision = process.env.PORTSNPLUGS_BROWSER_REVISION;
  const repository = 'https://github.com/simonliu99/portsnplugs';
  const version = revision ? `Version dev (${revision.slice(0, 12)})` : 'Development build';
  const source = about.getByRole('link', { name: revision ? 'Source code' : 'Upstream source', exact: true });
  await expect(about.getByText(version, { exact: true })).toBeVisible();
  await expect(source).toBeVisible();
  await expect(source).toHaveAttribute('href', revision ? `${repository}/tree/${revision}` : repository);

  async function attempt(status: number, text: string) {
    const reply = page.waitForResponse((response) => response.url().endsWith('/auth/login'));
    await submit.click();
    expect((await reply).status()).toBe(status);
    await expect(notice).toHaveText(text);
    await expect(submit).toBeEnabled();
  }

  for (let count = 0; count < 5; count += 1) await attempt(401, REJECTED);
  await attempt(429, THROTTLED);

  // A name in another sign-in group keeps its own allowance.
  await username.fill('absent-second-signin-name');
  await attempt(401, REJECTED);

  await page.route('**/auth/login', (route) => route.fulfill({
    status: 503, contentType: 'application/json', body: JSON.stringify({ detail: 'Sign-in is unavailable' }),
  }));
  await attempt(503, UNAVAILABLE);
});

test('signs in a fixture account', async ({ page, fixtureServer }) => {
  await signIn(page, '/networking', fixtureServer.accounts.viewer);
});
