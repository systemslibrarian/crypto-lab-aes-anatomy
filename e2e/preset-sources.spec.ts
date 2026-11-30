import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the AES presets distinguish standard and combined example inputs', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const preset = page.getByRole('button', { name: 'Load FIPS-based teaching inputs' });
  await expect(preset).toHaveAccessibleDescription(/AES-128 loads the complete Appendix B example.*AES-192 and AES-256/);
  await expect(page.getByRole('link', { name: 'FIPS 197 §6.4' })).toHaveAttribute('href', /pdf#page=34$/);
  await page.getByText('Where this lesson stops', { exact: true }).click();
  await expect(page.getByText(/Act 10 covers a bounded four-round AES-128 integral example/)).toBeVisible();
  // Appendix B's known answer and independent OpenSSL outputs for the mixed pairs.
  for (const [size, ciphertext] of [
    ['128', '3925841d02dc09fbdc118597196a0b32'],
    ['192', '585e9fb6c2722b9af4f492c12bb024c1'],
    ['256', '3021613a973e582f4a29234137aec494'],
  ]) {
    await page.locator('#key-size').selectOption(size);
    await preset.click();
    await expect(page.locator('#plaintext')).toHaveValue('3243f6a8885a308d313198a2e0370734');
    await page.locator('#tab-5').click();
    await expect(page.locator('.cipher-trace tbody tr').last().locator('td').last()).toHaveText(ciphertext);
  }
  const results = await new AxeBuilder({ page }).include('#fips-preset').include('#fips-preset-note')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations).toEqual([]);
});
