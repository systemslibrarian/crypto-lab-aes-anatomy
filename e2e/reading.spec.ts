import { expect, test } from '@playwright/test';

const expected = [
  ['doi:10.6028/NIST.FIPS.197-upd1', 'https://doi.org/10.6028/NIST.FIPS.197-upd1'],
  ['doi:10.1007/10721064_26', 'https://doi.org/10.1007/10721064_26'],
  ['doi:10.1007/3-540-46035-7_7', 'https://doi.org/10.1007/3-540-46035-7_7'],
  ['doi:10.1007/978-3-540-45238-6_7', 'https://doi.org/10.1007/978-3-540-45238-6_7'],
  ['Official source (no DOI)', 'https://eprint.iacr.org/2010/440'],
  ['doi:10.46586/tches.v2018.i3.547-572', 'https://doi.org/10.46586/tches.v2018.i3.547-572'],
  ['doi:10.1007/3-540-45661-9_9', 'https://doi.org/10.1007/3-540-45661-9_9'],
  ['doi:10.46586/tches.v2025.i3.693-716', 'https://doi.org/10.46586/tches.v2025.i3.693-716'],
  ['AES and SHA-2, the other half of encryption', 'https://ceoeconomy.com/article/aes-sha-symmetric-encryption-hashing-explained-quantum-grover'],
] as const;

async function verifyReading(page: import('@playwright/test').Page): Promise<void> {
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
  // The page ends with Further reading, Related demos and the verse, in this order.
  await expect(page.locator('main ~ *')).toHaveCount(3);
  await expect(page.locator('main + #further-reading + nav.related-demos + footer.scripture-footer')).toBeVisible();
  await expect(page.locator('.related-demos a')).toHaveText(['AES Modes', 'Sleeve Check', 'Biham Lens', 'Matsui Line', 'Glass Box', 'Power Trace']);
}

test('Further reading is visible outside main in pinned order on initial load and with Challenge selected', async ({ page }) => {
  await page.goto('.');
  await verifyReading(page);
  await page.goto('./#challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  await verifyReading(page);
});
