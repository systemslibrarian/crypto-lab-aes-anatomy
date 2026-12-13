import { test, expect } from "@playwright/test";
import { boot, scan, watchPageErrors, expectBaselineNotStale } from "./gate";
for (const width of [1280, 320])
  test(`All ten acts, Challenge and edge states at ${width}`, async ({ page }) => {
    test.setTimeout(600000);
    await page.setViewportSize({ width, height: 900 });
    const errors = watchPageErrors(page);
    await boot(page, "light");
    if (process.env.QA_SCREENSHOTS)
      await page.screenshot({ path: `/tmp/aes-${width}.png`, fullPage: true });
    await page.locator(".cl-skip-link").focus();
    await scan(page, "focused skip link");
    for (let n = 1; n <= 10; n++) {
      await page.locator("#tab-" + n).click();
      for (const summary of await page.locator(`#act-${n} details summary`).all())
        await summary.click();
      await scan(page, `act ${n} expanded`);
    }
    await page.locator("#tab-1").click();
    await page.locator("#byte-a").fill("00");
    await page.locator("#compute-1").click();
    await scan(page, "zero inverse");
    await page.locator("#tab-6").click();
    await page.locator("#inverse-mode").selectOption("wrongMix");
    await scan(page, "inverse mismatch");
    await page.locator("#tab-7").click();
    await page.route("**/attack.worker-*.js", (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/javascript",
        body: "self.onmessage=()=>{};",
      }),
    );
    await page.locator("input[value=affine]").check();
    await page.locator("#run-attack").click();
    await expect(page.locator("#notice-7")).toContainText("Attack running");
    await scan(page, "running with worker response held for inspection");
    await page.locator("#cancel-attack").click();
    await page.unroute("**/attack.worker-*.js");
    for (const variant of ["noSub", "affine", "noShift", "noMix"]) {
      await page.locator(`input[value=${variant}]`).check();
      await page.locator("#run-attack").click();
      await expect(page.locator("#attack-verdict")).toBeVisible();
      for (const summary of await page.locator("#result-7 details summary").all())
        await summary.click();
      await scan(page, `completed ${variant}`);
    }
    await page.locator("#byte-count").fill("16");
    await page.locator("#run-attack").click();
    await expect(page.locator("#attack-verdict")).toHaveAttribute("data-verdict", "partial");
    await scan(page, "partial codebook");
    await page.locator("#cancel-attack").click();
    await scan(page, "cancelled");
    await page.locator("#tab-8").click();
    await page.locator("#run-dfa").click();
    await expect(page.locator("#result-8 [data-check=dfa-master]")).toHaveAttribute("data-verdict", "pass");
    for (const summary of await page.locator("#result-8 details summary").all()) await summary.click();
    await scan(page, "completed AES-128 differential fault recovery");
    await page.locator("#tab-9").click();
    await page.locator("#run-sifa").click();
    await expect(page.locator("#result-9 [data-check=sifa-biased]")).toHaveAttribute("data-verdict", "pass");
    for (const summary of await page.locator("#result-9 details summary").all()) await summary.click();
    await scan(page, "biased accepted-output fault ranking");
    await page.locator("#sifa-model").selectOption("secret-independent");
    await page.locator("#run-sifa").click();
    await expect(page.locator("#result-9 [data-check=sifa-control]")).toHaveAttribute("data-verdict", "pass");
    await scan(page, "secret-independent accepted-output control");
    await page.locator("#sifa-model").selectOption("noisy-stuck-at-zero");
    await page.locator("#sifa-defense").selectOption("infect-hidden");
    await page.locator("#run-sifa").click();
    await expect(page.locator("#result-9 [data-check=sifa-infect-hidden]")).toHaveAttribute("data-verdict", "pass");
    await scan(page, "infective output without a reference classifier");
    await page.locator("#sifa-defense").selectOption("infect-with-validity");
    await page.locator("#run-sifa").click();
    await expect(page.locator("#sifa-returned")).toHaveText("2048");
    await scan(page, "infective output with exact reference oracle");
    await page.locator('#tab-challenge').click();
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return bytes(16)\n');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await scan(page, 'Challenge completed result');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return "wrong"\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await scan(page, 'Challenge wrong-return-type error');
    await page.locator("main > details summary").click();
    await scan(page, "scope links");
    expectBaselineNotStale();
    expect(errors).toEqual([]);
  });
