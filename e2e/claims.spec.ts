import { createCipheriv, createHash } from "node:crypto";
import { runBreak } from "../src/harness";
import { act7 } from "../src/ui/act7";
import { seeded } from "../src/random";
import { test, expect, type Page, type Locator } from "@playwright/test";
import fips from "../src/data/fips197.json" with { type: "json" };
import { boot, watchPageErrors } from "./gate";
import { referenceAes } from "./reference";
const sbox = fips.sbox.split(" ").map((x) => parseInt(x, 16));
async function expectVerdict(locator: Locator, verdict: string, cls: string) {
  await expect(locator).toHaveAttribute("data-verdict", verdict);
  await expect(locator).toHaveClass(cls);
}
async function expectChecks(root: Locator) {
  const checks = root.locator("[data-check]");
  expect(await checks.count()).toBeGreaterThan(0);
  for (const check of await checks.all()) await expectVerdict(check, "pass", "ok");
}
async function expectScore(
  page: Page,
  verdict: "attack" | "control",
  prefix: "broken" | "control",
) {
  const text = await page.locator(`#${verdict}-verdict`).innerText();
  const score = text.match(/(\d+)\/(\d+)/);
  expect(score, `${verdict} verdict must show N/M`).not.toBeNull();
  const rows = page.locator(`.${prefix}-rows tbody tr`);
  expect(Number(score![2])).toBe(await rows.count());
  expect(Number(score![1])).toBe(await rows.locator('[data-match="true"]').count());
}
async function expectHiddenNotPainted(page: Page) {
  const hidden = page.locator("[hidden]");
  expect(await hidden.count()).toBeGreaterThanOrEqual(7);
  expect(
    await hidden.evaluateAll((nodes) =>
      nodes
        .filter((node) => getComputedStyle(node).display !== "none")
        .map((node) => node.id || node.outerHTML),
    ),
  ).toEqual([]);
}
function rankSifa(selected: number[], targetBit: number) {
  return Array.from({ length: 256 }, (_, keyByte) => {
    let zeros = 0;
    for (const plaintextByte of selected)
      if (((sbox[plaintextByte ^ keyByte]! >>> targetBit) & 1) === 0) zeros++;
    const ones = selected.length - zeros;
    const p0 = zeros / selected.length;
    const p1 = ones / selected.length;
    return { keyByte, zeros, ones, sei: (p0 - 0.5) ** 2 + (p1 - 0.5) ** 2 };
  }).sort((a, b) => b.sei - a.sei || a.keyByte - b.keyByte);
}

function finiteSifaRows(keyByte: number, targetBit: number, seed: number) {
  let state = seed >>> 0;
  const nextByte = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state >>> 24;
  };
  const sizes = [64, 256, 1024];
  const noisy: number[] = [];
  const control: number[] = [];
  const noisyAttempts = new Map<number, number>();
  const controlAttempts = new Map<number, number>();
  let attempts = 0;
  while (noisy.length < 1024 || control.length < 1024) {
    const plaintextByte = nextByte();
    const bucket = nextByte() & 7;
    const secretBit = (sbox[plaintextByte ^ keyByte]! >>> targetBit) & 1;
    attempts++;
    if (noisy.length < 1024 && (bucket < 2 || secretBit === 0)) {
      noisy.push(plaintextByte);
      if (sizes.includes(noisy.length)) noisyAttempts.set(noisy.length, attempts);
    }
    if (control.length < 1024 && bucket < 5) {
      control.push(plaintextByte);
      if (sizes.includes(control.length)) controlAttempts.set(control.length, attempts);
    }
  }
  return sizes.map((size) => {
    const noisyRank = rankSifa(noisy.slice(0, size), targetBit);
    const controlRank = rankSifa(control.slice(0, size), targetBit);
    const actualNoisy = noisyRank.find((candidate) => candidate.keyByte === keyByte)!;
    const actualControl = controlRank.find((candidate) => candidate.keyByte === keyByte)!;
    return [
      String(size),
      String(noisyAttempts.get(size)),
      String(noisyRank.indexOf(actualNoisy) + 1),
      actualNoisy.sei.toFixed(6),
      String(controlAttempts.get(size)),
      String(controlRank.indexOf(actualControl) + 1),
      actualControl.sei.toFixed(6),
      controlRank[0]!.sei.toFixed(6),
    ];
  });
}
const negativeClaim =
  "FULL AVALANCHE (MEAN) — AND BROKEN BY ONE KNOWN PAIR. A good-looking avalanche is not security. This affine-only AES — where every output byte depends on every input byte and about half the output bits flip per input-bit flip on average — is still broken by one known plaintext.";
async function attack(page: Page, variant: string) {
  await page.locator("#tab-7").click();
  await page.locator(`input[name=variant][value=${variant}]`).check();
  await page.locator("#run-attack").click();
  await expect(page.locator("#attack-verdict")).toBeVisible();
}
test("Every field operation and 512 computed S-box entries match FIPS", async ({ page }) => {
  await boot(page);
  // Independent polynomial arithmetic: no production GF256 helper is used.
  for (const [aHex, bHex] of [
    ["57", "13"],
    ["80", "83"],
  ]) {
    await page.locator("#byte-a").fill(aHex);
    await page.locator("#byte-b").fill(bHex);
    await page.locator("#compute-1").click();
    const a = parseInt(await page.locator("#field-a").innerText(), 16);
    const b = parseInt(await page.locator("#byte-b").inputValue(), 16);
    expect(a).toBe(parseInt(aHex, 16));
    expect(b).toBe(parseInt(bHex, 16));
    const shift = a << 1;
    const xtime = shift & 0x100 ? shift ^ 0x11b : shift;
    let product = 0;
    for (let bit = 0; bit < 8; bit++) if (b & (1 << bit)) product ^= a << bit;
    for (let degree = 14; degree >= 8; degree--)
      if (product & (1 << degree)) product ^= 0x11b << (degree - 8);
    expect(parseInt(await page.locator("#field-xtime").innerText(), 16)).toBe(xtime);
    expect(parseInt(await page.locator("#field-product").innerText(), 16)).toBe(product);
    await expectChecks(page.locator("#result-1"));
  }
  await page.locator("#byte-a").fill("00");
  await page.locator("#compute-1").click();
  await expect(page.locator("#result-1")).toContainText("no inverse");
  await page.locator("#tab-2").click();
  const entries = await page.locator(".sbox-table tbody tr").evaluateAll((rows) =>
    rows.flatMap((r) =>
      Array.from(r.querySelectorAll("td"))
        .slice(1)
        .map((t) => t.textContent),
    ),
  );
  const joined = entries.join("").toLowerCase();
  expect(joined).toMatch(/^[0-9a-f]{512}$/);
  expect(joined).toBe(fips.sbox.replaceAll(" ", ""));
  expect(createHash("sha256").update(joined).digest("hex")).toBe(
    "0236816432b73ddeac16f0cd28c85e90b0f2047f9c6c8e3dc290e8dcb2ed2b24",
  );
  expect(entries[0x53]).toBe("ed");
  expect(entries[0x00]).toBe("63");
  await page.locator("#act-2 details summary").click();
  const inverse = await page
    .getByRole("region", { name: "Computed inverse S-box", exact: true })
    .locator("tbody tr")
    .evaluateAll((rows) =>
      rows.flatMap((r) =>
        Array.from(r.querySelectorAll("td"))
          .slice(1)
          .map((t) => t.textContent),
      ),
    );
  const inverseJoined = inverse.join("").toLowerCase();
  expect(inverseJoined).toMatch(/^[0-9a-f]{512}$/);
  expect(inverseJoined).toBe(fips.inverseSbox.replaceAll(" ", ""));
  expect(createHash("sha256").update(inverseJoined).digest("hex")).toBe(
    "c9addd5a7445595a20466dc976e1b89af354e44a04f28c2cc019d2582e4f1c14",
  );
  await expectChecks(page.locator("#result-2"));
  await expectVerdict(page.locator("[data-check=ddt]"), "pass", "ok");
  await expectVerdict(page.locator("[data-check=lat]"), "pass", "ok");
  await page.locator("#affine-only").check();
  await expectVerdict(page.locator("[data-check=affine-identity]"), "pass", "ok");
});
test("All key words and Appendix B states including AddRoundKey XOR are independently checked", async ({
  page,
}) => {
  await boot(page);
  for (const [idx, size] of [128, 192, 256].entries()) {
    await page.locator("#key-size").selectOption(String(size));
    await page.locator("#fips-preset").click();
    await page.locator("#tab-4").click();
    await page.locator("#compute-4").click();
    const words = await page
      .locator(".word-table tbody tr")
      .evaluateAll((rows) => rows.map((r) => r.querySelectorAll("td")[1].textContent));
    expect(words).toEqual(fips.expansions[idx].words);
    await expectChecks(page.locator("#result-4"));
  }
  await page.locator("#key-size").selectOption("128");
  await page.locator("#fips-preset").click();
  await page.locator("#tab-5").click();
  const rows = await page
    .locator(".cipher-trace tbody tr")
    .evaluateAll((rows) =>
      rows.map((r) => Array.from(r.querySelectorAll("td"), (c) => c.textContent!)),
    );
  expect(rows).toHaveLength(11);
  for (const row of rows) {
    const parse = (s: string) => s.match(/../g)!.map((x) => parseInt(x, 16));
    expect(parse(row[5]).map((x, i) => x ^ parse(row[6])[i])).toEqual(parse(row[7]));
  }
  for (let i = 1; i < 11; i++) {
    expect(rows[i].slice(1, 4)).toEqual([
      fips.appendixB.rounds[i - 1].input,
      fips.appendixB.rounds[i - 1].sub,
      fips.appendixB.rounds[i - 1].shift,
    ]);
    expect(rows[i][7]).toBe(fips.appendixB.rounds[i - 1].output);
  }
  expect(rows[10][4]).toBe("OMITTED IN LAST ROUND");
  await expectChecks(page.locator("#result-5"));
});
for (const size of [128, 256])
  test(`Browser WebCrypto uses the printed key and plaintext AES${size}`, async ({ page }) => {
    await boot(page);
    await page.locator("#key-size").selectOption(String(size));
    await page.locator("#seeded-preset").click();
    await page.locator("#tab-5").click();
    await page.locator("#webcrypto-check").click();
    await expectVerdict(page.locator("#webcrypto-verdict"), "match", "ok");
    const key = await page.locator("#web-key").innerText(),
      plaintext = await page.locator("#web-plaintext").innerText(),
      independent = await page.evaluate(referenceAes, { key, plaintext, variant: "real", sbox });
    expect(await page.locator("#web-output").innerText()).toBe(independent);
    const web = await page.evaluate(
      async ({ key, plaintext }) => {
        const parse = (s: string) => Uint8Array.from(s.match(/../g)!, (x) => parseInt(x, 16)),
          k = await crypto.subtle.importKey("raw", parse(key), "AES-CBC", false, ["encrypt"]),
          ct = new Uint8Array(
            await crypto.subtle.encrypt(
              { name: "AES-CBC", iv: new Uint8Array(16) },
              k,
              parse(plaintext),
            ),
          );
        return Array.from(ct.slice(0, 16), (x) => x.toString(16).padStart(2, "0")).join("");
      },
      { key, plaintext },
    );
    expect(web).toBe(independent);
  });
test("Inverse correct, forward-key and wrong-mix modes show computed mismatches", async ({
  page,
}) => {
  await boot(page);
  await page.locator("#tab-6").click();
  await expectVerdict(page.locator("#inverse-verdict"), "match", "ok");
  for (const mode of ["forwardKeys", "wrongMix"]) {
    await page.locator("#inverse-mode").selectOption(mode);
    await expectVerdict(page.locator("#inverse-verdict"), "mismatch", "alarm");
  }
});
for (const variant of ["noSub", "affine", "noShift", "noMix"])
  test(`Independent browser recomputation: ${variant} 32 heldout successes and 32 realAES failures`, async ({
    page,
  }) => {
    await boot(page);
    await attack(page, variant);
    await expectVerdict(page.locator("#attack-verdict"), "broken", "alarm");
    await expect(page.locator("#attack-query-count strong")).toHaveText(
      String(variant === "noShift" ? 3 : variant === "noMix" ? 256 : 1),
    );
    const key = await page.locator("#key").inputValue();
    for (const prefix of ["broken", "control"]) {
      const rows = await page.locator("." + prefix + "-rows tbody tr").evaluateAll((rows) =>
        rows.map((r) => ({
          plaintext: r.querySelector("[data-plain]")!.getAttribute("data-plain")!,
          ciphertext: r.querySelector("[data-cipher]")!.getAttribute("data-cipher")!,
          candidate: r.querySelector("[data-candidate]")!.getAttribute("data-candidate")!,
          match: r.querySelector("[data-match]")!.getAttribute("data-match"),
        })),
      );
      expect(rows).toHaveLength(32);
      for (const row of rows) {
        const cipherVariant = prefix === "control" ? "real" : variant;
        expect(
          await page.evaluate(referenceAes, {
            key,
            plaintext: row.plaintext,
            variant: cipherVariant,
            sbox,
          }),
        ).toBe(row.ciphertext);
        const candidateCt =
          variant === "noShift"
            ? row.candidate
            : await page.evaluate(referenceAes, {
                key,
                plaintext: row.candidate,
                variant: cipherVariant,
                sbox,
              });
        expect(candidateCt === row.ciphertext).toBe(prefix === "broken");
        expect(row.match).toBe(String(prefix === "broken"));
      }
    }
    await expectVerdict(page.locator("#control-verdict"), "control-fails", "ok");
    await expectScore(page, "attack", "broken");
    await expectScore(page, "control", "control");
    if (variant === "noSub" || variant === "affine") {
      await expectChecks(page.locator("#result-7"));
      await expect(page.locator("#control-verdict")).toContainText("No linear model exists");
    }
    if (variant === "affine") {
      await expect(page.locator("#affine-fixture-checks [data-verdict=pass]")).toHaveCount(3);
      await expect(page.locator("#affine-negative")).toContainText(
        "A good-looking avalanche is not security.",
      );
    }
    if (variant === "noShift") {
      await page.locator("#try-splice").click();
      await expect(page.locator("#splice-result")).toContainText("appears in no known pair");
    }
  });
test("Partial codebooks visibly retain unknown bytes and retire on genuine changes", async ({
  page,
}) => {
  await boot(page);
  await page.locator("#tab-7").click();
  await page.locator("#byte-count").fill("16");
  await attack(page, "noMix");
  await expectVerdict(page.locator("#attack-verdict"), "partial", "info");
  await expect(page.locator(".broken-rows")).toContainText("·");
  await expect(page.locator(".broken-rows")).toContainText("unknown bytes");
  await expectScore(page, "attack", "broken");
  await expectScore(page, "control", "control");
  await page.locator("input[value=noMix]").dispatchEvent("change");
  await expectVerdict(page.locator("#attack-verdict"), "partial", "info");
  await page.locator("#key").dispatchEvent("input");
  await expectVerdict(page.locator("#attack-verdict"), "partial", "info");
  await page.locator("#seed").fill("1");
  await expect(page.locator("#result-7")).toBeEmpty();
  await expect(page.locator("#state-grid")).toBeEmpty();
});
test("Invalid input lengths, native AES-192 capability, cancellation, and mid-flight retirement", async ({
  page,
}) => {
  const errors = watchPageErrors(page);
  await boot(page);
  await page.locator("#tab-5").click();
  await page.locator("#key").fill("aa");
  await page.locator("#compute-5").click();
  await expect(page.locator("#notice-5")).toContainText("No padding or truncation");
  await expect(page.locator("#notice-5")).toContainText("found 2");
  await page.locator("#key-size").selectOption("192");
  await page.locator("#fips-preset").click();
  await page.locator("#webcrypto-check").click();
  const native192 = await page.evaluate(async () => {
    try {
      await crypto.subtle.importKey("raw", new Uint8Array(24), "AES-CBC", false, ["encrypt"]);
      return true;
    } catch (error) {
      if (error instanceof DOMException && ["OperationError", "NotSupportedError"].includes(error.name)) return false;
      throw error;
    }
  });
  await expectVerdict(page.locator("#webcrypto-verdict"), native192 ? "match" : "unsupported", native192 ? "ok" : "info");
  const key = Buffer.from(await page.locator("#key").inputValue(), "hex");
  const plaintext = Buffer.from(await page.locator("#plaintext").inputValue(), "hex");
  const oracle = createCipheriv("aes-192-ecb", key, null);
  oracle.setAutoPadding(false);
  const expected = Buffer.concat([oracle.update(plaintext), oracle.final()]).toString("hex");
  await expect(page.locator("#web-own")).toHaveText(expected);
  if (native192) await expect(page.locator("#web-output")).toHaveText(expected);
  await page.locator("#tab-9").click();
  await page.locator("#run-sifa").click();
  await expect(page.locator('#result-9 [data-verdict="wrong-key-size"]')).toContainText(
    "AES-128 only",
  );
  await page.locator("#tab-5").click();
  await page.locator("#plaintext").fill("aa");
  await page.locator("#compute-5").click();
  await expect(page.locator("#notice-5")).toContainText("No padding or truncation");
  await expect(page.locator("#notice-5")).toContainText("found 2");
  await page.locator("#key-size").selectOption("128");
  await page.locator("#fips-preset").click();
  await page.locator("#tab-7").click();
  await page.locator("input[value=affine]").check();
  await page.locator("#run-attack").click();
  await page.locator("#cancel-attack").click();
  await expect(page.locator("#result-7")).toBeEmpty();
  await expect(page.locator("#notice-7")).toContainText("cancelled");
  await page.locator("#run-attack").click();
  await page.locator("#key-size").selectOption("256");
  await expect(page.locator("#result-7")).toBeEmpty();
  await expect(page.locator("#notice-7")).toContainText("retired");
  expect(errors).toEqual([]);
});
test("Invisible focus probe demonstrates the focus gate is live", async ({ page }) => {
  await boot(page);
  const { expectNoInvisibleFocusTargets } = await import("./gate");
  await page.evaluate(() => {
    const b = document.createElement("button");
    b.textContent = "probe";
    b.style.opacity = "0";
    document.body.append(b);
  });
  await expect(expectNoInvisibleFocusTargets(page, "deliberate probe")).rejects.toThrow(
    "focusable elements that paint nothing",
  );
});

test("Control with an invertible linear model", async ({ page }) => {
  await boot(page);
  await page.locator("#seed").fill("1");
  await page.locator("#seeded-preset").click();
  await attack(page, "noSub");
  await expectVerdict(page.locator("#attack-verdict"), "broken", "alarm");
  await expectVerdict(page.locator("#control-verdict"), "control-fails", "ok");
  await expect(page.locator("#control-verdict")).not.toContainText("No linear model exists");
  const key = await page.locator("#key").inputValue();
  const rows = await page.locator(".control-rows tbody tr").evaluateAll((rows) =>
    rows.map((r) => ({
      plaintext: r.querySelector("[data-plain]")!.getAttribute("data-plain")!,
      ciphertext: r.querySelector("[data-cipher]")!.getAttribute("data-cipher")!,
      candidate: r.querySelector("[data-candidate]")!.getAttribute("data-candidate")!,
      match: r.querySelector("[data-match]")!.getAttribute("data-match"),
    })),
  );
  expect(rows).toHaveLength(32);
  for (const row of rows) {
    expect(row.candidate).not.toBe("0".repeat(32));
    expect(
      await page.evaluate(referenceAes, { key, plaintext: row.plaintext, variant: "real", sbox }),
    ).toBe(row.ciphertext);
    expect(
      await page.evaluate(referenceAes, { key, plaintext: row.candidate, variant: "real", sbox }),
    ).not.toBe(row.ciphertext);
    expect(row.match).toBe("false");
  }
  await expectScore(page, "attack", "broken");
  await expectScore(page, "control", "control");
});

test("DFA display independently verifies recovered AES-128 key and candidate narrowing", async ({ page }) => {
  await boot(page);
  await page.locator("#tab-8").click();
  await page.locator("#run-dfa").click();
  const root = page.locator("#result-8");
  await expectChecks(root);

  const rows = await root.locator(".dfa-table tbody tr").evaluateAll((trs) =>
    trs.map((tr) => Array.from(tr.querySelectorAll("td"), (td) => td.textContent!.trim())),
  );
  expect(rows).toHaveLength(4);
  for (const [column, row] of rows.entries()) {
    const expectedPositions = [0, 1, 2, 3].map(
      (r) => r + 4 * ((column - r + 4) % 4),
    );
    expect(row[0]).toBe(String(column));
    expect(row[1]).toBe(expectedPositions.join(", "));
    expect(
      row[2]
        .split(",")
        .map(Number)
        .sort((a, b) => a - b),
    ).toEqual([...expectedPositions].sort((a, b) => a - b));
    expect(Number(row[3])).toBeGreaterThan(1);
    expect(Number(row[3])).toBeLessThan(1024);
    expect(Number(row[5])).toBe(1);
    expect(Number(row[6])).toBeGreaterThanOrEqual(2);
    expect(row[7]).toMatch(/^(?:[0-9a-f]{2} ){3}[0-9a-f]{2}$/);
  }

  const displayedRound10 = await page.locator("#dfa-round10").innerText();
  expect(displayedRound10).toBe(fips.appendixB.rounds[9].key);

  const displayedMaster = await page.locator("#dfa-master").innerText();
  expect(displayedMaster).toBe(await page.locator("#key").inputValue());

  const plaintext = await page.locator("#plaintext").inputValue();
  const independent = await page.evaluate(referenceAes, {
    key: displayedMaster,
    plaintext,
    variant: "real",
    sbox,
  });
  expect(independent).toBe(await page.locator("#dfa-correct").innerText());

  const heldoutPlaintext = await page.locator("#dfa-heldout-plaintext").innerText();
  const heldoutExpected = await page.evaluate(referenceAes, {
    key: displayedMaster,
    plaintext: heldoutPlaintext,
    variant: "real",
    sbox,
  });
  expect(heldoutExpected).toBe(await page.locator("#dfa-heldout-correct").innerText());

  await expect(root.locator("[data-check=dfa-heldout]")).toHaveAttribute("data-verdict", "pass");
  await expect(root.locator("[data-check=dfa-recompute]")).toHaveAttribute("data-verdict", "pass");
  await expect(root.locator("[data-check=dfa-wrong-model]")).toHaveAttribute("data-verdict", "pass");
  await expect(page.locator("#act-8")).toContainText(
    "attack is not given the victim key or the nonzero fault value",
  );
  await expect(root).toContainText("common-mode fault");
  await expect(root).toContainText("basic chosen-location, per-column quartet-recovery model");
  await expect(root).toContainText("earlier-round extensions use different fault placements");
  await expect(root.getByRole("link", { name: "revisit of Piret and Quisquater's DFA" })).toHaveAttribute(
    "href",
    "https://eprint.iacr.org/2010/440",
  );
  await expect(root).toContainText("ineffective-fault leakage is a separate next lesson");
});

test("implementation scope separates AES conformance from timing and fault resistance", async ({ page }) => {
  await boot(page);
  await expect(page.locator("#steps")).toHaveAttribute("aria-label", "AES acts and Challenge");
  await expect(page.locator("main")).toContainText(
    "Matching FIPS 197 output demonstrates algorithmic conformance, not resistance to timing, cache or injected-fault attacks",
  );
  const scope = page.locator("details.scope");
  await scope.locator("summary").click();
  await expect(scope).toContainText("six AES-NI instruction pairs separated by one opcode bit");
  await expect(scope).toContainText("specific Intel, DRAM and Ubuntu systems");
  await expect(scope).toContainText("not every AES-NI system");
  await expect(scope.getByRole("link", { name: "Practical Opcode-based Fault Attack on AES-NI" })).toHaveAttribute(
    "href",
    "https://doi.org/10.46586/tches.v2025.i3.693-716",
  );
});

test("real AES ineffective faults drive statistical selection, controls, and scoped infection", async ({ page }) => {
  await boot(page);
  await page.locator("#tab-9").click();
  await page.locator("#run-sifa").click();

  const key = await page.locator("#key").inputValue();
  const basePlaintext = await page.locator("#plaintext").inputValue();
  const actual = key.slice(0, 2).toLowerCase();
  const keyByte = parseInt(actual, 16);
  await expect(page.locator("#sifa-attempts")).toHaveText("2048");
  await expect(page.locator("#sifa-accepted")).toHaveText("1280");
  await expect(page.locator("#sifa-rejected")).toHaveText("768");
  await expect(page.locator("#sifa-returned")).toHaveText("1280");
  await expect(page.locator("#sifa-selected")).toHaveText("1280");
  await expect(page.locator("#sifa-actual-rank")).toHaveText("1");
  await expect(page.locator("#sifa-top-sei")).toHaveText("0.180000");
  for (const check of ["sifa-real-fault", "sifa-defense-executed", "sifa-biased", "sifa-same-count", "sifa-statistical"])
    await expect(page.locator(`[data-check=${check}]`)).toHaveAttribute("data-verdict", "pass");

  const selected: number[] = [];
  for (let p = 0; p < 256; p++) {
    const bit = sbox[p ^ keyByte]! & 1;
    for (let repetition = 0; repetition < (bit === 0 ? 8 : 2); repetition++) selected.push(p);
  }
  const expectedRanking = rankSifa(selected, 0).slice(0, 8);
  const renderedRanking = await page.locator(".sifa-ranking tbody tr").evaluateAll((rows) =>
    rows.map((row) => Array.from(row.querySelectorAll("td"), (cell) => cell.textContent!.trim())),
  );
  expect(renderedRanking.map((row) => row.slice(0, 5))).toEqual(
    expectedRanking.map((candidate, index) => [
      String(index + 1),
      candidate.keyByte.toString(16).padStart(2, "0"),
      String(candidate.zeros),
      String(candidate.ones),
      candidate.sei.toFixed(6),
    ]),
  );

  const witnessRows = await page.locator(".sifa-witnesses tbody tr").evaluateAll((rows) =>
    rows.map((row) => Array.from(row.querySelectorAll("td"), (cell) => cell.textContent!.trim())),
  );
  expect(witnessRows).toHaveLength(3);
  for (const [index, row] of witnessRows.entries()) {
    const plaintext = row[1] + basePlaintext.slice(2);
    const faultKind: "stuck-at-zero" | "bit-flip" =
      index === 2 ? "bit-flip" : "stuck-at-zero";
    const correct = await page.evaluate(referenceAes, {
      key,
      plaintext,
      variant: "real",
      sbox,
    });
    const faulty = await page.evaluate(referenceAes, {
      key,
      plaintext,
      variant: "real",
      sbox,
      firstRoundByte0Fault: {
        bit: 0,
        kind: faultKind,
      },
    });
    expect(row[3]).toBe(correct);
    expect(row[4]).toBe(faulty);
    expect(row[5]).toBe(correct === faulty ? "no alert" : "alert");
    expect(row[6]).toBe(correct === faulty ? `correct: ${correct}` : "suppressed");
  }

  const convergence = await page.locator(".sifa-convergence tbody tr").evaluateAll((rows) =>
    rows.map((row) => Array.from(row.querySelectorAll("td"), (cell) => cell.textContent!.trim())),
  );
  expect(convergence).toEqual(finiteSifaRows(keyByte, 0, 0x197197));

  await page.locator("#sifa-model").selectOption("secret-independent");
  await expect(page.locator("#result-9")).toBeEmpty();
  await page.locator("#run-sifa").click();
  await expect(page.locator("#sifa-accepted")).toHaveText("1280");
  await expect(page.locator("[data-check=sifa-control]")).toHaveAttribute("data-verdict", "pass");
  await expect(page.locator("[data-check=sifa-statistical]")).toContainText(
    "identical to its secret-independent control",
  );
  const controlRows = await page.locator(".sifa-ranking tbody tr").evaluateAll((trs) =>
    trs.map((tr) => Array.from(tr.querySelectorAll("td"), (td) => td.textContent!.trim())),
  );
  for (const row of controlRows) {
    expect(row[2]).toBe("640");
    expect(row[3]).toBe("640");
    expect(row[4]).toBe("0.000000");
  }

  await page.locator("#sifa-model").selectOption("noisy-stuck-at-zero");
  await page.locator("#sifa-defense").selectOption("infect-hidden");
  await page.locator("#run-sifa").click();
  await expect(page.locator("#sifa-returned")).toHaveText("2048");
  await expect(page.locator("#sifa-selected")).toHaveText("2048");
  await expect(page.locator("#sifa-actual-rank")).toHaveText("all 256 tied");
  await expect(page.locator("#sifa-top-sei")).toHaveText("0.000000");
  await expect(page.locator("[data-check=sifa-infect-hidden]")).toHaveAttribute("data-verdict", "pass");
  await expect(page.locator("[data-check=sifa-statistical]")).toContainText(
    "identical to its secret-independent control",
  );
  const infectedWitness = page.locator(".sifa-witnesses tbody tr").nth(1).locator("td");
  await expect(infectedWitness.nth(6)).toContainText("infected:");
  expect((await infectedWitness.nth(6).innerText()).slice("infected: ".length)).not.toBe(
    await infectedWitness.nth(3).innerText(),
  );

  await page.locator("#sifa-defense").selectOption("infect-with-validity");
  await page.locator("#run-sifa").click();
  await expect(page.locator("#sifa-returned")).toHaveText("2048");
  await expect(page.locator("#sifa-accepted")).toHaveText("1280");
  await expect(page.locator("#sifa-selected")).toHaveText("1280");
  await expect(page.locator("#sifa-actual-rank")).toHaveText("1");
  await expect(page.locator("#result-9")).toContainText("clean reference ciphertext for the same plaintext and fixed context");
});

test("Hidden elements never paint in all ten acts and after an attack", async ({ page }) => {
  await boot(page);
  for (let n = 1; n <= 10; n++) {
    await page.locator(`#tab-${n}`).click();
    await expectHiddenNotPainted(page);
  }
  await attack(page, "affine");
  await expectHiddenNotPainted(page);
});

test("Valid key change retires every act and all auxiliary results", async ({ page }) => {
  await boot(page);
  for (let n = 1; n <= 6; n++) {
    await page.locator(`#tab-${n}`).click();
    await page.locator(`#compute-${n}`).click();
    await expect(page.locator(`#result-${n}`)).not.toBeEmpty();
    if (n <= 5) await expectChecks(page.locator(`#result-${n}`));
    if (n === 3) await page.locator("#layer-step").click();
    if (n === 4) await page.locator("#word-next").click();
    if (n === 5) {
      await page.locator("#webcrypto-check").click();
      await expectVerdict(page.locator("#webcrypto-verdict"), "match", "ok");
    }
  }
  await attack(page, "noSub");
  await page.locator("input[value=noSub]").dispatchEvent("change");
  await expectVerdict(page.locator("#attack-verdict"), "broken", "alarm");
  await page.locator("#tab-8").click();
  await page.locator("#run-dfa").click();
  await expect(page.locator("#result-8 [data-check=dfa-master]")).toHaveAttribute("data-verdict", "pass");
  await page.locator("#tab-9").click();
  await page.locator("#run-sifa").click();
  await expect(page.locator("#result-9 [data-check=sifa-biased]")).toHaveAttribute("data-verdict", "pass");
  await page.locator("#tab-10").click();
  await page.locator("#compute-10").click();
  for (let n = 1; n <= 10; n++) await expect(page.locator(`#result-${n}`)).not.toBeEmpty();
  for (const id of ["webcrypto-result", "word-detail", "layer-caption"])
    await expect(page.locator(`#${id}`)).not.toBeEmpty();
  await page.locator("#key").fill("000102030405060708090a0b0c0d0e0f");
  for (let n = 1; n <= 10; n++) {
    await expect(page.locator(`#result-${n}`)).toBeEmpty();
    await expect(page.locator(`#notice-${n}`)).toContainText("retired");
  }
  for (const id of ["webcrypto-result", "word-detail", "layer-caption"])
    await expect(page.locator(`#${id}`)).toBeEmpty();
});

test("Seeded affine fixture computes every check and the full negative claim", async ({ page }) => {
  await boot(page);
  await page.locator("#tab-7").click();
  await page.locator("#attack-fixture").click();
  await expect(page.locator("#key-size")).toHaveValue("128");
  await expect(page.locator("#key")).toHaveValue("78e67caedfca8b764fbdc9a636c8f383");
  await page.locator("#run-attack").click();
  await expectVerdict(page.locator("#attack-verdict"), "broken", "alarm");
  await expectChecks(page.locator("#result-7"));
  await expect(page.locator('#result-7 [data-verdict="fail"]')).toHaveCount(0);
  await expect(page.locator("#affine-fixture-checks [data-check]")).toHaveCount(3);
  await expectVerdict(page.locator("#control-verdict"), "control-fails", "ok");
  await expect(page.locator("#affine-negative")).toBeVisible();
  await expect(page.locator("#affine-negative")).toHaveText(negativeClaim);
  await expectScore(page, "attack", "broken");
  await expectScore(page, "control", "control");
});

test("Singular affine recovery renders an implementation alarm", async ({ page }) => {
  await boot(page);
  await page.locator("#tab-7").click();
  // Inject at the test-only harness seam, then mount the actual production renderer.
  // No fault control is exposed to learners and no verdict HTML is mocked.
  const key = seeded(3)(),
    plaintext = seeded(4)();
  const result = await runBreak("affine", key, 3, 256, { injectColumns: Array(128).fill(0n) });
  await page.locator("#result-7").evaluate(
    (el, html) => {
      el.innerHTML = html;
    },
    act7(result, "affine", key, plaintext),
  );
  await expectVerdict(page.locator("#attack-verdict"), "implementation-error", "alarm");
  await expectScore(page, "attack", "broken");
  await expectScore(page, "control", "control");
  await expectVerdict(page.locator("#control-verdict"), "control-fails", "ok");
});

test("a fault-experiment select narrowed outside the page's own options is refused", async ({ page }) => {
  // `val("sifa-model") as SifaFaultModel` was a compile-time assertion and nothing
  // else: at runtime the value is whatever the select holds, and act9 interpolates it
  // into the HTML assigned to #result-9. CodeQL reported js/xss-through-dom, and it
  // was reachable — appending an option whose value is markup put that element on the
  // page while the notice reported success. This is that attempt, as a test.
  await boot(page);
  await page.locator("#tab-9").click();

  const payload = '<img src=x data-injected=yes>';
  await page.locator("#sifa-model").evaluate((select, value) => {
    const rogue = document.createElement("option");
    rogue.value = value;
    rogue.textContent = "rogue";
    (select as HTMLSelectElement).append(rogue);
    (select as HTMLSelectElement).value = value;
  }, payload);
  await expect(page.locator("#sifa-model")).toHaveValue(payload);

  await page.locator("#run-sifa").click();

  // Nothing is built from it, and the page says why rather than reporting success.
  await expect(page.locator("#result-9 [data-injected]")).toHaveCount(0);
  await expect(page.locator("#result-9 img")).toHaveCount(0);
  await expect(page.locator("#notice-9")).toHaveText(
    "Unrecognised fault model: choose one of the listed options.",
  );

  // And the defense select is narrowed the same way.
  await page.locator("#sifa-model").selectOption("noisy-stuck-at-zero");
  await page.locator("#sifa-defense").evaluate((select, value) => {
    const rogue = document.createElement("option");
    rogue.value = value;
    rogue.textContent = "rogue";
    (select as HTMLSelectElement).append(rogue);
    (select as HTMLSelectElement).value = value;
  }, payload);
  await page.locator("#run-sifa").click();
  await expect(page.locator("#result-9 [data-injected]")).toHaveCount(0);
  await expect(page.locator("#notice-9")).toHaveText(
    "Unrecognised output handling: choose one of the listed options.",
  );
});

/* ------------------------------------------------------------------ *
 * 8 December 2026 — superbox spectral-bound research note
 * ------------------------------------------------------------------ */
import { readFileSync as readNoteFile } from "node:fs";
import { createHash as noteHash } from "node:crypto";
import { dirname as noteDirname, join as noteJoin } from "node:path";
import { fileURLToPath as noteUrl } from "node:url";
/*
 * Research note for ePrint 2026/3159 (Beyne and Hurst, "Spectral uniformity of
 * the AES superbox", received 2026-12-01). Expected strings come from the
 * source: abstract — iterative method, probabilistic upper bounds accounting
 * for floating-point errors, third-largest singular value at most 2^-12.841
 * with probability at least 1 - 2^-128, almost pairwise independence for AES
 * with independent round keys; body — probability over a random starting
 * vector, key schedule not discussed, beyond individual trails.
 *  */
const NOTE_DIR = noteDirname(noteUrl(import.meta.url));
const NOTE_ID = "superbox-bound-note";
const NOTE_STANDARDIZED = /(AES|ML-KEM|ML-DSA|FN-DSA|X25519|P-256|P-384)/;
const NOTE_NEGATED = /\bnot (?:a |an )?(?:mathematical |general )?(?:break|broken)\b/gi;
function breakWordingNearPrimitive(text: string): string[] {
  const cleaned = text.replace(NOTE_NEGATED, "NEGATED");
  const hits: string[] = [];
  for (const m of cleaned.matchAll(/\b(broken|break|breaks|insecure)\b/gi)) {
    const window = cleaned.slice(Math.max(0, m.index! - 80), m.index! + 80);
    if (NOTE_STANDARDIZED.test(window)) hits.push(window);
  }
  return hits;
}
const noteNorm = (s: string) => s.replace(/\s+/g, " ").trim().replace(/\b\d+(?:\.\d+)? ?ms\b/g, "<ms>");
const noteSha = (s: string) => noteHash("sha256").update(s).digest("hex");

async function openAct3(page: Page) {
  await page.goto("./");
  await page.locator("#tab-3").click();
  await expect(page.locator(`#${NOTE_ID}`)).toBeVisible();
}
async function noteText(page: Page) {
  await openAct3(page);
  return (await page.locator(`#${NOTE_ID}`).innerText()).replace(/\s+/g, " ");
}

test.describe("Superbox spectral-bound note (ePrint 2026/3159)", () => {
  test("(a) source ID and official link", async ({ page }) => {
    const t = await noteText(page);
    expect(t).toContain("ePrint 2026/3159");
    expect(t).toContain("Beyne and Hurst");
    await expect(page.locator(`#${NOTE_ID} a`)).toHaveAttribute("href", "https://eprint.iacr.org/2026/3159");
  });

  test("(b) date and classification", async ({ page }) => {
    const t = await noteText(page);
    expect(t).toContain("Research update — 8 December 2026");
    expect(t).toContain("received 1 December 2026");
    expect(t).toContain("theoretical preprint · model-conditional probabilistic bound");
  });

  test("(c) scope caveats: independent round keys, probabilistic, not individual trails, demo unchanged", async ({ page }) => {
    const t = await noteText(page);
    for (const s of ["superbox", "third-largest singular value", "−12.841", "1 − 2−128", "floating-point", "random starting vector", "independent round keys", "replaces the real AES key schedule", "not individual trails", "not a proof of resistance", "four-round active-S-box check", "unchanged", "do not reproduce"]) {
      expect(t).toContain(s);
    }
    // It sits in Act 3 after the wide-trail material.
    await expect(page.locator(`#result-3 #${NOTE_ID}`)).toHaveCount(1);
  });

  test("(d) no break/insecure wording next to a standardized primitive", async ({ page }) => {
    expect(breakWordingNearPrimitive(await noteText(page))).toEqual([]);
  });

  test("(e) Act 3 and the page outputs are unchanged apart from the note", async ({ page }) => {
    const baseline = JSON.parse(readNoteFile(noteJoin(NOTE_DIR, "claims-baseline.json"), "utf8"));
    await page.goto("./");
    await page.waitForLoadState("networkidle");
    await page.locator("#tab-3").click();
    await page.waitForTimeout(800);
    const additions = ".challenge-callout, #tab-challenge, #challenge, #further-reading, .related-demos";
    const visible = noteNorm(String(await page.evaluate(`document.getElementById('${NOTE_ID}')?.remove(), document.querySelectorAll('${additions}').forEach((node) => node.remove()), document.body.innerText`)));
    const act3 = noteNorm(String(await page.evaluate(`document.getElementById('result-3').textContent`)));
    const all = noteNorm(String(await page.evaluate(`document.body.textContent`)));
    expect(noteSha(act3)).toBe(baseline.act3Sha256);
    expect(noteSha(visible)).toBe(baseline.sha256);
    expect(noteSha(all)).toBe(baseline.textContentSha256);
  });

  test("(f) README carries the same citation", () => {
    const readme = readNoteFile(noteJoin(NOTE_DIR, "..", "README.md"), "utf8");
    const section = readme.slice(readme.indexOf("## Wide trails and reduced-round integrals"));
    const line = section.split("\n").find((l) => l.includes("ePrint 2026/3159"))!;
    expect(line).toContain("](https://eprint.iacr.org/2026/3159)");
    expect(line).toContain("theoretical preprint · model-conditional probabilistic bound");
    expect(line).toContain("independent round keys, not the real key schedule");
    expect(line).toContain("does not reproduce");
    expect(breakWordingNearPrimitive(line)).toEqual([]);
    expect(readme).not.toMatch(/opencryptology\.org|utm_/);
  });
});
