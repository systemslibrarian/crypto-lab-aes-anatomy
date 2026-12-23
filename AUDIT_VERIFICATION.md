# AES Anatomy test-honesty verification

## Python Challenge verification — 2026-12-23

- The worked solution stopped with an error in a few games in a thousand (25 of 9,000 simulated games): when the two fault bytes of a column differ by a cube root of 1 in GF(2^8) and one byte before the last SubBytes is one of four special values, both pairs fit four key bytes in that row. A 10-game batch of the worked solution then ended as an error (2 to 3% of batches). The solution now tests each remaining key on the known plaintext with a short AES-128 encryption, and the prediction text says so.
- New deterministic tests for such a game: one unit case (the page's game keeps four quartets in column 3 and is still won) and one kit case (the worked solution recovers the key). The unit test for fresh default games no longer requires a single quartet per column, which was not true for every game.
- Student text: the prediction question no longer asks for the random-guess rate that the success-rate note already states; "One info call" became "At most one info call".

## Python Challenge review — 2026-12-23

- The take-home kit passed the game object itself to the student program, so `oracle._key`, a heap search for the game or a patched `finish` won every game without the attack. `python/run_game.py` now runs the program in a separate Python process that sees only `info` and `fault`; values cross in the page's format (a `bytearray` answer is bytes, a whole float column is an integer), the first broken rule stops the batch even when caught, and a game has 4 seconds, as on the page. 23 odd programs (wrong types, extra calls, big numbers, async, no info call, bytes subclasses, time-outs) were run on the page and in the kit and were decided alike.
- `python/oracle.py` uses the page's check order and messages and returns the page's titles.
- A mistake that let an incomplete fault transcript win with the right key survived every test; a new test owns it. Three new mutation cases cover it and what `info` and `fault` disclose (61 cases).
- New tests: the exact public fields of `info` and `fault`, two controls without the key idea (one pair without the intersection; the round-10 key without the reversed schedule), misuse words, crypto randomness in default games, and 13 new kit tests (18 in all).
- Student text rewritten in plain words; the worked solution is commented.

## Python Challenge and Further reading rollout — 2026-12-13

Clean implementation commit: `6260a5db9e06846af63069fed3b60255336e3ee4`. The rollout adds the shared Python-only Recover panel, a Worker-isolated AES-128 chosen-location DFA game, a matching native kit, and one data-owned Further reading section outside `<main>`. It does not modify `.github/workflows/*` or the existing AES claims that remain blocked by the five-source review cap.

| Gate | Passed / total | Skipped |
| --- | --- | --- |
| Unit | 66 / 66 | 0 |
| Native Python kit | 5 / 5 | 0 |
| Production browser | 40 / 40 | 0 |
| Challenge accessibility at 1280px and 390px | 2 / 2 | 0 |
| Full-lab accessibility at 1280px and 320px | 2 / 2 | 0 |
| Mutations | **58 of 58 killed** | 0 cases omitted |

The published Python recovery measured 10/10 exact keys; the uniform-random-key control measured 0/10. Every trial sampled a fresh key, known plaintext, held-out block and distinct nonzero fault values. The checker requires all eight declared fault calls, exactly 16 returned bytes, exact key equality and a fresh held-out AES encryption match.

The 11 added Challenge mutations cover repeated fault values, the fault row, per-column and global query limits, out-of-range columns, return type and width, transcript completeness, held-out verification, exact key equality and the public-info limit. `mutation-evidence.json` records each concrete source diff, named owning failure, different mutant artifact hash, exact restored hash and restored-green result. The complete run used baseline artifact SHA-256 `8ce0dc709ff57eb1b2adbc529a62f9a84476bffa6846251e5add03eb2a615996`.

The production build self-hosts Pyodide 314.0.8 as pinned by shared component release `2026.12.10.1`. Initial HTML plus directly referenced JS and CSS measured 159,184 bytes raw / 57,256 bytes gzip, versus 86,058 / 33,237 before the rollout. The Challenge module and style are deferred until the tab is opened; the 13,411,533-byte Pyodide asset set (6,316,582 gzip) is deferred until the first Run. The downloadable kit is 20,883 bytes.

## E-K-06 ineffective-fault follow-up — 2026-10-23

Act 9 now earns its sampled fault-analysis claims from executed AES-128 rather than assigning an acceptance label from the secret bit. The finite-sample fixture clears a declared state-byte-0 bit immediately after first-round SubBytes, continues the existing AES implementation, and classifies by equality of the correct and fault-path ciphertexts on every trial. The separate exhaustive 8 × 256 table derives the same selection relation analytically and is explicitly labeled a population check, not sampled execution evidence. A landed bit-flip control is always effective, missed inductions stay distinct in verifier data, and the attacker ranker receives only the plaintext bytes selected by the visible output policy.

The output-handling comparison has three executable states: rejection exposes output absence; infection without a classifier returns every output and gives this selection-only ranker every input; infection plus the exact clean reference for the same plaintext recovers the unchanged subset. The infection transform is labeled a deterministic teaching case, not timing- or latency-oblivious, not a hardened countermeasure, and not an implementation of Daemen et al.'s fine-grained circuit protections. Physical injection, full multi-byte AES SIFA, timing, common-mode and broader output-value attacks remain outside the claim.

Independent browser claims recompute the real fault witnesses with a separate AES implementation, reconstruct all 256 exact-census candidate scores, reproduce the seeded finite-sample rows, and drive the control and both infective cases. The mutation gate contains 44 cases, including owners for the SIFA ranker, real stuck-at operation, ciphertext-equality classifier, analytic and sampled landing profiles, secret-independent control, hidden-selection boundary and infection transform. The workflow preserves the generated JSON and per-mutant logs as a hosted artifact. The complete hosted result and deployment revision belong in the Hub roadmap after the gate finishes; test counts alone are not recorded here as a pass in advance.

Primary review used Clavier, *Secret External Encodings Do Not Prevent Transient Fault Analysis* (CHES 2007); Dobraunig et al., *SIFA: Exploiting Ineffective Fault Inductions on Symmetric Cryptography* (TCHES 2018); and Daemen et al., *Protecting against Statistical Ineffective Fault Attacks* (TCHES 2020).

## Original test-honesty audit record — 2026-10-21

Requested audit follow-up, 2026-10-21. Base commit: `7abf61f7fdcef076c5f536c81ec0e1b729b05118`. Work is on `fix/aes-anatomy-test-honesty`; this change is for PR review, without merge or deployment.

## Executed gates

| Gate | Passed / total | Skipped |
| --- | --- | --- |
| Unit | 31 / 31 | 0 |
| Browser claims | 17 / 17 | 0 |
| Accessibility, desktop and 320px | 2 / 2 | 0 |
| Mutations | **33 of 33 killed** | 0 cases omitted |

`npm ci`, `npm test`, `npm run build`, all Playwright specs with `--retries=0`, and `node scripts/check-mutations.mjs` completed successfully. The formatting-only commit `5039649` first passed the unchanged 25 unit and 12 claims tests. The final unit run used JSON reporting; the final Playwright run used JSON reporting with retries disabled.

Local browser environment: Chromium **153.0.8010.0**. `npx playwright install chromium` attempted the lockfile's Chromium 156 download, which returned an invalid ZIP in this environment. All browser runs therefore used the existing Chromium 153 executable via the ignored `playwright.local.config.ts` (launch path `/tmp/crypto-lab-chromium`, two workers). No assertion or baseline was changed to accommodate it. CI retains the standard Playwright browser installation. The exact local final browser command was:

```bash
npx playwright test --retries=0 --config=playwright.local.config.ts --reporter=json
PLAYWRIGHT_CONFIG=playwright.local.config.ts node scripts/check-mutations.mjs
```

The accessibility baseline remains empty and byte-identical to the original. The select chevron uses `#edf6ef` against `#1c3026`, approximately **12.69:1** contrast (above 3:1). The gate changes are comments only; the original accessibility logic and assertions remain intact.

## Audit survivors and new mutation ownership

Each row below is an executed concrete source patch. `mutation-evidence.json` contains its diff, baseline and mutant artifact hashes, failing assertion/test names, and restored-green result. The key-leak row replaces the former name-based 6b mutation; the remaining 13 rows are additions.

| Mutation | Owning test(s) | Result |
| --- | --- | --- |
| Attack receives victim key | **Invariant 3: attacker inputs are independent of the victim key** | Killed |
| Heldout reseed replays the attacker stream | **Invariant 4: held-out items never appeared in the attack transcript**; **Invariant 4 canary: a memorising attack scores 0/32** | Killed |
| Control discards real candidates | **Invertible L under the control: real candidates, all fail** | Killed |
| Control singular explanation deleted | **Singular L under the control is the expected attack failure (0/32, OK)** | Killed |
| xtime uses 0x1d modulus | **Every field operation and 512 computed S-box entries match FIPS** | Killed |
| Attack verdict alarm class becomes ok | **Independent browser recomputation: noSub 32 heldout successes and 32 realAES failures** | Killed |
| Hidden tabpanel paints | **Hidden elements never paint in all seven acts and after an attack** | Killed |
| Fixture dependency check uses one round | **Seeded affine fixture computes every check and the full negative claim** | Killed |
| LAT includes the zero-zero mask | **FIPS all256 S-box and inverse entries, exhaustive DDT LAT affine facts** | Killed |
| Inverse MixColumns swaps 11 and 13 | **MDS all69 minors, inverse matrix, dependencies and exact order8** | Killed |
| Collapse uses MC SR SR | **Independent browser recomputation: noSub 32 heldout successes and 32 realAES failures** | Killed |
| Keyed round trip omits the ablation config | **Seeded affine fixture computes every check and the full negative claim** | Killed |
| 7c splice always copies pair zero | **Independent browser recomputation: noShift 32 heldout successes and 32 realAES failures** | Killed |
| 7a larger keys display 7b statistics | **Larger-key avalanche diagnostics compute each variant with the same plaintext** | Killed |

Thus all six specifically named survivors are killed: **own key = victim key**, **held-out reseed**, **control discards candidates**, **alarm → ok**, **deleted “No linear model exists” text**, and **xtime 0x1d**. The xtime mutant fails the Act 1 independent polynomial computation, before the S-box checks.

All four kill requirements remain enforced: a concrete source diff; a successful build producing a different artifact; an owning-test assertion failure with retries disabled; and byte-for-byte restoration followed by the original artifact hash and a green owning test. Each owner also passes before mutation. The original empty-control mutant needed an explicit `HeldoutRow[]` type annotation after the new tests made `never[]` inference a build error; compilation failure was not counted as a kill. The corrected, type-valid mutant then failed its browser assertion in the complete 33-case run. A preliminary run also correctly rejected stale hashed files left in `dist` during the last restoration. The runner now clears that generated directory before every baseline/mutant/restore build. The complete rerun retained the identical baseline artifact hash `88e7b843c4cc77c6b289ff5d3f45024116fe09c2e6484f31bf364cd68dd50630`; the restore-hash requirement was not relaxed.

## Control-check clarification

Real AES is nonlinear. For a general block `x`, `E_own(x) XOR E_own(0)` is **not** the attack's fitted linear map. Asserting that equality for arbitrary candidate blocks would encode a false cryptographic claim.

The new invertible-control test independently derives each basis column with Node's `aes-128-ecb` and `setAutoPadding(false)`:

```text
column[j] = E_own(e_j) XOR E_own(0)
L(x) = XOR of column[j] for each set bit j of x
L(candidate) XOR L(P_known) = C_row XOR C_known
```

It uses a separate byte/XOR implementation, not the production matrix routines. For both noSub and affine at seed 1 it checks rank 128, no singular verdict, all 32 nonzero candidates, that linear equation, the victim's encryption of each held-out plaintext, the candidate re-encryption bytes, and all 32 failures under the victim key. The default-seed singular path separately checks the 32 failing rows and the exact explanatory verdict.

## Preservation and scope

- No pinned expected value changed: FIPS KATs, ablation cross-checks, 61.5/57/71, 51–73, 5.75, 62.0/66.0, and 37.0 remain intact. New assertions also pin the requested larger-key ranges and S-box hashes.
- `src/data/fips197.json`, the package lockfile, and `e2e/nontext-baseline.ts` are unchanged from the base commit.
- AES, key expansion, field arithmetic and attack algorithms have formatting-only changes. Functional changes are limited to the harness/verifier separation, computed diagnostics and their display, and the requested styling/hygiene.
- The verifier-only generator moved to `src/heldout.ts`, so every file left in `src/attack/` can obey the requested import whitelist. Test hooks receive copies and are not exposed in the learner UI or worker messages.
- The fixture now checks the actual keyed 7b round-2 linear part, and larger-key means are computed for the selected variant and same plaintext. Structural wiring remains in Act 3.
- README counts and the catalog handoff are updated. Catalog category, accent and favicon proposals remain marked PROVISIONAL; no catalog repository was edited. The existing performance evidence is retained as the earlier measurement, not presented as a new benchmark.
