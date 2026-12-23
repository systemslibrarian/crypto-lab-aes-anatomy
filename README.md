# AES Anatomy

## What It Is

A ten-act, inspectable implementation of AES-128, AES-192 and AES-256. Build finite-field arithmetic and the S-box, trace every round and inverse, then remove one layer and run an oracle-only attack beside the same attack on full AES. A final Python Challenge lets students recover fresh AES-128 keys under the lab's declared chosen-location fault model. Real AES is the default; broken variants are opt-in teaching experiments.

## Exhibits

1. **Bytes are polynomials:** XOR, xtime, polynomial multiplication and extended Euclid; zero has no multiplicative inverse.
2. **Build the S-box:** derive all 256 entries and inverse entries; compute exhaustive DDT, LAT and affine-identity checks.
3. **Move and mix:** inspect both column matrices, all 69 square minors, structural byte dependencies and separately observed differences.
4. **Expand the key:** all 44/52/60 words, intermediate word operations, AES-256’s extra SubWord, and a one-bit key-change prediction.
5. **The whole cipher:** every round’s intermediate states, the omitted final MixColumns, and independent browser WebCrypto checks.
6. **Reverse the cipher:** step the inverse, then deliberately use forward keys or the wrong column matrix and observe the mismatch.
7. **Remove a layer:** affine inversion from one known pair, known-column transplantation, or a 256-query byte codebook. All four attacks show 32 fresh held-out successes and 32 failing control rows for full AES.
8. **Inject a fault, recover the key:** inject a declared one-byte fault before AES-128 round-9 MixColumns, compare correct/faulty ciphertexts, filter last-round-key quartets with inverse-S-box differentials, recover round key 10 from eight well-located faulty ciphertexts, reverse the key schedule, and verify the master key on a held-out plaintext. A recomputation example catches a one-sided fault but explicitly shows its common-mode limit; a wrong fault-location model fails without a recovery claim.
9. **Keep only accepted outputs, recover a byte:** clear a declared bit immediately after first-round SubBytes, continue the existing real AES-128 implementation, and classify the correct and fault-path ciphertexts by equality. A reproducible noisy experiment ranks all 256 first-key-byte guesses over increasing sample budgets, while an analytic population check and a secret-independent bit-flip control isolate the selection bias. Executable reject and infective cases show both when output selection is visible and how an exact clean-reference oracle recreates it.
10. **Reduced-round integral:** filter four-round AES-128 last-round-key bytes with complete, disjoint Lambda-sets, expose ambiguity, reverse only a unique schedule and verify on three held-out plaintexts.
11. **Challenge:** write `recover(oracle) -> bytes` in Python, collect two declared late-round fault pairs per column and measure exact 16-byte AES-128 key recovery with a fresh held-out check.

## When to Use It

Use this lab to understand what each AES layer contributes and to distinguish invertibility, diffusion and avalanche from security. Use the traces to check your own learning implementation. Do not use this JavaScript implementation to protect real data: it is neither constant-time nor a hardened cryptographic library.

## Live Demo

[Open AES Anatomy](https://systemslibrarian.github.io/crypto-lab-aes-anatomy/). Load the published FIPS keys or a reproducible seeded example. The shared state grid uses column-major indexing r + 4c. Changes retire derived state; cancelling or changing inputs terminates pending attack work.

## What Can Go Wrong

Wrong byte order, a missing AES-256 key-schedule operation, retaining MixColumns in the last round, using the wrong inverse, or assuming the wrong fault location can produce plausible-looking bytes. Independent published vectors and browser recomputation catch those errors. A singular linear map in an affine ablation is an implementation alarm, while failure to find a linear model for full AES is an expected control outcome.

The affine-only fixture has mean avalanche 61.5 bits, complete byte dependency computed from the keyed cipher’s 128 basis columns after two rounds, and a working keyed inverse. It is nevertheless broken by one known pair. Every displayed control row is computed and checked; a green-looking average is not a security argument. Partial byte codebooks retain unknown bytes as dots, and an absent splice column is refused.

## Real-World Usage

AES is specified by [FIPS 197-upd1 (2023)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf). Matching the standard's input/output relation establishes algorithmic conformance; [FIPS 197 §6.4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf#page=34) explicitly warns that an equivalent implementation is not thereby protected against timing, cache or injected-fault attacks. In the absence of an application-profile standard specifying otherwise, [RFC 9846 §9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1) requires a TLS-compliant application to support TLS_AES_128_GCM_SHA256; this is a support requirement, not a claim about measured HTTPS traffic. RFC 9846 obsoletes RFC 8446. Modes and authenticated encryption are separate from the block primitive taught here.

The DFA exercise follows the classic late-round AES fault equations described by Dusart, Letourneux & Vivolo, *Differential Fault Analysis on A.E.S.* (ePrint 2003/010), and the basic attack in Giraud & Thillard, [*Piret and Quisquater's DFA on AES Revisited*](https://eprint.iacr.org/2010/440): a one-byte fault before the last MixColumns spreads to four bytes, and inverse-S-box relations constrain one last-round-key quartet. This browser model uses a chosen logical fault location and unknown nonzero fault value, repeats the basic per-column recovery, and is not a physical fault-injection claim. The paper's earlier-round extensions use different fault placements and recovery complexity and are not implemented here.

AES-NI improves performance and avoids common software table/cache-timing behavior, but hardware AES instructions do not imply general fault resistance. Gong et al., [*Practical Opcode-based Fault Attack on AES-NI*](https://doi.org/10.46586/tches.v2025.i3.693-716), identify six instruction pairs separated by one opcode bit and demonstrate Rowhammer-based key recovery on specified Intel, DRAM and Ubuntu systems. That platform-dependent opcode/Rowhammer attack is a related implementation result, not an exercise or a claim about every AES-NI system in this lab.

The accepted-output exercise distinguishes reliable ineffective fault analysis from statistical ineffective fault analysis. It clears one LSB-numbered bit of state byte 0 immediately after first-round SubBytes, continues real AES-128, and calls an execution unchanged only when the correct and fault-path ciphertexts are equal. The noisy model has a declared six-of-eight landing profile; misses and genuinely ineffective inductions are verifier-distinct but attacker-indistinguishable. Its finite-sample run draws plaintext bytes and landing events from the visible reproducible seed, while the separate 2,048-row census is labeled an analytic population check rather than sampled evidence. The ranker receives only selected plaintext bytes and the target bit, not the key, internal state, or per-attempt fault labels.

This mechanism follows [Clavier’s ineffective-fault analysis](https://doi.org/10.1007/978-3-540-74735-2_13) and Dobraunig et al., [*SIFA: Exploiting Ineffective Fault Inductions on Symmetric Cryptography*](https://eprint.iacr.org/2018/071). The protection boundary is informed by Daemen et al., [*Protecting against Statistical Ineffective Fault Attacks*](https://eprint.iacr.org/2019/536). Reject-on-detection visibly suppresses changed outputs. The bounded infective comparison returns a concretely transformed block on a detected mismatch: without a classifier, all attempts reach this selection-only ranker; with the correct clean ciphertext for the same plaintext, equality recovers the unchanged subset. That deterministic transform is not timing- or latency-oblivious, not a hardened countermeasure, and not an implementation of the 2020 paper’s circuit protections. The lesson recovers one AES-128 key byte in its declared model and makes no physical-injection, full multi-byte AES SIFA, timing, common-mode, or universal-defense claim.

Source data in `src/data/fips197.json` was transcribed from the standard’s S-box tables, all Appendix A expanded words, and Appendix B intermediate states. Appendix C vectors come from the superseded [FIPS 197 (2001)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf); the 2023 Appendix C instead points to online examples. The FIPS-based preset pairs the Appendix A expansion key for each size with the Appendix B plaintext. This is the complete Appendix B example for AES-128 and a combined teaching input for AES-192 and AES-256. The separate historical Appendix C vectors provide complete cipher examples. No textbook figures, exercises or prose are reproduced.

## How to Run Locally

```bash
npm ci
npm run dev
```

## Challenge

Students write `recover(oracle) -> bytes` in Python, in the shared Crypto Lab
panel; the program runs in an isolated worker. Every game draws a fresh AES-128
key, known plaintext, held-out block and two different nonzero fault bytes per
column. `oracle.info(None)` (once) returns the plaintext and the public fault
model (round 9, row 0, before MixColumns); `oracle.fault(column)` returns the
correct and the faulty ciphertext, never the key or the fault byte, and must be
called exactly twice for each of the four columns. A game is won when all eight
fault calls were made and the 16 returned bytes are exactly the key (the
checker also encrypts a fresh held-out block). Fewer than eight fault calls lose
even with the right key; a wrong call, a wrong return type, an error or a game
longer than 4 seconds stops the batch. A random 16-byte answer wins with
probability 2^-128. The worked solution wins every game: in a few games in a
thousand one column keeps more than one guess, and it then tests each possible
key on the known plaintext. The two controls (one pair per column without the
intersection, or the round-10 key without running the key schedule backwards)
lose.

The downloadable `python/` kit has the same rules and messages: `oracle.py`
(the game), `run_game.py` (runs the program in a separate Python process, as the
page does), the starter, the commented solution, tests and the shared fixture.
The game in `oracle.py` uses `cryptography` for every AES block encryption; its
local schedule and last-round differential code construct only the declared
internal-fault oracle. The worked solution has its own short AES-128
encryption, used only to test candidate keys on the known plaintext.

## Primary Sources

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Acts 1, 2, 4, 5 and Challenge.** National Institute of Standards and Technology (US), “Advanced Encryption Standard (AES),” FIPS 197 Update 1, 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). Act 1 — byte arithmetic: The standard defines the byte, state and finite-field conventions used throughout the arithmetic exhibit. Act 2 — S-box construction: Section 5 gives the S-box construction and tables against which this exhibit checks all entries. Act 4 — key expansion: The key-expansion section and its first appendix define the AES-128 schedule and published example. Act 5 — whole cipher and implementation boundary: Sections 5 and 6 define the complete cipher and inverse-cipher transformations used by the trace and vectors. Challenge: Appendix A.1 supplies the schedule relation reversed after the last-round key is recovered.
- **Act 5 original cipher.** Joan Daemen and Vincent Rijmen, “The Block Cipher Rijndael,” Smart Card Research and Applications, Lecture Notes in Computer Science, vol. 1820, 2000, pp. 277–284. [doi:10.1007/10721064_26](https://doi.org/10.1007/10721064_26). Act 5 — whole cipher and implementation boundary: Daemen and Rijmen’s paper presenting the Rijndael block cipher, which FIPS 197 later standardized as AES, gives the designers’ own account of the cipher this exhibit traces round by round.
- **Acts 3 and 10.** Joan Daemen and Vincent Rijmen, “AES and the Wide Trail Design Strategy,” Lecture Notes in Computer Science, 2002, pp. 108–109. [doi:10.1007/3-540-46035-7_7](https://doi.org/10.1007/3-540-46035-7_7). Act 3 — diffusion and trails: The paper explains the layer roles and the four-round active-S-box bound behind the exhibit’s structural trail check. Act 10 — reduced-round integral: The design argument separates the bounded reduced-round trail exercise from a claim about full AES.
- **Act 8 and Challenge original attack.** Gilles Piret and Jean-Jacques Quisquater, “A Differential Fault Attack Technique against SPN Structures, with Application to the AES and Khazad,” Cryptographic Hardware and Embedded Systems – CHES 2003, Lecture Notes in Computer Science, vol. 2779, 2003, pp. 77–88. [doi:10.1007/978-3-540-45238-6_7](https://doi.org/10.1007/978-3-540-45238-6_7). Act 8 — differential fault recovery: The paper presents the differential fault attack on SPN ciphers, applied to AES and Khazad, that Giraud and Thillard later revisit, and this exhibit runs that attack in its basic one-byte, late-round form. Challenge: The worked solution carries out this attack with a byte fault just before MixColumns in round 9.
- **Act 8 and Challenge.** Christophe Giraud and Adrian Thillard, “Piret and Quisquater’s DFA on AES Revisited,” IACR Cryptology ePrint Archive, Report 2010/440, 2010. [Official source (no DOI)](https://eprint.iacr.org/2010/440). Act 8 — differential fault recovery: The basic chosen-location attack on pp. 3–5 supplies the last-round differential equations used by this recovery exhibit. Challenge: The Challenge implements the paper’s basic quartet filtering under a declared one-byte, chosen-location late-round fault model.
- **Act 9.** Christoph Dobraunig, Maria Eichlseder, Thomas Korak, Stefan Mangard, Florian Mendel and Robert Primas, “SIFA: Exploiting Ineffective Fault Inductions on Symmetric Cryptography,” IACR Transactions on Cryptographic Hardware and Embedded Systems, 2018, pp. 547–572. [doi:10.46586/tches.v2018.i3.547-572](https://doi.org/10.46586/tches.v2018.i3.547-572). Act 9 — ineffective-fault selection: The ineffective-fault model and AES experiments motivate the accepted-output selection mechanism and its stated limits.
- **Act 10 integral attacks.** Lars Ramkilde Knudsen and David A. Wagner, “Integral Cryptanalysis,” Fast Software Encryption – FSE 2002, Lecture Notes in Computer Science, 2002, pp. 112–127. [doi:10.1007/3-540-45661-9_9](https://doi.org/10.1007/3-540-45661-9_9). Act 10 — reduced-round integral: The paper is about integral cryptanalysis, the family of attacks to which this exhibit’s four-round Lambda-set filter of last-round-key bytes belongs.
- **Act 5 implementation boundary.** Xue Gong, Xin Zhang, Qianmei Wu, Fan Zhang, Junge Xu, Qingni Shen and Zhi Zhang, “Practical Opcode-based Fault Attack on AES-NI,” IACR Transactions on Cryptographic Hardware and Embedded Systems, vol. 2025, no. 3, 2025, pp. 693–716. [doi:10.46586/tches.v2025.i3.693-716](https://doi.org/10.46586/tches.v2025.i3.693-716). Act 5 — whole cipher and implementation boundary: The specified opcode-fault model and platform assumptions explain why instruction support is not a universal fault-resistance claim.
- **Secondary explanation.** CEO Economy (10 December 2026). [AES and SHA-2, the other half of encryption](https://ceoeconomy.com/article/aes-sha-symmetric-encryption-hashing-explained-quantum-grover). The standard and original research above support the technical claims.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json`; `npm run reading:write` writes it here and
into the page, and `docs/doi-verification.json` holds one bibliographic record per DOI.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Sleeve Check](https://systemslibrarian.github.io/crypto-lab-sleeve-check/)
- [Biham Lens](https://systemslibrarian.github.io/crypto-lab-biham-lens/)
- [Matsui Line](https://systemslibrarian.github.io/crypto-lab-matsui-line/)
- [Glass Box](https://systemslibrarian.github.io/crypto-lab-glass-box/)
- [Power Trace](https://systemslibrarian.github.io/crypto-lab-power-trace/)

<!-- END GENERATED RELATED DEMOS -->

Also: [Clock Arithmetic](https://systemslibrarian.github.io/crypto-lab-clock-arithmetic/) — integer modular arithmetic beside polynomial arithmetic;
[AEGIS Gate](https://systemslibrarian.github.io/crypto-lab-aegis-gate/) — one genuine AES round inside another construction;
[Masked Core](https://systemslibrarian.github.io/crypto-lab-masked-core/) — implementation countermeasures.

## Build & Verify

```bash
npm test
npm run build
python3 -m pip install cryptography
python3 -m unittest discover -s python/tests -v
python3 python/run_game.py python/solutions/dfa_recover.py --trials 10
npx playwright install chromium
npx playwright test --retries=0
node scripts/check-mutations.mjs
node scripts/measure-performance.mjs
```

Seventy-two unit cases check all FIPS words and intermediate states, 400 seeded WebCrypto comparisons, 200 AES-192 round trips, exhaustive finite-field facts, all 69 minors, 200 seeded ablation-property cases, oracle import/arity and victim-key independence boundaries, held-out ordering/transcript separation, a memorising-attack canary, independently reconstructed invertible controls, singular and partial-codebook refusals, DFA recovery, the IFA/SIFA mechanisms, the Challenge contract and all six reading records. Nineteen native-Python cases independently reproduce the browser fixture, verify library AES against FIPS, run the known solution and the two controls through `run_game.py`, check each win condition, limit and message, and show that a program in the separate process cannot reach the game. Forty-one browser tests independently recompute attack/control rows, fault witnesses and SIFA rankings, inspect all key words and both S-box tables (including fixed SHA-256 digests), verify every AddRoundKey XOR and field computation, and cover the Challenge result lifecycle, named runtime errors, lazy base-path assets, legacy links, sharing and visible Further reading. Accessibility drives scan all ten acts, expanded results, the completed/error Challenge and reading section at desktop and narrow widths: axe A/AA and landmarks, measured visible/hidden text and nontext contrast, keyboard scrollers, focus and reflow. The nontext baseline is empty.

Sixty-one scripted mutations cover the original cases, every test-honesty survivor, the DFA mechanism, the SIFA ranker, all Challenge win-condition boundaries and what the Challenge oracle discloses. Each must build into a different artifact, fail a named assertion with retries disabled, restore byte-for-byte, and pass its owning test again. `mutation-evidence.json` records executed results and named owning tests; [AUDIT_VERIFICATION.md](AUDIT_VERIFICATION.md) maps the added cases to their owners. The AES-256-only mutant also runs AES-128 controls to prove those paths still pass. GitHub Pages deployment depends on the complete unit/build/browser/mutation gate; grouped Dependabot changes use that same gate and explicitly dispatch deployment after merge.

## Performance

`performance-evidence.json` measures the same production modules compiled by Vite as a minified browser bundle. On Chromium 153, DDT/LAT/MDS/linear-order checks took at most 7.5 ms unthrottled and 36.9 ms with a 4× CPU slowdown. They remain on the main thread. Attack, verification and result preparation took up to 34.8 ms unthrottled and 180.5 ms under that slowdown, so the shared attack harness runs in a cancellable Worker. The slowdown is a simulation, not a physical-phone benchmark. Matrix rows are prepared once; wide matrices and traces are labelled keyboard-scrollable regions.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Wide trails and reduced-round integrals

Act 3 checks ShiftRows column dispersion alongside all 69 MixColumns minors. It connects those hypotheses to the four-round, 25-active-S-box theorem, shows an observed trace separately, and makes the identity-permutation counterexample visible. Differential-trail probability and linear-trail correlation bounds are not differential/hull or full-cipher security bounds.

Act 10 runs a four-round AES-128 reduction: three ordinary rounds and a final round without MixColumns. An oracle-only attacker filters all 256 key-byte candidates using complete, disjoint Lambda-sets (up to six), reverses the round-4 schedule only when every byte is unique, and checks three separate held-out plaintexts afterward. It exposes ambiguous results rather than claiming unconditional recovery.

Source: Joan Daemen and Vincent Rijmen, *The Design of Rijndael: The Advanced Encryption Standard (AES)*, second edition, 2020. Theorem 9.5.1: printed pp. 140–143 / supplied PDF pp. 160–163. Integral attack: printed pp. 150–152 / supplied PDF pp. 170–172.

**Research update — 8 December 2026** (*theoretical preprint · model-conditional probabilistic bound*): Beyne and Hurst, [ePrint 2026/3159](https://eprint.iacr.org/2026/3159) (received 1 December 2026), compute the top singular values of the AES superbox's difference-distribution matrix with an iterative method that gives probabilistic upper bounds and accounts for floating-point error: the third-largest singular value is at most 2^−12.841 with probability at least 1 − 2^−128 over the method's random starting vector. The resulting almost-pairwise-independence bounds are for AES with independent round keys, not the real key schedule, which the paper does not discuss. They concern how all trails combine rather than individual trails, and they are not a proof of resistance to every differential or linear attack. Act 3's four-round active-S-box check is unchanged and does not reproduce the computation.
