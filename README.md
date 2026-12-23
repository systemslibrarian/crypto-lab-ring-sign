# crypto-lab-ring-sign

## What It Is
This demo compares LSAG-style ring signatures with a separate model of manager-issued pseudonymous credentials. In the code, ring members are built from WebCrypto Ed25519 keys and verified with real Ed25519 curve arithmetic, while the group-signature exhibit uses P-256 ECDSA credentials issued by a manager. The problem being illustrated is how to prove membership in a set without publicly revealing which specific member acted. LSAG signer ambiguity is a conditional computational claim under the paper's DDH/random-oracle model; linkability comes from per-key images. The credential model instead exposes a stable member pseudonym, and its manager verifies both signatures before looking up the enrolled name. The final Challenge runs student-written Python against fresh verified LSAG transcripts and measures the difference between one-transcript ambiguity and cross-signature linkability.

## Exhibits

1. The Ring — generate an LSAG signature, watch the challenge chain close, and switch between privileged and verifier views.
2. Linkability and Key Images — submit same-key and different-key spends to a ledger that rejects repeated images.
3. Ring Size vs Privacy — measure the signing and verification cost as the two-member ring grows.
4. Group Signatures — compare the ring with the lab's explicitly pseudonymous manager-issued credential model.
5. Real World — scope the classroom construction against Monero, Zcash, and Bitcoin privacy mechanisms.
6. Challenge — write `def adversary(oracle) -> int:` in Python: guess who signed one signature, then decide whether the same key made two signatures. A take-home Python kit plays the same games.

## Challenge: what one signature hides and what two signatures show

Every game makes a new ring of two members, M1 and M2, with fresh Ed25519 keys, and picks a hidden bit b with a fair coin. The program may call the oracle once, with no argument, and returns 0 or 1; it wins when its answer equals b.

- **One signature: who signed?** `oracle.signature()` returns one verified LSAG signature (ring, `c0Hex`, `responsesHex`, `keyImageHex`, message), made by M1 if b = 0 and by M2 if b = 1. The best known program is a guess: success rate near 50%. Doing better would mean testing whether the key image belongs to M1's or M2's key, a decisional Diffie–Hellman problem.
- **Two signatures: same key?** `oracle.pair()` returns `pair["reference"]`, signed by M1, and `pair["challenge"]`, signed by M1 if b = 0 or by M2 if b = 1. Comparing the two key images wins every game: success rate 100%. A control that compares `c0Hex` instead always answers 1 and wins only the b = 1 games.

A second call, an argument, an error or more than 4 seconds stops the run with an error, never a loss. The take-home kit in `python/` (also served as `ring-sign-python-kit.zip`) runs the program in a separate Python process against the same games. Its `labkit/lsag.py` is a standard-library LSAG that matches RFC 8032 and RFC 9380 test vectors, verifies the signatures in `python/fixtures/vectors.json` that the page's verifier accepts, and made `python/fixtures/kit-signature.json`, which the page's verifier accepts.

## When to Use It
- Use it to explain ring signatures in privacy-preserving payments, because the LSAG flow shows how one valid signer is hidden among decoys while still producing a verifiable signature.
- Use it to demonstrate key-image-based double-spend detection, because the same signer secret yields the same linkable key image across repeated spends.
- Use it to compare signer ambiguity with linkable member credentials, because the group-signature exhibit shows what changes when a manager can issue credentials and later open a signature.
- Use it to discuss anonymity-set tradeoffs, because the ring-size timing exhibit makes the privacy-versus-cost relationship visible with real measurements.
- Do NOT use it as a production wallet or enterprise group-signature implementation, because the group exhibit is a teaching model built from manager-issued P-256 credentials rather than a standardized deployable group-signature scheme.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-ring-sign](https://systemslibrarian.github.io/crypto-lab-ring-sign/)**

A plain-language preamble grounds the four words a newcomer meets first — *ring*, *decoy*, *challenge chain*, *key image* — with a passed-note-around-a-circle-of-suspects analogy before any control appears. The page then lets users choose ring size, select a privileged signer, and generate LSAG signatures. The challenge chain is animated as an actual loop: edges between ring nodes light one at a time as each `c_i` is computed, and when the walk returns it snaps a connector back to node 0 with a "chain closed: c_n == c0 ✓" badge — and on tamper that closing edge is drawn broken and red because the walk lands on a value that no longer equals `c0`. The verifier view omits the actual-signer selector as well as every signer highlight. The shared scalar encoding is shown as a field-shape fact, while the stronger signer-ambiguity statement remains explicitly conditional on the LSAG model. A "try to break it" control corrupts a response or the message and shows verification reject it. Exhibit 2 drives a mock network ledger that accepts each new key image once and visibly rejects the repeat spend. A timing sweep renders real measurements against a linear reference. The group-signature section issues credentials, signs pseudonymously, and opens through the manager flow, with an explicit note about which anonymity property the teaching model does and does not provide.

## What Can Go Wrong
- Reused signer secret in multiple ring spends: the key image repeats, which breaks unlinkability for that signer and exposes a double-spend attempt.
- Invalid challenge-chain arithmetic: if any challenge or response is computed against the wrong ring member ordering, verification fails because the chain no longer closes at `c0`.
- Weak or malformed curve points: accepting small-order or non-torsion-free points can break security assumptions for Edwards-curve signature verification.
- Mis-bound group credentials: if the verifier does not ensure the presented member public key matches the manager-issued credential, a forged identity binding can slip through.
- Oversold anonymity set: a large nominal ring does not guarantee strong privacy if decoy selection is poor or the application leaks metadata outside the signature itself.
- Hash-to-curve profile confusion: the pinned RFC 9380 `hashToCurve()` already clears the cofactor. This teaching implementation deliberately retains one additional `clearCofactor()` multiplication for compatibility with its earlier explicit subgroup step, so it does not claim byte-for-byte RFC suite output. Signer and verifier consistently use the same documented profile.

## Real-World Usage
- Monero: uses linkable ring signatures (today CLSAG, historically LSAG-family constructions) to hide the real input among decoys while still detecting double spends.
- MobileCoin: uses ring-signature-based transaction privacy to hide which member of an input set authorized a spend.
- Intel EPID: uses a group-signature system so devices can attest membership anonymously while allowing issuer-controlled revocation and management.
- TPM Direct Anonymous Attestation: uses a group-signature-style attestation model so a TPM can prove valid membership without revealing a unique device identity to every verifier.

Additional implementation context retained from the existing lab includes [CryptoNote v2.0](https://web.archive.org/web/20190423095036/https://cryptonote.org/whitepaper.pdf), [CLSAG ePrint 2019/654](https://eprint.iacr.org/2019/654), and Monero's [September 2017 protocol-upgrade note](https://www.getmonero.org/2017/09/13/september-15-2017-protocol-upgrade-hard-fork.html).

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-ring-sign
cd crypto-lab-ring-sign
npm install
npm run dev
```

## Build & Verify

```sh
npm test
npm run build
npx playwright install chromium
npm run test:e2e:all
```

The suite contains 56 TypeScript unit tests, 24 native-Python kit tests, and 33 production-browser tests. The browser total includes 31 functional/Challenge/reading checks and 2 full-state accessibility drives at desktop and phone width. Twenty Tier A Challenge mutations cover the hidden class, signer mapping, transcript verification and redaction, link relation, query contract, the no-argument rule, fresh rings in every game, result texts, scoring, lifecycle, and deterministic key-image condition. Every mutation must typecheck, change the production `index-<hash>.js` bundle, fail its named owner, restore the original bundle hash, and leave the committed source unchanged. The shared Pyodide runtime is self-hosted under this lab's Vite base and loads only on the first Run.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Exhibit 1 — The Ring, Exhibit 2 — Linkability and Key Images, Exhibit 5 — Real World, Challenge.** Joseph K. Liu, Victor K. Wei and Duncan S. Wong, “Linkable Spontaneous Anonymous Group Signature for Ad Hoc Groups,” Lecture Notes in Computer Science, 2004, pp. 325–335. [doi:10.1007/978-3-540-27800-9_28](https://doi.org/10.1007/978-3-540-27800-9_28). Exhibit 1 — The Ring: Sections 4.1–4.3 define the linked challenge chain and its computational signer-ambiguity claim under the paper’s stated model. Exhibit 2 — Linkability and Key Images: Section 4.1 defines the linkability tag and explains why repeated use can be detected without publishing a signer index. Exhibit 5 — Real World: The linked construction supplies the conditional security boundary for the LSAG-family comparison. Challenge: Its definitions of signer ambiguity and linkability say what one signature hides and what two signatures by the same key show.
- **Exhibit 1 — The Ring, Exhibit 5 — Real World.** Ronald L. Rivest, Adi Shamir and Yael Tauman, “How to Leak a Secret,” Lecture Notes in Computer Science, 2001, pp. 552–565. [doi:10.1007/3-540-45682-1_32](https://doi.org/10.1007/3-540-45682-1_32). Exhibit 1 — The Ring: Sections 1 and 2.1 introduce ring signatures and the original unconditional signer-ambiguity contrast used by the explainer. Exhibit 5 — Real World: The original construction supplies the historical ring-signature baseline used in the real-world comparison.
- **Exhibit 1 — The Ring, Challenge.** A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby and C. A. Wood, “Hashing to Elliptic Curves,” RFC 9380, 2023. [doi:10.17487/rfc9380](https://doi.org/10.17487/rfc9380). Exhibit 1 — The Ring: Sections 3, 7 and 8.5 specify the hash-to-curve suite behind this lab’s public-key-to-point map. Challenge: Its hash_to_curve suite turns each public key P into the point Hp(P) that the key image uses.
- **Exhibit 3 — Ring Size vs Privacy, Exhibit 5 — Real World.** Malte Möser, Kyle Soska, Ethan Heilman, Kevin Lee, Henry Heffan, Shashvat Srivastava, Kyle Hogan, Jason Hennessey, Andrew Miller, Arvind Narayanan and Nicolas Christin, “An Empirical Analysis of Traceability in the Monero Blockchain,” Proceedings on Privacy Enhancing Technologies, vol. 2018, no. 3, 2018, pp. 143–163. [doi:10.1515/popets-2018-0025](https://doi.org/10.1515/popets-2018-0025). Exhibit 3 — Ring Size vs Privacy: Measures two weaknesses in how Monero sampled its decoys (“mixins”): about 62% of transaction inputs with one or more mixins were open to “chain-reaction” analysis, which deduces the real input by elimination, and the real input was usually the newest one, a heuristic estimated to guess it with 80% accuracy, so a ring’s nominal size can overstate its real anonymity set. Exhibit 5 — Real World: The measurements come from Monero’s own blockchain, the deployed system this exhibit describes, and the paper proposes and evaluates two countermeasures.
- **Exhibit 5 — Real World.** Jiangshan Yu, Man Ho Allen Au and Paulo Esteves-Verissimo, “Re-Thinking Untraceability in the CryptoNote-Style Blockchain,” 2019 IEEE 32nd Computer Security Foundations Symposium (CSF), 2019. [doi:10.1109/csf.2019.00014](https://doi.org/10.1109/csf.2019.00014). Exhibit 5 — Real World: Finds new attacks, by a passive and by an active adaptive attacker, that trace CryptoNote-style transactions which the earlier cascade-effect attacks of 2017 and 2018 (the 2018 analysis above among them) could not, proves that computing transaction untraceability is #P-complete, and gives a strategy for optimal untraceability with Monero as the worked example.
- **Exhibit 4 — Group Signatures.** David Chaum and Eugène van Heyst, “Group Signatures,” Lecture Notes in Computer Science, 1991, pp. 257–265. [doi:10.1007/3-540-46416-6_22](https://doi.org/10.1007/3-540-46416-6_22). Exhibit 4 — Group Signatures: Chaum and van Heyst’s 1991 paper on group signatures, the kind of scheme this exhibit models with manager-issued credentials, in which a manager can open a signature and name the signer, where a ring signature has no opener.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json` and is written here and into the page by `npm run reading:write`; `docs/doi-verification.json` holds one bibliographic record per DOI.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Blind Sign](https://systemslibrarian.github.io/crypto-lab-blind-sign/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Bulletproofs](https://systemslibrarian.github.io/crypto-lab-bulletproofs/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
