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

## Primary Sources

- Exhibits 1–2, 5, and Challenge — Joseph K. Liu, Victor K. Wei and Duncan S. Wong, “Linkable Spontaneous Anonymous Group Signature for Ad Hoc Groups,” *Lecture Notes in Computer Science*, 2004, pp. 325–335. [doi:10.1007/978-3-540-27800-9_28](https://doi.org/10.1007/978-3-540-27800-9_28)
- Exhibits 1 and 5 — Ronald L. Rivest, Adi Shamir and Yael Tauman, “How to Leak a Secret,” *Lecture Notes in Computer Science*, 2001, pp. 552–565. [doi:10.1007/3-540-45682-1_32](https://doi.org/10.1007/3-540-45682-1_32)
- Exhibit 1 and Challenge — A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby and C. A. Wood, “Hashing to Elliptic Curves,” RFC 9380, 2023. [doi:10.17487/rfc9380](https://doi.org/10.17487/rfc9380)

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

## Related Demos
- [crypto-lab-blind-sign](https://systemslibrarian.github.io/crypto-lab-blind-sign/) — blind signatures and unlinkability, a neighboring privacy-preserving signature primitive.
- [crypto-lab-ed25519-forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/) — the Ed25519/EdDSA signatures and cofactor details the LSAG ring is built from.
- [crypto-lab-pairing-gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/) — BLS signature aggregation, another way to combine signers into one signature.
- [crypto-lab-frost-threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/) — FROST threshold Ed25519 signing, group-authorized signatures with a different trust model.
- [crypto-lab-bulletproofs](https://systemslibrarian.github.io/crypto-lab-bulletproofs/) — range proofs as used alongside ring signatures in Monero-style confidential transactions.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
