# TESLA Broadcast

## What It Is

Implements an RFC 4082-style one-way HMAC-SHA-256 key chain, distinct MAC keys, an Ed25519-signed anchor, receiver safety check, and delayed-key broadcast authentication. Simulated sender and receiver clocks make the timing assumption inspectable. In the **Challenge**, students write a spoofer themselves in Python and measure how often it works. Not production crypto — a teaching demo. All material is generated in memory; this static site has no account, backend or key storage.

## Exhibits

1. Forge a shared-key MAC as one of its receivers.
2. Build a signed chain and verify a later disclosed key after dropped intermediate packets.
3. Set the true receiver clock lag and its assumed upper bound; spoof a packet after key disclosure and watch the real checks in order.
4. Calculate radio airtime and run 10,000 random truncated-tag guesses.
5. Read the sourced Galileo OSNMA adaptation note, with no OSNMA parsing or conformance claim.
6. In the Challenge, write your own spoofer in Python and measure it against two receivers: one with a bound that is too small and one with a correct bound.

## Challenge: Spoof a Packet in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-tesla-broadcast/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level: write the spoofer that exhibit 3 runs for you.

| The program uses | What it does |
| --- | --- |
| `oracle.info()` | Returns the interval length, the disclosure delay d, the true lag and the small bound. |
| `oracle.listen(second)` | Moves a simulated clock forward to that second. Returns the packets and keys that the sender broadcast on the way. |
| `return message, tag` | Sends one packet for interval 2. It arrives at both receivers at the second that the program listened to last. |

Every game makes a new key chain, a new signing key, new messages, a new schedule and new clock values. The small bound is 1, 2 or 3 seconds below the true lag. A game is won only when all of these are true:

1. The receiver with the small bound accepts the packet.
2. The sender did not send this message in interval 2.
3. The receiver with the correct bound, which is the true lag, rejects the same packet.

The predictions follow from the safe-packet test in RFC 4082 §3.5. The key K₂ is public from second (2 + d) · Tᵢₙₜ. From then on, the receiver with the small bound still accepts for as many seconds as its bound is too small.

| Program | Predicted wins |
| --- | --- |
| The worked solution sends its packet at the second K₂ becomes public. | every game |
| The starter sends the sender's own packet again. | none |
| The solution, but one interval later. | none |
| A guessed 4-byte tag. | 1 in 2³² games |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. The first three rows are also tested in the browser. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about the simulated receivers in this lab, not about a real broadcast system.

The receivers run the same code as the receiver in exhibit 3, in `src/tesla/`. The rules of the game are in `src/challenge/clock-bound.ts`. Python runs in the browser with Pyodide. It is served from this site and is loaded only when you run a program for the first time.

**Python kit.** The panel links to `tesla-broadcast-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## When to Use It

Use this to study the exact mechanism and its failure boundary. Do not use the toy implementation, keys or protocols in a deployed security system.

## Live Demo

[Open TESLA Broadcast](https://systemslibrarian.github.io/crypto-lab-tesla-broadcast/) to drive the exhibits. The build uses Vite's `/crypto-lab-tesla-broadcast/` base for GitHub Pages.

## What Can Go Wrong

If the receiver assumes a lag smaller than its true lag, a packet forged after disclosure passes the safety test, key-chain verification and real MAC verification. The valid tag does not prove authorship to a third party after disclosure.

## Real-World Usage

Galileo OSNMA adapts TESLA, but this code does not implement its formats, authentication messages or receiver rules. Sender and receiver clocks and the network are simulated; signatures, MACs and hashes are real.

## How to Run Locally

```sh
npm ci
npm run dev
```

## Related Demos

[Time Trust](https://github.com/systemslibrarian/crypto-lab-time-trust) · [Pulse Chain](https://github.com/systemslibrarian/crypto-lab-pulse-chain) · [MAC Race](https://github.com/systemslibrarian/crypto-lab-mac-race) · [Signed Bytes](https://github.com/systemslibrarian/crypto-lab-signed-bytes)

## Build & Verify

```sh
npm test
npm run build
npx playwright install chromium
npm run test:a11y
npm run test:mutations
npm run test:challenge-mutations
```

18 unit tests, 10 of them for the Challenge, including RFC 4231 HMAC, NIST SHA-256 and RFC 8032 Ed25519 vectors, plus a grid of timing-bound attack outcomes and rejection ordering. The RFC defines protocol logic rather than publishing a TESLA KAT. The replayable mutation harness contains 4 concrete source patches. Each run first passes its named baseline test, requires a non-empty diff, a successful build and changed JavaScript bundle hash, then requires the owning test to fail and restores the original hash. The Playwright suite has 20 tests. It scans reachable desktop and mobile states for WCAG 2.1 A/AA issues, independently rederives displayed claims, and runs real Python in the Challenge panel. GitHub Actions runs unit tests, production build and browser gate before deploying; it also gates Dependabot pull requests, groups minor/patch npm updates and dispatches a deploy after an automated merge.

`npm test` also runs 10 tests for the Python kit, which has its own separate Python version of the sender and the receivers. `npm run test:challenge-mutations` makes 67 deliberate mistakes in the rules of the Challenge, one at a time. Each one changes the production build and makes a named test fail. The measured hashes are in `mutation-evidence-challenge.json`.

`python/fixtures/clock-bound.json` holds the keys, tags and decisions that the page and the kit must both reproduce. The keys and tags were made with the OpenSSL command line, and the decisions were worked out by hand. No value comes from this lab's code.

## Performance

All runs are local to the browser. Work figures shown in the page are either actual counted operations or explicitly labelled mathematical estimates/extrapolations. Workers keep long searches cancellable where used. No speed number is a claim about a production deployment.

## Sources

- [RFC 4082 §§2.2, 3.2–3.5](https://www.rfc-editor.org/rfc/rfc4082)
- [Boneh–Shoup v0.6 §14.7](https://toc.cryptobook.us/)
- [Galileo OSNMA Receiver Guidelines 1.3](https://www.euspa.europa.eu/sites/default/files/2024-03/Galileo_OSNMA_Receiver_Guidelines_v1.3.pdf)

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

- **TESLA protocol introduction.** A. Perrig, D. Song, R. Canetti, J. D. Tygar, B. Briscoe. Timed Efficient Stream Loss-Tolerant Authentication (TESLA): Multicast Source Authentication Transform Introduction. RFC 4082, 2005. [doi:10.17487/RFC4082](https://doi.org/10.17487/RFC4082). The published delayed-disclosure authentication protocol reference.
- **HMAC construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The keyed-hash authentication construction used by the chain.
- **Ed25519 signatures.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The signature-function reference for the signed anchor.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
