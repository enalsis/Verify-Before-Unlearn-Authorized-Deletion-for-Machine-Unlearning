# Aegis-U V4.2 — TLC/Tamarin specification correction

## Errors observed from the user's November 23 solver logs

1. TLC ConfigFileException: `expecting ], but did not find it` at line 6 of `AegisUProtocol.cfg`.
2. Second TLC run: model-checker-generated metadir already exists (both invocations started within the same second).
3. Tamarin 1.12.0: malformed terms `Free i`, `Free j` in two uniqueness lemmas, and reported counterexamples while those wellformedness warnings were present.

## Fixes implemented

- TLA+ configuration records no longer embed problematic `[j0 |-> r0, j1 |-> r1]` literals. Finite scenario functions are defined within `AegisUProtocol.tla`, and `.cfg` files use `target <- TargetCfg` and similar operator substitutions; names `j0`, `j1`, etc. are represented as TLA+ strings in finite sets.
- TLC is now invoked with a distinct `-metadir` path for each verification check, avoiding same-second state-directory collisions.
- The Tamarin timepoint uniqueness lemmas now compare `#i = #j` (bound timepoints), not `i = j` (free message variables).
- Strict proof checking remains: no tool check passes without solver output confirming completion and successful lemmas. All five named Tamarin lemmas are still mandatory.

## Run on Ubuntu

Extract the archive (the root folder is `aegis_u_v4_2`), then from that folder run:

```bash
bash formal/run_strict.sh
cat results/formal_v4/verification_results.json
```

The runner looks for Java, `formal/tools/tla2tools.jar`, and `tamarin-prover` in PATH. If you already installed the TLC JAR into the older V4 folder, copy it into `formal/tools/tla2tools.jar` here. Or run `bash formal/install_tools_linux.sh` to download it. Your GPU training is unrelated and need not be rerun.

To collect failures:

```bash
tail -100 results/formal_v4/tlc_mixed.log
tail -100 results/formal_v4/tlc_invalid.log
tail -150 results/formal_v4/tamarin.log
```

## Verification honesty

The 34 Python tests have passed in the packaging environment. The TLC and Tamarin executables are not available here. This release is a correction based on observed parser warnings, **not a claim that the five symbolic lemmas or TLC invariants have been fully proved**. If a corrected lemma is falsified, its counterexample must be analyzed rather than weakened or ignored.

## Scope and assumptions

The TLC model abstracts signatures and provenance membership as boolean inputs. The Tamarin model assumes honest authorization/registration and a trusted linear outstanding-request token. The combined proof of the implementation, cryptographic trust assumptions, time-varying revocation, and persistent certificate consumption is not established simply by these tools returning `passed`.
