# ZKP Image Scanner (`vouch`)

`vouch` is a CLI that turns a container vulnerability scan into a **zero-knowledge attestation**.
A scanner proves "this image has at most *N* critical vulnerabilities, and the scan used a fresh
vulnerability database". It does this without revealing the actual vulnerability counts. A
verifier, such as a cluster admission check, can confirm the claim using only public data.

It is built in Go on [gnark](https://github.com/consensys/gnark). It uses Groth16 over BN254 and
EdDSA signatures on the BN254 twisted Edwards curve.

## Repository layout

```
.
├── README.md
└── cli/                  # the vouch CLI (Go module `zkp-trivy`)
    ├── main.go           # command parsing: init / prove / verify / set-dir, attestation format
    ├── circuit.go        # the ZK circuit (`Critical`) – the rules being proven
    ├── signer.go         # EdDSA key generation, digest splitting, report signing (MiMC hash)
    ├── verifier.go       # Groth16 setup / prove / verify, and (de)serialization of artifacts
    ├── main_test.go      # end-to-end test covering the success and failure cases
    ├── keys/             # locally generated keys & circuit artifacts (see "Artifacts")
    ├── attestation.json  # example output of `vouch prove`
    └── proof.bin         # leftover raw proof file (not used by current code)
```

## How it works

### Roles

| Role         | Holds                                     | Does                                          |
|--------------|-------------------------------------------|-----------------------------------------------|
| **Scanner**  | `priv.key`, `ccs.bin`, `pk.bin`           | Signs the scan result and generates the proof |
| **Verifier** | `pub.key`, `vk.bin`                       | Checks the proof against public inputs        |

### The flow

1. **Setup (`vouch init`)**
   - Generates an EdDSA key pair for the scanner (`priv.key` / `pub.key`).
   - Compiles the `Critical` circuit into an R1CS constraint system (`ccs.bin`).
   - Runs the Groth16 trusted setup to get a proving key (`pk.bin`) and a verifying key (`vk.bin`).

2. **Signing the report** (inside `vouch prove`)
   - The image digest (`sha256:…`, 32 bytes) is split into two 128-bit halves, `DigestHi` and
     `DigestLo`, so that each fits in a BN254 field element.
   - The scanner hashes `[DigestHi, DigestLo, FreshnessTS, critical, high, medium, low]` with
     MiMC and signs the hash with its EdDSA private key. This binds the vulnerability counts to
     this exact image and database timestamp.

3. **Proving** (inside `vouch prove`)
   - The scanner builds a witness and creates a Groth16 proof that the circuit is satisfied.
   - The result is written to an attestation JSON:
     ```json
     {
       "digest": "sha256:…",
       "freshness_ts": 499161,
       "max_critical": 0,
       "proof": "<base64 Groth16 proof>"
     }
     ```

4. **Verifying (`vouch verify`)**
   - Optionally checks that the attestation digest matches the expected `--digest`.
   - Checks that `freshness_ts` is not in the future and is no older than `--max-age` hours
     (default 336 h = 2 weeks). This check happens outside the circuit, against the verifier's clock.
   - Rebuilds the public inputs from the attestation and `pub.key`, then verifies the proof with `vk.bin`.

### What the circuit proves

The `Critical` circuit in [cli/circuit.go](cli/circuit.go) has these inputs:

| Input                    | Visibility | Meaning                                            |
|--------------------------|------------|----------------------------------------------------|
| `ImageDigestHi/Lo`       | public     | the image's SHA-256 digest, split in two           |
| `MaxCritical`            | public     | the threshold being claimed                        |
| `PublicKey`              | public     | the scanner's EdDSA public key                     |
| `FreshnessTS`            | public     | vuln-DB `UpdatedAt`, in **hours** since Unix epoch |
| `Vulnerabilities[4]`     | private    | `[critical, high, medium, low]` counts             |
| `Signature`              | private    | scanner's EdDSA signature over the report          |

It enforces three things:

1. Both digest halves fit in 128 bits (range check).
2. `Vulnerabilities[0] <= MaxCritical`.
3. `Signature` is a valid EdDSA signature by `PublicKey` over
   `MiMC(DigestHi, DigestLo, FreshnessTS, vulns…)`.

So a valid proof means that **the holder of the scanner key signed a report for this image and
this DB timestamp, and the critical count in it is at most `MaxCritical`**. The actual counts and
the signature are never revealed.

> Currently only the critical count is filled in. High, medium and low are always `0` - this will be added later on
> (see the `TODO` in `runProve`).

## Usage

Build:

```bash
cd cli
go build -o vouch .
```

### Key directory

Keys and circuit artifacts are read from and written to a default directory, chosen in this order:

1. `--dir` flag on the command
2. `VOUCH_DIR` environment variable
3. the path saved by `vouch set-dir` (stored in `~/.vouch/default_dir`)
4. `~/.vouch`

Any individual file can also be overridden with its own flag (e.g. `--priv-key`, `--vk`).

### Commands

```bash
# Optional: choose where keys live
./vouch set-dir ./keys
./vouch set-dir            # print current directory

# One-time setup: keys + circuit artifacts
./vouch init

# Scanner side: prove the image has <= 0 critical vulns
./vouch prove \
  --digest sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  --critical 0 \
  --max-critical 0 \
  --freshness $(( $(date +%s) / 3600 )) \
  --out attestation.json

# Verifier side
./vouch verify \
  --attestation attestation.json \
  --digest sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  --max-age 336
```

`prove` fails if `--critical` is greater than `--max-critical`, because no valid witness exists.

### Artifacts

| File       | Role                              | Secret? |
|------------|-----------------------------------|---------|
| `priv.key` | scanner EdDSA private key         | **yes** |
| `pub.key`  | scanner EdDSA public key          | no      |
| `ccs.bin`  | compiled constraint system        | no      |
| `pk.bin`   | Groth16 proving key               | no      |
| `vk.bin`   | Groth16 verifying key             | no      |

Changing `circuit.go` makes existing `ccs.bin` / `pk.bin` / `vk.bin` invalid. Re-run `vouch init`
after any circuit change.

## Testing

```bash
cd cli
go test ./...
```

`TestVouchEndToEnd` runs init, prove and verify in a temp directory. It covers a valid
attestation, a looser cluster policy, `critical > max-critical`, a too-strict policy, a wrong
digest and a stale database.

## Known limitations / notes

- **Trusted setup is local.** `groth16.Setup` runs on one machine, so whoever runs `init` could
  forge proofs. That is fine for development but not for production.
- **Freshness is self-reported.** The scanner signs `FreshnessTS`, so the attestation is only as
  trustworthy as the scanner key.
- **`--max-critical` on verify must equal the proven value.** `MaxCritical` is a public input, so
  verifying with a different value (even a looser one) fails the pairing check. Supporting
  "proved ≤ 0, cluster allows ≤ 3" would need a verifier-side comparison
  (`att.MaxCritical <= policy`) before verifying with `att.MaxCritical`.
