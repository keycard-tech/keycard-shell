# RAILGUN reference signing research

Experimental Shell integration of the ZKNOX reference
card/host signing boundary. Not a production wallet
or transaction authorization implementation.

## Source provenance

The reference arithmetic originates from ZKNOX
keycard-sim, shell/bjj_shell.c, revision
7e0d650d4e6df74690a38bbdef9024296fbd05ae.

Copyright 2026 ZKNOX SAS. See the accompanying
LICENSE and NOTICE.

The imported arithmetic was adapted into reentrant
functions with caller-owned buffers. Point validation,
prime-order subgroup checks, signature verification
and Shell secure-channel integration were added.

Poseidon parameters: BN254, width 6, 8 full rounds
and 60 partial rounds. All 1,284 table entries were
independently derived using the published parameter
generation algorithm.

References:

- https://eprint.iacr.org/2019/458
- https://spec.filecoin.io/algorithms/crypto/poseidon/

The independently generated parameters match
circomlibjs 0.1.7, used as a compatibility oracle.
The independent generator does not import that
package or its constant tables.

Rendering these independently generated parameters
through the pinned ZKNOX header renderer reproduced
consts.h byte-for-byte.

Verify the compiled Poseidon tables from repository
root without third-party Python dependencies:

```sh
python3 tools/railgun/generate_poseidon.py |
  python3 tools/railgun/verify_poseidon_header.py \
    app/crypto/railgun_reference/consts.h
```

The upstream Apache-2.0 notices are retained.
Attribution and redistribution remain subject to
maintainer review.

## Security boundary

The reference protocol uses a host-derived spending
scalar provisioned onto the dedicated research card.

Shell computes the challenge and validates the
returned signature. No private spending scalar is
exported by the signing APDUs.

This is a different trust boundary from the earlier
on-card Poseidon implementation.

The dedicated test path uses an externally supplied
pinned research identity and spending public key.
No persistent whitelist modifications or production
CA substitutions are performed.

The research build never enters the normal wallet
menu. Only the fixed synthetic test message is signed.

## Maintainer hardware build

Use the repository's standard firmware toolchain and
authorized signing procedure.

The research test is disabled by default. Enable it
explicitly:

```sh
cmake --preset release \
  -DRAILGUN_RESEARCH_TEST=ON \
  -DRAILGUN_RESEARCH_BINDING_DIR=/path/to/public-binding \
  -DRAILGUN_RESEARCH_BUILD_ID=<commit-sha>

cmake --build --preset release --target shellos.elf
```

The research_binding.h file is supplied separately.
It contains public test information only and is not
included in this repository.

Normal wallet builds must leave
RAILGUN_RESEARCH_TEST=OFF.

## Physical benchmark

Authenticate once using Secure Channel V2 and sign
the fixed test message three times.

Every signature is verified before export. Duplicate
nonce commitments abort the benchmark and clear all
signature outputs.

The firmware displays one QR report per signature.

Schema version 3:

- build: explicit firmware build identifier
- rc: operation return code
- i: sample index, 1 through 3
- hz: FreeRTOS tick frequency
- stack: minimum remaining core stack bytes through
  the signing benchmark, measured before QR rendering
- auth: authentication timing array
- sign: signature timing array
- sig: packed 64-byte signature, hexadecimal;
  omitted on failure

Authentication array order:

1. Identity applet SELECT
2. Signer applet SELECT
3. Secure Channel V2 handshake
4. Card status retrieval
5. PIN verification
6. Total authentication

Signing array order:

1. B1 public-key retrieval
2. B2 nonce commitment
3. B3 signature response
4. Point decoding
5. Subgroup checks
6. Poseidon computation
7. Final signature verification
8. Signature packing
9. Total signing

Timing values are FreeRTOS ticks. Convert using
milliseconds = ticks * 1000 / hz.

APDU timing includes transport and secure-channel
overhead. Final verification includes its internal
validation operations. The individual timings do not
necessarily sum to the total.

Zero ticks indicate an operation below the observed
clock resolution, not zero computational cost.

## Validation status

- Physical JCOP4 reference protocol: 3/3 signatures.
- Native reference and optimized replay: 6/6.
- Native negative regression: 8/8.
- Timing-enabled replay: 6/6.
- Mocked benchmark activation: 16/16.
- Default and research ARM builds: passed.
- QR serialization: sanitizer-tested.
- Physical Shell execution: pending.

Replay wire coordinates were reconstructed from
verified Edwards points, not captured raw APDUs.

The physical Shell benchmark and independent QR
signature verification are still required.
