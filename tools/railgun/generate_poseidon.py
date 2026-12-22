"""
Deterministic BN254 Poseidon t=6 parameter derivation.

Algorithm references:
https://eprint.iacr.org/2019/458
https://spec.filecoin.io/algorithms/crypto/poseidon/

No external libraries or imported constant tables.
"""

import json
import sys

Q = 21888242871839275222246405745257275088548364400416034343698204186575808495617

T = 6
RF = 8
RP = 60
ROUNDS = RF + RP
HALF = RF // 2

def grain():
    seed = (
        f"{1:02b}"
        f"{0:04b}"
        f"{Q.bit_length():012b}"
        f"{T:012b}"
        f"{RF:010b}"
        f"{RP:010b}"
        + "1" * 30
    )

    state = int(seed, 2)
    mask = (1 << 80) - 1

    def step():
        nonlocal state

        bit = 0
        for position in (0, 13, 23, 38, 51, 62):
            bit ^= (state >> (79-position)) & 1

        state = ((state << 1) | bit) & mask

        return bit

    for _ in range(160):
        step()

    while True:
        choose = step()
        value = step()

        if choose:
            yield value

bits = grain()

def sample(reject=True):
    while True:
        value = 0

        for _ in range(Q.bit_length()):
            value = (value << 1) | next(bits)

        if not reject or value < Q:
            return value % Q

def identity(n):
    return [
        [int(i == j) for j in range(n)]
        for i in range(n)
    ]

def transpose(m):
    return [list(r) for r in zip(*m)]

def multiply(a, b):
    return [
        [
            sum(x*y for x, y in zip(row, col)) % Q
            for col in zip(*b)
        ]
        for row in a
    ]

def rowmul(v, m):
    return multiply([v], m)[0]

def inverse(m):
    n = len(m)

    aug = [
        row[:] + ident
        for row, ident in zip(m, identity(n))
    ]

    for col in range(n):
        pivot = next(
            i for i in range(col, n)
            if aug[i][col] % Q
        )

        aug[col], aug[pivot] = aug[pivot], aug[col]

        k = pow(aug[col][col], -1, Q)
        aug[col] = [v*k % Q for v in aug[col]]

        for i in range(n):
            if i == col:
                continue

            k = aug[i][col]

            aug[i] = [
                (a-k*b) % Q
                for a, b in zip(aug[i], aug[col])
            ]

    out = [row[n:] for row in aug]

    assert multiply(m, out) == identity(n)

    return out

def flatten(rows):
    return [n for row in rows for n in row]

# Unoptimized constants.
rc = [
    [sample() for _ in range(T)]
    for _ in range(ROUNDS)
]

x = [sample(False) for _ in range(T)]
y = [sample(False) for _ in range(T)]

assert len(set(x+y)) == 2*T

mds = [
    [pow((a+b) % Q, -1, Q) for b in y]
    for a in x
]

# Row-vector convention for optimized permutation.
m = transpose(mds)
mi = inverse(m)

# Move additive constants through inverse MDS layers.
compressed = rc[0][:]

for r in range(1, HALF):
    compressed.extend(rowmul(rc[r], mi))

acc = rc[HALF+RP][:]
partial = []

for r in reversed(range(HALF, HALF+RP)):
    shifted = rowmul(acc, mi)
    partial.append(shifted[0])

    shifted[0] = 0

    acc = [
        (a+b) % Q
        for a, b in zip(rc[r], shifted)
    ]

compressed.extend(rowmul(acc, mi))
compressed.extend(reversed(partial))

for r in range(HALF+RP+1, ROUNDS):
    compressed.extend(rowmul(rc[r], mi))

assert len(compressed) == RF*T+RP

# Factor the MDS sequence into a dense prefix
# and sparse partial-round matrices.
current = [r[:] for r in m]
sparse = []

for _ in range(RP):
    lower = [r[1:] for r in current[1:]]

    d = identity(T)
    s = identity(T)

    for i in range(1, T):
        for j in range(1, T):
            d[i][j] = current[i][j]

    column = [[r[0]] for r in current[1:]]
    transformed = multiply(inverse(lower), column)

    s[0] = current[0][:]

    for i in range(1, T):
        s[i][0] = transformed[i-1][0]

    assert multiply(d, s) == current

    sparse.append(s)
    current = multiply(m, d)

sparse.reverse()

packed_sparse = []

for s in sparse:
    packed_sparse.extend(r[0] for r in s)
    packed_sparse.extend(s[0][1:])

assert len(packed_sparse) == RP*(2*T-1)

json.dump({
    "reference": {
        "C": flatten(rc),
        "M": mds
    },
    "optimized": {
        "C": compressed,
        "M": m,
        "P": current,
        "S": packed_sparse
    }
}, sys.stdout, indent=2)

print()
