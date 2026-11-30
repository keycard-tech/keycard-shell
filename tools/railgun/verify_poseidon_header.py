"""Verify compiled Poseidon tables against generated parameters."""

import json
import pathlib
import re
import sys

header = pathlib.Path(sys.argv[1]).read_text()
params = json.load(sys.stdin)

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617

R = (1 << 256) % P

def flatten(rows):
    return [x for row in rows for x in row]

ref = params["reference"]
opt = params["optimized"]

expected = {
    "PREF_C": ref["C"],
    "PREF_M": [
        ref["M"][i][j]
        for j in range(6)
        for i in range(6)
    ],
    "POPT_C": opt["C"],
    "POPT_S": opt["S"],
    "POPT_M": flatten(opt["M"]),
    "POPT_P": flatten(opt["P"]),
}

total = 0

for name, values in expected.items():
    pattern = (
        r"static\s+const\s+uint32_t\s+"
        + name
        + r"\s*\[(\d+)\]\s*\[8\]\s*=\s*"
        + r"\{(.*?)\};"
    )

    matches = re.findall(pattern, header, re.S)

    assert len(matches) == 1, name

    count, contents = matches[0]

    limbs = [
        int(x, 16)
        for x in re.findall(
            r"0x([0-9a-fA-F]+)", contents
        )
    ]

    assert int(count) == len(values), name
    assert len(limbs) == len(values) * 8, name

    actual = [
        sum(
            limbs[i+j] << (32*j)
            for j in range(8)
        )
        for i in range(0, len(limbs), 8)
    ]

    assert actual == [
        x * R % P for x in values
    ], name

    total += len(values)

    print(f"{name}: PASS ({len(values)} values)")

assert total == 1284

print("COMPILED_POSEIDON_PARAMETERS: 1284/1284")
