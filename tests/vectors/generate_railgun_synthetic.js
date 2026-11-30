#!/usr/bin/env node
/*
 * Generates tests/vectors/railgun_synthetic_replay.h.
 *
 * TEST-ONLY. Every secret below derives from a PUBLIC seed string, so the keys are
 * known to everyone and have no value outside host tests. They are not wallet,
 * device or production keys. This script reads no device, card or private material.
 *
 * Reference implementation: circomlibjs pinned to 0.1.7, used for Poseidon, BabyJubJub
 * arithmetic, point packing and an independent EdDSA-Poseidon verification.
 *
 *   npm install --no-save circomlibjs@0.1.7
 *   node tests/vectors/generate_railgun_synthetic.js > tests/vectors/railgun_synthetic_replay.h
 *   node tests/vectors/generate_railgun_synthetic.js --check tests/vectors/railgun_synthetic_replay.h
 *
 * Output is deterministic. --check regenerates in memory and compares bytes.
 */
"use strict";

const fs = require("fs");
const crypto = require("crypto");
const circomlib = require("circomlibjs");

const PINNED_CIRCOMLIBJS = "0.1.7";

const path = require("path");

/* Version of the circomlibjs package that Node resolves for this script, from its package.json. */
function resolvedCircomlibjsVersion() {
  let dir = path.dirname(require.resolve("circomlibjs"));
  for (;;) {
    const manifest = path.join(dir, "package.json");
    if (fs.existsSync(manifest)) {
      const pkg = JSON.parse(fs.readFileSync(manifest, "utf8"));
      if (pkg.name === "circomlibjs") return pkg.version;
    }
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

const resolvedVersion = resolvedCircomlibjsVersion();
if (resolvedVersion !== PINNED_CIRCOMLIBJS) {
  process.stderr.write(
    `refusing to run: resolved circomlibjs ${resolvedVersion || "(not found)"}, ` +
    `but this generator requires exactly ${PINNED_CIRCOMLIBJS}.\n` +
    `Install it with: npm install --no-save circomlibjs@${PINNED_CIRCOMLIBJS}\n`);
  process.exit(1);
}
const A_MONT = 168698n; // Montgomery coefficient of BabyJubJub

function modp(a, p) {
  const r = a % p;
  return r < 0n ? r + p : r;
}

function modinv(a, p) {
  let r0 = modp(a, p);
  let r1 = p;
  let s0 = 1n;
  let s1 = 0n;
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new Error("not invertible");
  return modp(s0, p);
}

function be32(v) {
  return Buffer.from(v.toString(16).padStart(64, "0"), "hex");
}

function le32(v) {
  return Buffer.from(be32(v)).reverse();
}

function hexList(buf) {
  return Array.from(buf, (b) => "0x" + b.toString(16).padStart(2, "0")).join(", ");
}

function seedScalar(label, L) {
  const digest = crypto.createHash("sha256")
    .update("shellos-synthetic-railgun-replay-v1|" + label)
    .digest("hex");
  const v = modp(BigInt("0x" + digest), L);
  if (v === 0n) throw new Error("zero scalar for " + label);
  return v;
}

async function main() {
  const babyJub = await circomlib.buildBabyjub();
  const poseidon = await circomlib.buildPoseidon();
  const eddsa = await circomlib.buildEddsa();
  const F = babyJub.F;
  const P = F.p;
  const L = babyJub.subOrder;
  const B8 = babyJub.Base8;
  const toInt = (e) => F.toObject(e);
  const A3 = modp(A_MONT * modinv(3n, P), P);

  // Edwards affine (x, y) -> wire 0x04 || X || Y, with u = (1+y)/(1-y), v = u/x,
  // X = u + A/3, Y = v. This is the inverse of the firmware's w2e().
  function toWire(x, y) {
    const u = modp((1n + y) * modinv(modp(1n - y, P), P), P);
    const v = modp(u * modinv(x, P), P);
    return Buffer.concat([Buffer.from([0x04]), be32(modp(u + A3, P)), be32(v)]);
  }

  function pubOf(secret) {
    const pt = babyJub.mulPointEscalar(B8, secret);
    return [toInt(pt[0]), toInt(pt[1])];
  }

  // Signing with an explicit nonce r: R = r*B8, c = Poseidon(Rx, Ry, Ax, Ay, M) mod L, s = r + c*a mod L.
  function sign(secret, nonce, pub, message) {
    const R = babyJub.mulPointEscalar(B8, nonce);
    const Rx = toInt(R[0]);
    const Ry = toInt(R[1]);
    const challenge = modp(toInt(poseidon([Rx, Ry, pub[0], pub[1], message])), L);
    // circomlib / firmware convention: verify checks S*B8 = R + 8*c*A, so S = r + 8*c*a mod L.
    const s = modp(nonce + 8n * challenge * secret, L);
    return { R: [Rx, Ry], challenge, s };
  }

  function packSignature(R, s) {
    const r8 = Buffer.from(babyJub.packPoint([F.e(R[0]), F.e(R[1])]));
    return Buffer.concat([r8, le32(s)]);
  }

  // Independent circomlibjs verification of the same tuple.
  function circomVerify(message, R, s, pub) {
    return eddsa.verifyPoseidon(
      F.e(message),
      { R8: [F.e(R[0]), F.e(R[1])], S: s },
      [F.e(pub[0]), F.e(pub[1])],
    );
  }

  // A decodable point that is not the identity and lies outside the prime-order subgroup.
  function torsionPoint() {
    for (let yv = 2n; yv < 100000n; yv++) {
      const pt = babyJub.unpackPoint(Buffer.from(be32(yv)).reverse());
      if (!pt) continue;
      const T = babyJub.mulPointEscalar(pt, L);
      const tx = toInt(T[0]);
      const ty = toInt(T[1]);
      const identity = tx === 0n && ty === 1n;
      if (!identity && tx !== 0n && ty !== 0n) return [tx, ty];
    }
    throw new Error("no torsion point found");
  }

  const keyA = seedScalar("key-A", L);
  const keyB = seedScalar("key-B", L);
  const pubA = pubOf(keyA);
  const pubB = pubOf(keyB);

  const specs = [
    { label: "fixture-0 zero-message key-A", key: keyA, pub: pubA, msg: 0n, keyName: "A" },
    { label: "fixture-1 small-message key-A", key: keyA, pub: pubA, msg: 1n, keyName: "A" },
    { label: "fixture-2 small-message key-B", key: keyB, pub: pubB, msg: 2n, keyName: "B" },
  ];

  const fixtures = specs.map((spec) => {
    const nonce = seedScalar("nonce|" + spec.label, L);
    const sg = sign(spec.key, nonce, spec.pub, spec.msg);
    if (!circomVerify(spec.msg, sg.R, sg.s, spec.pub)) {
      throw new Error("circomlibjs rejected generated signature: " + spec.label);
    }
    return {
      keyName: spec.keyName,
      a: toWire(spec.pub[0], spec.pub[1]),
      r: toWire(sg.R[0], sg.R[1]),
      message: be32(spec.msg),
      challenge: be32(sg.challenge),
      scalar: be32(sg.s),
      signature: packSignature(sg.R, sg.s),
      nonce,
      sg,
      secret: spec.key,
    };
  });

  const f0 = fixtures[0];
  const altered = be32(modp(f0.sg.s + 1n, L));
  const noncanonical = be32(f0.sg.s + L);
  const otherChallenge = modp(f0.sg.challenge + 1n, L);
  const otherChallengeS = be32(modp(f0.nonce + 8n * otherChallenge * f0.secret, L));

  const torsion = torsionPoint();
  const torsionWire = toWire(torsion[0], torsion[1]);

  const lines = [];
  lines.push("/*");
  lines.push(" * SYNTHETIC TEST VECTORS. Generated by tests/vectors/generate_railgun_synthetic.js.");
  lines.push(" * Do not edit by hand. Regenerate with --check to confirm this file is current.");
  lines.push(" * Reference: circomlibjs " + PINNED_CIRCOMLIBJS + " (Poseidon, BabyJubJub, EdDSA-Poseidon verify).");
  lines.push(" * Keys derive from public seed strings. Test-only: not wallet, device or production material.");
  lines.push(" */");
  lines.push("#pragma once");
  lines.push("#include <stdint.h>");
  lines.push("");
  lines.push("typedef struct {");
  lines.push("  uint8_t a[65];");
  lines.push("  uint8_t r[65];");
  lines.push("  uint8_t message[32];");
  lines.push("  uint8_t challenge[32];");
  lines.push("  uint8_t scalar[32];");
  lines.push("  uint8_t signature[64];");
  lines.push("} rg_fixture_t;");
  lines.push("");
  lines.push("static const rg_fixture_t rg_fixtures[] = {");
  for (const f of fixtures) {
    lines.push("  {");
    lines.push("    /* synthetic key " + f.keyName + " */");
    lines.push("    .a = {" + hexList(f.a) + "},");
    lines.push("    .r = {" + hexList(f.r) + "},");
    lines.push("    .message = {" + hexList(f.message) + "},");
    lines.push("    .challenge = {" + hexList(f.challenge) + "},");
    lines.push("    .scalar = {" + hexList(f.scalar) + "},");
    lines.push("    .signature = {" + hexList(f.signature) + "},");
    lines.push("  },");
  }
  lines.push("};");
  lines.push("");
  lines.push("/* Small-order point that decodes but fails the prime-order subgroup check. */");
  lines.push("static const uint8_t rg_torsion_r[65] = {" + hexList(torsionWire) + "};");
  lines.push("");
  lines.push("/* Fixture 0 scalar plus one: canonical, wrong response. */");
  lines.push("static const uint8_t rg_altered_s[32] = {" + hexList(altered) + "};");
  lines.push("");
  lines.push("/* Fixture 0 scalar plus L: same residue, not canonical. */");
  lines.push("static const uint8_t rg_noncanonical_s[32] = {" + hexList(noncanonical) + "};");
  lines.push("");
  lines.push("/* Scalar valid for challenge c+1, presented against fixture 0 challenge c. */");
  lines.push("static const uint8_t rg_other_challenge_s[32] = {" + hexList(otherChallengeS) + "};");
  lines.push("");

  const text = lines.join("\n");

  const args = process.argv.slice(2);
  if (args[0] === "--check") {
    const committed = fs.readFileSync(args[1], "utf8");
    if (committed !== text) {
      process.stderr.write("MISMATCH: committed vector file differs from regeneration\n");
      process.exit(1);
    }
    process.stdout.write("OK: committed vector file matches regeneration\n");
    return;
  }
  process.stdout.write(text);
}

main().catch((e) => {
  process.stderr.write(String(e && e.stack ? e.stack : e) + "\n");
  process.exit(2);
});
