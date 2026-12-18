// node --test web/test
// Offline tests of the page's reader. The fixture holds real getLedgerEntries
// answers recorded from the local chain; the expected values below were read
// from the same chain through the Python CLI (`python -m passgate_cli show`),
// which uses stellar-sdk, not this decoder.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { contractDataKey, decodeContractData, decodeStrkey, encodeStrkey, _internal } from "../passgate-reader.js";

const fx = JSON.parse(readFileSync(new URL("./local-entries.json", import.meta.url)));
const C = fx.contract_id;
const sha16 = (hex) => createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex").slice(0, 16);

test("strkey round trip and checksum", () => {
  for (const [kind, s] of [
    ["C", C],
    ["G", "GB7OZMOEJJKJRL3G2NVN2ASWFZXPLAYPSYROXOWT3VDDLQWNEDSUDMVM"],
  ]) {
    assert.equal(encodeStrkey(kind, decodeStrkey(kind, s)), s);
  }
  const bad = C.slice(0, 55) + (C[55] === "A" ? "B" : "A");
  assert.throws(() => decodeStrkey("C", bad));
  assert.throws(() => decodeStrkey("C", "GB7OZMOEJJKJRL3G2NVN2ASWFZXPLAYPSYROXOWT3VDDLQWNEDSUDMVM"));
});

test("ledger keys are the ones the RPC answered for", () => {
  assert.equal(contractDataKey(C, { type: "instance" }, true), fx.entries.instance.key);
  assert.equal(contractDataKey(C, _internal.keyBounty(2), true), fx.entries.bounty2.key);
  assert.equal(contractDataKey(C, _internal.keyBounty(3), true), fx.entries.bounty3.key);
});

test("instance: code hash and bounty count", () => {
  const d = decodeContractData(fx.entries.instance.xdr);
  assert.equal(d.contract, C);
  assert.equal(d.durability, "persistent");
  assert.equal(d.val.wasmHash, "00585ab3a911bb6ea631839a332008b411102dfc50086a2637ec543248a0bcf0");
  const next = d.val.storage.find(([k]) => Array.isArray(k) && k[0] === "NextId");
  assert.equal(next[1], 4n);
});

test("hybrid paid bounty #2 decodes like the CLI reads it", () => {
  const b = decodeContractData(fx.entries.bounty2.xdr).val;
  assert.deepEqual(decodeContractData(fx.entries.bounty2.xdr).key, ["Bounty", 2n]);
  assert.equal(b.status, 1); // Paid
  assert.equal(b.amount, 500000000n);
  assert.equal(b.threshold, 2);
  assert.equal(b.deadline, 1797963294n);
  assert.equal(b.tb_revealed, true);
  assert.equal(b.solver, "GDC2V2LMUSWUNCRPAWH5U3XD3NTKNKAXYHOATISBEXZYTWAP7J7FGTMC");
  assert.equal(b.rtl_hash, "b80039501cb0bcf73bb89467439a2dff1890dafc023122ddc6e7916530771423");
  assert.equal(b.attestors.length, 3);
  assert.deepEqual(b.pq_attestors.map(sha16), ["a68b5e57277189e3", "b5316dd2b117087d", "7ef17733cb248b33"]);
  assert.ok(b.pq_attestors.every((k) => k.length === 1312 * 2));
});

test("refunded bounty #3 has no solver and no RTL hash", () => {
  const b = decodeContractData(fx.entries.bounty3.xdr).val;
  assert.equal(b.status, 2); // Refunded
  assert.equal(b.amount, 50000000n);
  assert.equal(b.solver, null);
  assert.equal(b.rtl_hash, null);
  assert.equal(b.tb_revealed, false);
  assert.deepEqual(b.pq_attestors, []);
  assert.equal(b.funder, "GBWO74WY7FC4ZO3D7SC3HRXYLTXZ3K4KZF7JFNHVSFIMQ63CV3OVY6LF");
  assert.equal(b.token, "CDMLFMKMMD7MWZP3FKUBZPVHTUEDLSX4BYGYKH4GCESXYHS3IHQ4EIG4");
});

test("truncated XDR is refused, not half-read", () => {
  const xdr = fx.entries.bounty3.xdr;
  const cut = Buffer.from(Buffer.from(xdr, "base64").subarray(0, 100)).toString("base64");
  assert.throws(() => decodeContractData(cut));
});
