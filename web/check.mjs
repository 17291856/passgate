// node web/check.mjs <rpc-url> <contract-id>
// Prints what the web page reads, as JSON with the field names the Python CLI
// uses (`python -m passgate_cli show`), so scripts/web_check.py can compare them.
import { readPassGate } from "./passgate-reader.js";

const [rpcUrl, contractId] = process.argv.slice(2);
if (!rpcUrl || !contractId) {
  console.error("usage: node web/check.mjs <rpc-url> <contract-id>");
  process.exit(2);
}

const r = await readPassGate(rpcUrl, contractId);
const out = {
  wasm_hash: r.wasmHash,
  count: r.count,
  bounties: r.bounties.map((b) =>
    b.missing
      ? { id: b.id, missing: true }
      : {
          id: b.id,
          funder: b.funder,
          token: b.token,
          amount: b.amount.toString(),
          spec_hash: b.specHash,
          tb_commit: b.tbCommit,
          attestors: b.attestors,
          pq_attestors: b.pqAttestors,
          threshold: b.threshold,
          deadline: b.deadline.toString(),
          status: b.status,
          solver: b.solver,
          rtl_hash: b.rtlHash,
          tb_revealed: b.tbRevealed,
        },
  ),
};
console.log(JSON.stringify(out, null, 2));
