import { readPassGate } from "./passgate-reader.js";

// Filled in from deployments/testnet.json after the recorded testnet run.
const TESTNET_CONTRACT = "CDQPQXU2TWSNCUSSX2WSIZL3D4M3OM4CS7F2OV6TTQ7F4NAZTPIJ5XVW";
// SHA-256 of dist/passgate.wasm in this repo (`make wasm-check` rebuilds it).
const EXPECTED_WASM = "00585ab3a911bb6ea631839a332008b411102dfc50086a2637ec543248a0bcf0";
const SECONDS_PER_LEDGER = 5; // approximate, for the storage lifetime estimate

const NETWORKS = {
  testnet: {
    rpc: "https://soroban-testnet.stellar.org",
    contract: TESTNET_CONTRACT.startsWith("[[") ? "" : TESTNET_CONTRACT,
    explorer: "https://stellar.expert/explorer/testnet",
  },
  local: { rpc: "http://localhost:8000/rpc", contract: "", explorer: null },
  custom: { rpc: "", contract: "", explorer: null },
};

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
};

function say(text, isError = false) {
  $("message").textContent = text;
  $("message").className = isError ? "error" : "";
}

function formatAmount(units) {
  const s = units.toString().padStart(8, "0");
  const whole = s.slice(0, -7).replace(/^0+(?=\d)/, "");
  const frac = s.slice(-7).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

const isoDate = (secs) => new Date(Number(secs) * 1000).toISOString().replace("T", " ").replace(/\.\d+Z$/, "");
const short = (s, n = 8) => (s && s.length > 2 * n + 1 ? `${s.slice(0, n)}…${s.slice(-n)}` : s);

function lifetime(liveUntil, latest) {
  if (liveUntil == null || !latest) return "unknown";
  const ledgers = liveUntil - latest;
  const days = (ledgers * SECONDS_PER_LEDGER) / 86400;
  return `until ledger ${liveUntil} (about ${days >= 1 ? Math.round(days) + " days" : Math.round(days * 24) + " hours"} from now)`;
}

function accountLink(explorer, addr) {
  if (!addr) return el("span", { text: "none" });
  if (!explorer) return el("span", { class: "mono", text: addr });
  const kind = addr.startsWith("C") ? "contract" : "account";
  return el("a", { class: "mono", href: `${explorer}/${kind}/${addr}`, target: "_blank", rel: "noopener noreferrer", text: addr });
}

function detailRow(b, explorer, latest) {
  const dl = el("dl");
  const add = (term, value) => {
    dl.append(el("dt", { text: term }));
    dl.append(el("dd", {}, typeof value === "string" ? el("span", { class: "mono", text: value }) : value));
  };
  add("Funder", accountLink(explorer, b.funder));
  add("Token contract", accountLink(explorer, b.token));
  add("Amount (raw units)", b.amount.toString());
  add("Spec hash", b.specHash);
  add("Testbench commitment", b.tbCommit);
  add("Testbench revealed", b.tbRevealed ? "yes" : "no");
  add("Solver paid", accountLink(explorer, b.solver));
  add("RTL hash paid for", b.rtlHash ?? "none");
  const keys = el("div");
  b.attestors.forEach((k, i) => keys.append(el("div", { class: "mono", text: `${i}: ${k}` })));
  add("Attestor keys (ed25519)", keys);
  add(
    "Post-quantum keys (ML-DSA-44)",
    b.pqAttestors.length
      ? `${b.pqAttestors.length} keys of ${b.pqAttestors[0].length / 2} bytes; each signature must verify against both keys of an attestor`
      : "none (ed25519 only)",
  );
  add("Deadline (ledger time, UTC)", isoDate(b.deadline));
  add("Storage kept", lifetime(b.liveUntilLedger, latest));
  return el("tr", { class: "details" }, el("td", { colspan: "7" }, dl));
}

function render(result, explorer, openId = null) {
  $("s-contract").textContent = result.contractId;
  const link = $("s-contract-link");
  link.hidden = !explorer;
  if (explorer) link.href = `${explorer}/contract/${result.contractId}`;
  $("s-wasm").textContent = result.wasmHash ?? "not a wasm contract";
  const same = result.wasmHash === EXPECTED_WASM;
  $("s-wasm-check").textContent = same ? "same as dist/passgate.wasm" : "differs from dist/passgate.wasm";
  $("s-wasm-check").className = `badge ${same ? "ok" : "bad"}`;
  $("s-count").textContent = result.shown < result.count ? `${result.count} (showing the first ${result.shown})` : String(result.count);
  $("s-ledger").textContent = String(result.latestLedger);
  $("summary").hidden = false;

  const rows = $("rows");
  rows.replaceChildren();
  for (const b of result.bounties) {
    if (b.missing) {
      rows.append(el("tr", {}, el("td", { text: String(b.id) }), el("td", { colspan: "6", text: "not returned by the RPC (archived or not stored)" })));
      continue;
    }
    const hybrid = b.pqAttestors.length > 0;
    const row = el(
      "tr",
      { class: "bounty", tabindex: "0", "aria-expanded": "false" },
      el("td", { text: String(b.id) }),
      el("td", {}, el("span", { class: `badge status-${b.status}`, text: b.status })),
      el("td", { text: formatAmount(b.amount) }),
      el("td", { text: `${b.threshold} of ${b.attestors.length}` }),
      el("td", { text: hybrid ? "ed25519 + ML-DSA-44" : "ed25519" }),
      el("td", { text: isoDate(b.deadline) }),
      el("td", { text: b.tbRevealed ? "revealed" : "hidden" }),
    );
    let details = null;
    const toggle = () => {
      if (details) {
        details.remove();
        details = null;
        row.setAttribute("aria-expanded", "false");
      } else {
        details = detailRow(b, explorer, result.latestLedger);
        row.after(details);
        row.setAttribute("aria-expanded", "true");
      }
    };
    row.addEventListener("click", toggle);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggle();
      }
    });
    rows.append(row);
    if (openId === b.id) toggle();
  }
  $("list").hidden = result.bounties.length === 0;
  if (!result.wasmHash) say("This address is a Stellar asset contract, not a PassGate contract.");
  else say(result.count === 0 ? "This contract has no bounties yet." : "");
}

function applyNetwork(name, keepContract = false) {
  const n = NETWORKS[name];
  $("rpc").value = n.rpc;
  $("rpc").readOnly = name !== "custom";
  if (!keepContract) $("contract").value = n.contract;
  if (name === "testnet" && !n.contract && !keepContract) {
    say("The recorded testnet deployment is not filled in yet. Paste a contract ID to read it.");
  } else {
    say("");
  }
}

async function load(event) {
  event?.preventDefault();
  const name = $("network").value;
  const rpc = $("rpc").value.trim();
  const contract = $("contract").value.trim();
  const button = $("go");
  button.disabled = true;
  say("Reading…");
  try {
    const result = await readPassGate(rpc, contract);
    const open = params.get("bounty");
    render(result, NETWORKS[name].explorer, open === null ? null : Number(open));
  } catch (err) {
    $("summary").hidden = true;
    $("list").hidden = true;
    say(`Could not read: ${err.message}`, true);
  } finally {
    button.disabled = false;
  }
}

// ?network=testnet|local|custom&rpc=...&contract=... fills the form and reads at once;
// &bounty=N also opens that bounty's details.
const params = new URLSearchParams(location.search);
const startNet = NETWORKS[params.get("network")] ? params.get("network") : "testnet";
$("network").value = startNet;
applyNetwork(startNet);
if (params.get("rpc") && startNet === "custom") $("rpc").value = params.get("rpc");
if (params.get("contract")) $("contract").value = params.get("contract");
$("network").addEventListener("change", () => applyNetwork($("network").value));
$("source").addEventListener("submit", load);
if ($("contract").value) load();
