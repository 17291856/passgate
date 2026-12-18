// Read-only PassGate reader with no dependencies.
//
// It asks a Stellar RPC server for the contract's ledger entries with
// `getLedgerEntries` and decodes the XDR itself, so it never builds, signs or
// simulates a transaction and needs no keys. Runs in a browser and in Node 18+.
//
// Storage layout it reads (contracts/passgate/src/lib.rs):
//   instance storage  DataKey::NextId     -> u64 number of bounties posted
//   persistent        DataKey::Bounty(id) -> Bounty struct

export const STATUS = ["Open", "Paid", "Refunded"];

// ---------- base32 and strkey ----------

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const VERSION = { G: 6 << 3, C: 2 << 3 };

function crc16xmodem(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function base32Encode(bytes) {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const out = [];
  let bits = 0;
  let value = 0;
  for (const ch of str) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error(`not base32: ${ch}`);
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

export function encodeStrkey(kind, raw32) {
  const payload = new Uint8Array(33);
  payload[0] = VERSION[kind];
  payload.set(raw32, 1);
  const crc = crc16xmodem(payload);
  const full = new Uint8Array(35);
  full.set(payload);
  full[33] = crc & 0xff;
  full[34] = crc >> 8;
  return base32Encode(full);
}

export function decodeStrkey(kind, str) {
  const s = String(str).trim();
  if (s.length !== 56 || s[0] !== kind) throw new Error(`expected a ${kind}... address of 56 characters`);
  const full = base32Decode(s);
  if (full.length !== 35 || full[0] !== VERSION[kind]) throw new Error("wrong address type");
  const crc = crc16xmodem(full.subarray(0, 33));
  if (full[33] !== (crc & 0xff) || full[34] !== crc >> 8) throw new Error("address checksum does not match");
  return full.slice(1, 33);
}

// ---------- hex and base64 ----------

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromBase64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// ---------- XDR writer (only what a ledger key needs) ----------

class Writer {
  constructor() {
    this.parts = [];
  }
  u32(v) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v);
    this.parts.push(b);
  }
  u64(v) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(v));
    this.parts.push(b);
  }
  opaque(bytes) {
    this.parts.push(bytes);
  }
  string(s) {
    const bytes = new TextEncoder().encode(s);
    this.u32(bytes.length);
    this.parts.push(bytes);
    const pad = (4 - (bytes.length % 4)) % 4;
    if (pad) this.parts.push(new Uint8Array(pad));
  }
  bytes() {
    const len = this.parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(len);
    let off = 0;
    for (const p of this.parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }
}

// Key values used by the contract.
const KEY_INSTANCE = { type: "instance" };
const keyBounty = (id) => ({ type: "vec", items: [{ type: "symbol", v: "Bounty" }, { type: "u64", v: id }] });
const KEY_NEXT_ID = { type: "vec", items: [{ type: "symbol", v: "NextId" }] };

function writeScVal(w, val) {
  switch (val.type) {
    case "instance":
      w.u32(20); // SCV_LEDGER_KEY_CONTRACT_INSTANCE
      break;
    case "symbol":
      w.u32(15);
      w.string(val.v);
      break;
    case "u64":
      w.u32(5);
      w.u64(val.v);
      break;
    case "vec":
      w.u32(16);
      w.u32(1); // optional present
      w.u32(val.items.length);
      for (const item of val.items) writeScVal(w, item);
      break;
    default:
      throw new Error(`cannot encode ${val.type}`);
  }
}

// LedgerKey::ContractData { contract, key, durability }, as base64 XDR.
export function contractDataKey(contractId, keyVal, persistent) {
  const w = new Writer();
  w.u32(6); // CONTRACT_DATA
  w.u32(1); // SC_ADDRESS_TYPE_CONTRACT
  w.opaque(decodeStrkey("C", contractId));
  writeScVal(w, keyVal);
  w.u32(persistent ? 1 : 0);
  return toBase64(w.bytes());
}

// ---------- XDR reader ----------

class Reader {
  constructor(bytes) {
    this.b = bytes;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.off = 0;
  }
  need(n) {
    if (this.off + n > this.b.length) throw new Error("XDR ended early");
  }
  u32() {
    this.need(4);
    const v = this.dv.getUint32(this.off);
    this.off += 4;
    return v;
  }
  i32() {
    this.need(4);
    const v = this.dv.getInt32(this.off);
    this.off += 4;
    return v;
  }
  u64() {
    this.need(8);
    const v = this.dv.getBigUint64(this.off);
    this.off += 8;
    return v;
  }
  i64() {
    this.need(8);
    const v = this.dv.getBigInt64(this.off);
    this.off += 8;
    return v;
  }
  fixed(n) {
    this.need(n);
    const v = this.b.slice(this.off, this.off + n);
    this.off += n;
    return v;
  }
  varOpaque() {
    const n = this.u32();
    const v = this.fixed(n);
    this.off += (4 - (n % 4)) % 4;
    return v;
  }
  done() {
    if (this.off !== this.b.length) throw new Error("extra bytes after XDR value");
  }
}

function readAddress(r) {
  const t = r.u32();
  switch (t) {
    case 0: {
      const keyType = r.u32();
      if (keyType !== 0) throw new Error("unknown account key type");
      return encodeStrkey("G", r.fixed(32));
    }
    case 1:
      return encodeStrkey("C", r.fixed(32));
    case 2: {
      r.u64();
      return `muxed:${encodeStrkey("G", r.fixed(32))}`;
    }
    case 3: {
      r.u32();
      return `claimable-balance:${toHex(r.fixed(32))}`;
    }
    case 4:
      return `liquidity-pool:${toHex(r.fixed(32))}`;
    default:
      throw new Error(`unknown address type ${t}`);
  }
}

function readMapBody(r) {
  const n = r.u32();
  const entries = [];
  for (let i = 0; i < n; i++) entries.push([readScVal(r), readScVal(r)]);
  return entries;
}

// Decodes an SCVal into plain JS: Map with symbol keys -> object, vec -> array,
// bytes -> hex string, address -> G.../C... string, 64/128-bit -> BigInt,
// void -> null. Instance storage comes back as { wasmHash, storage: [[k, v]] }.
export function readScVal(r) {
  const t = r.u32();
  switch (t) {
    case 0:
      return r.u32() !== 0;
    case 1:
      return null;
    case 2: {
      const kind = r.u32();
      return { error: kind, code: r.u32() };
    }
    case 3:
      return r.u32();
    case 4:
      return r.i32();
    case 5:
    case 7:
    case 8:
      return r.u64();
    case 6:
      return r.i64();
    case 9: {
      const hi = r.u64();
      return (hi << 64n) | r.u64();
    }
    case 10: {
      const hi = r.i64();
      return (hi << 64n) | r.u64();
    }
    case 11:
    case 12:
      return `0x${toHex(r.fixed(32))}`;
    case 13:
      return toHex(r.varOpaque());
    case 14:
    case 15:
      return new TextDecoder().decode(r.varOpaque());
    case 16: {
      if (!r.u32()) return null;
      const n = r.u32();
      const out = [];
      for (let i = 0; i < n; i++) out.push(readScVal(r));
      return out;
    }
    case 17: {
      if (!r.u32()) return null;
      const entries = readMapBody(r);
      if (entries.every(([k]) => typeof k === "string")) return Object.fromEntries(entries);
      return entries;
    }
    case 18:
      return readAddress(r);
    case 19: {
      const exec = r.u32();
      const wasmHash = exec === 0 ? toHex(r.fixed(32)) : null;
      const storage = r.u32() ? readMapBody(r) : [];
      return { wasmHash, stellarAsset: exec === 1, storage };
    }
    case 20:
      return { ledgerKeyContractInstance: true };
    case 21:
      return { nonce: r.i64() };
    default:
      throw new Error(`unknown SCVal type ${t}`);
  }
}

// LedgerEntryData (base64) for a contract data entry -> { contract, key, durability, val }.
export function decodeContractData(b64) {
  const r = new Reader(fromBase64(b64));
  const type = r.u32();
  if (type !== 6) throw new Error(`not a contract data entry (type ${type})`);
  if (r.u32() !== 0) throw new Error("unknown extension");
  const contract = readAddress(r);
  const key = readScVal(r);
  const durability = r.u32() === 1 ? "persistent" : "temporary";
  const val = readScVal(r);
  r.done();
  return { contract, key, durability, val };
}

// ---------- RPC ----------

async function rpc(url, method, params) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC answered HTTP ${res.status}`);
  const body = await res.json();
  if (body.error) throw new Error(`RPC error: ${body.error.message || JSON.stringify(body.error)}`);
  return body.result;
}

const MAX_KEYS = 200; // getLedgerEntries limit per call

async function getEntries(url, keys) {
  const found = new Map();
  let latestLedger = 0;
  for (let i = 0; i < keys.length; i += MAX_KEYS) {
    const res = await rpc(url, "getLedgerEntries", { keys: keys.slice(i, i + MAX_KEYS) });
    latestLedger = Math.max(latestLedger, res.latestLedger || 0);
    for (const e of res.entries || []) found.set(e.key, e);
  }
  return { found, latestLedger };
}

function bountyFrom(id, raw, entry) {
  return {
    id,
    status: STATUS[raw.status] ?? `unknown (${raw.status})`,
    funder: raw.funder,
    token: raw.token,
    amount: raw.amount,
    specHash: raw.spec_hash,
    tbCommit: raw.tb_commit,
    attestors: raw.attestors,
    pqAttestors: raw.pq_attestors,
    threshold: raw.threshold,
    deadline: raw.deadline,
    solver: raw.solver,
    rtlHash: raw.rtl_hash,
    tbRevealed: raw.tb_revealed,
    liveUntilLedger: entry.liveUntilLedgerSeq ?? null,
  };
}

// Reads the contract's code hash, the bounty count and every bounty.
// Bounties whose entry the RPC does not return (archived or never written)
// come back as { id, missing: true }.
export async function readPassGate(rpcUrl, contractId, { limit = 1000 } = {}) {
  const instanceKey = contractDataKey(contractId, KEY_INSTANCE, true);
  const { found: inst, latestLedger } = await getEntries(rpcUrl, [instanceKey]);
  const instEntry = inst.get(instanceKey);
  if (!instEntry) throw new Error("no contract with this ID on this network (or its instance is archived)");
  const instance = decodeContractData(instEntry.xdr).val;
  const nextIdPair = instance.storage.find(([k]) => Array.isArray(k) && k.length === 1 && k[0] === "NextId");
  const count = nextIdPair ? Number(nextIdPair[1]) : 0;
  const shown = Math.min(count, limit);

  const keys = [];
  for (let id = 0; id < shown; id++) keys.push(contractDataKey(contractId, keyBounty(id), true));
  const { found } = await getEntries(rpcUrl, keys);
  const bounties = keys.map((k, id) => {
    const e = found.get(k);
    if (!e) return { id, missing: true };
    return bountyFrom(id, decodeContractData(e.xdr).val, e);
  });
  return {
    contractId,
    wasmHash: instance.wasmHash,
    count,
    shown,
    latestLedger,
    instanceLiveUntil: instEntry.liveUntilLedgerSeq ?? null,
    bounties,
  };
}

export const _internal = { KEY_NEXT_ID, keyBounty, Reader, crc16xmodem, base32Encode, base32Decode };
