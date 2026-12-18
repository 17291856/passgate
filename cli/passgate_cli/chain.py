"""Thin wrapper over stellar-sdk's SorobanServer for the calls PassGate needs."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from stellar_sdk import Asset, Keypair, Network, SorobanServer, StrKey, TransactionBuilder, scval
from stellar_sdk import xdr as stellar_xdr
from stellar_sdk.exceptions import PrepareTransactionException
from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus


@dataclass(frozen=True)
class NetworkConfig:
    name: str
    rpc_url: str
    passphrase: str
    friendbot_url: str | None
    explorer_tx: str | None = None  # format string with {hash}
    explorer_contract: str | None = None  # format string with {id}


NETWORKS = {
    "local": NetworkConfig(
        "local",
        "http://localhost:8000/rpc",
        "Standalone Network ; February 2017",
        "http://localhost:8000/friendbot",
    ),
    "testnet": NetworkConfig(
        "testnet",
        "https://soroban-testnet.stellar.org",
        Network.TESTNET_NETWORK_PASSPHRASE,
        "https://friendbot.stellar.org",
        "https://stellar.expert/explorer/testnet/tx/{hash}",
        "https://stellar.expert/explorer/testnet/contract/{id}",
    ),
}


def network(name: str) -> NetworkConfig:
    cfg = NETWORKS[name]
    rpc = os.environ.get("PASSGATE_RPC_URL")
    if rpc:
        cfg = NetworkConfig(
            cfg.name,
            rpc,
            cfg.passphrase,
            cfg.friendbot_url,
            cfg.explorer_tx,
            cfg.explorer_contract,
        )
    return cfg


class ContractError(RuntimeError):
    """A contract call failed in simulation or on-chain."""


@dataclass
class TxResult:
    hash: str
    value: Any  # native Python value of the return ScVal
    raw: stellar_xdr.SCVal | None


class Chain:
    def __init__(self, cfg: NetworkConfig):
        self.cfg = cfg
        self.server = SorobanServer(cfg.rpc_url)

    # ---------- accounts ----------
    def fund(self, address: str) -> None:
        if not self.cfg.friendbot_url:
            raise RuntimeError(f"no friendbot on {self.cfg.name}")
        url = f"{self.cfg.friendbot_url}?addr={urllib.parse.quote(address)}"
        if not url.startswith(("http://localhost", "https://")):
            raise RuntimeError("unexpected friendbot URL")
        last: Exception | None = None
        for _ in range(5):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
                    resp.read()
                return
            except Exception as exc:  # friendbot is flaky right after startup
                last = exc
                time.sleep(3)
        raise RuntimeError(f"friendbot failed for {address}: {last}")

    # ---------- transactions ----------
    def _builder(self, source: str) -> TransactionBuilder:
        account = self.server.load_account(source)
        return TransactionBuilder(account, self.cfg.passphrase, base_fee=1000).set_timeout(120)

    def _submit(self, tx, signer: Keypair) -> TxResult:
        try:
            tx = self.server.prepare_transaction(tx)
        except PrepareTransactionException as exc:
            raise ContractError(_sim_error(exc)) from exc
        tx.sign(signer)
        sent = self.server.send_transaction(tx)
        if sent.status == SendTransactionStatus.ERROR:
            raise ContractError(f"send failed: {sent.error_result_xdr}")
        deadline = time.time() + 120
        while time.time() < deadline:
            res = self.server.get_transaction(sent.hash)
            if res.status == GetTransactionStatus.SUCCESS:
                raw = _return_value(res.result_meta_xdr)
                return TxResult(sent.hash, _native(raw), raw)
            if res.status == GetTransactionStatus.FAILED:
                raise ContractError(f"transaction {sent.hash} failed")
            time.sleep(1)
        raise ContractError(f"transaction {sent.hash} not confirmed in time")

    def invoke(
        self, signer: Keypair, contract_id: str, fn: str, args: list[stellar_xdr.SCVal]
    ) -> TxResult:
        tx = (
            self._builder(signer.public_key)
            .append_invoke_contract_function_op(contract_id, fn, args)
            .build()
        )
        return self._submit(tx, signer)

    def simulate(
        self, source: str, contract_id: str, fn: str, args: list[stellar_xdr.SCVal]
    ) -> Any:
        """Read-only call. `source` must be an existing account (no signature needed)."""
        tx = self._builder(source).append_invoke_contract_function_op(contract_id, fn, args).build()
        sim = self.server.simulate_transaction(tx)
        if sim.error:
            raise ContractError(explain(sim.error))
        raw = stellar_xdr.SCVal.from_xdr(sim.results[0].xdr)
        return _native(raw)

    def upload_wasm(self, signer: Keypair, wasm: bytes) -> str:
        tx = self._builder(signer.public_key).append_upload_contract_wasm_op(wasm).build()
        res = self._submit(tx, signer)
        return res.value.hex()

    def create_contract(self, signer: Keypair, wasm_hash_hex: str) -> TxResult:
        tx = (
            self._builder(signer.public_key)
            .append_create_contract_op(bytes.fromhex(wasm_hash_hex), signer.public_key)
            .build()
        )
        res = self._submit(tx, signer)
        res.value = scval.from_address(res.raw).address
        return res

    def native_token(self, signer: Keypair) -> str:
        """Contract id of the native XLM asset contract, deploying it if needed (local)."""
        cid = Asset.native().contract_id(self.cfg.passphrase)
        try:
            self.simulate(signer.public_key, cid, "decimals", [])
            return cid
        except ContractError:
            pass
        tx = (
            self._builder(signer.public_key)
            .append_create_stellar_asset_contract_from_asset_op(Asset.native())
            .build()
        )
        self._submit(tx, signer)
        return cid

    def balance(self, source: str, token: str, who: str) -> int:
        return int(self.simulate(source, token, "balance", [scval.to_address(who)]))

    def latest_ledger_time(self) -> int:
        """Close time (unix seconds) of the latest ledger."""
        seq = self.server.get_latest_ledger().sequence
        page = self.server.get_ledgers(start_ledger=seq, limit=1)
        return int(page.ledgers[0].ledger_close_time)

    # ---------- links ----------
    def tx_link(self, h: str) -> str:
        return self.cfg.explorer_tx.format(hash=h) if self.cfg.explorer_tx else h

    def contract_link(self, cid: str) -> str:
        return self.cfg.explorer_contract.format(id=cid) if self.cfg.explorer_contract else cid


CONTRACT_ERRORS = {
    1: "BountyNotFound",
    2: "NotOpen",
    3: "DeadlinePassed",
    4: "DeadlineNotReached",
    5: "InvalidAmount",
    6: "InvalidThreshold",
    7: "InvalidDeadline",
    8: "DuplicateAttestor",
    9: "AttestorIndexOutOfRange",
    10: "ThresholdNotMet",
    11: "TestbenchMismatch",
    12: "StillOpen",
    13: "AlreadyRevealed",
    14: "TooManyAttestors",
    15: "PqKeyCountMismatch",
    16: "MissingPqSignature",
    17: "InvalidVerdict",
    18: "InvalidSolver",
    19: "TokenTransferMismatch",
}


def explain(msg: str) -> str:
    """Turn the first line of a host error into something readable."""
    first = msg.splitlines()[0] if msg else "simulation failed"
    m = re.search(r"Error\(Contract, #(\d+)\)", first)
    if m:
        return f"{first.strip()} = {CONTRACT_ERRORS.get(int(m.group(1)), '?')}"
    if "Error(Crypto, InvalidInput)" in first:
        return f"{first.strip()} = signature does not verify"
    return first.strip()[:300]


def _sim_error(exc: PrepareTransactionException) -> str:
    sim = getattr(exc, "simulate_transaction_response", None)
    return explain(getattr(sim, "error", None) or str(exc))


def _return_value(meta_xdr: str | None) -> stellar_xdr.SCVal | None:
    if not meta_xdr:
        return None
    meta = stellar_xdr.TransactionMeta.from_xdr(meta_xdr)
    for attr in ("v4", "v3"):
        m = getattr(meta, attr, None)
        if m is not None and m.soroban_meta is not None:
            return m.soroban_meta.return_value
    return None


def _native(raw: stellar_xdr.SCVal | None) -> Any:
    if raw is None:
        return None
    return scval.to_native(raw)


def is_contract_id(s: str) -> bool:
    return StrKey.is_valid_contract(s)


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, default=str)
