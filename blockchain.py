"""
blockchain.py
A real, minimal blockchain implementation used to store votes.

Each vote is sealed inside a Block. Blocks are chained together using
SHA-256 hashes (each block's hash depends on the previous block's hash,
its own data, a timestamp, and a nonce found via proof-of-work).

If ANY historical vote is tampered with, that block's hash changes,
which breaks the chain link to every block after it — so tampering is
mathematically detectable. This is the core integrity guarantee used
by the admin dashboard's "Verify Chain Integrity" feature.
"""

import hashlib
import json
import time
from dataclasses import dataclass, field, asdict
from typing import List, Optional


DIFFICULTY = 4  # number of leading zeros required in a block hash (proof-of-work)


@dataclass
class Block:
    index: int
    timestamp: float
    data: dict
    previous_hash: str
    nonce: int = 0
    hash: str = ""

    def compute_hash(self) -> str:
        block_string = json.dumps(
            {
                "index": self.index,
                "timestamp": self.timestamp,
                "data": self.data,
                "previous_hash": self.previous_hash,
                "nonce": self.nonce,
            },
            sort_keys=True,
        ).encode()
        return hashlib.sha256(block_string).hexdigest()


class Blockchain:
    def __init__(self, storage_path: str = "chain.json"):
        self.storage_path = storage_path
        self.chain: List[Block] = []
        self._load_or_create_genesis()

    # ---------- persistence ----------
    def _load_or_create_genesis(self):
        import os

        if os.path.exists(self.storage_path):
            with open(self.storage_path, "r") as f:
                raw = json.load(f)
            self.chain = [Block(**b) for b in raw]
        else:
            genesis = Block(
                index=0,
                timestamp=time.time(),
                data={"type": "genesis", "message": "Genesis Block - Voting Chain Initialized"},
                previous_hash="0" * 64,
            )
            genesis.hash = self._mine(genesis)
            self.chain = [genesis]
            self._save()

    def _save(self):
        with open(self.storage_path, "w") as f:
            json.dump([asdict(b) for b in self.chain], f, indent=2)

    # ---------- core chain ops ----------
    def _mine(self, block: Block) -> str:
        """Proof-of-work: find a nonce such that the hash has DIFFICULTY leading zeros."""
        target = "0" * DIFFICULTY
        block.nonce = 0
        computed = block.compute_hash()
        while not computed.startswith(target):
            block.nonce += 1
            computed = block.compute_hash()
        return computed

    def latest_block(self) -> Block:
        return self.chain[-1]

    def add_block(self, data: dict) -> Block:
        prev = self.latest_block()
        new_block = Block(
            index=prev.index + 1,
            timestamp=time.time(),
            data=data,
            previous_hash=prev.hash,
        )
        new_block.hash = self._mine(new_block)
        self.chain.append(new_block)
        self._save()
        return new_block

    def is_chain_valid(self) -> tuple[bool, Optional[str]]:
        """Walks the entire chain and verifies hashes + links. Returns (valid, error_message)."""
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            prev = self.chain[i - 1]

            if current.hash != current.compute_hash():
                return False, f"Block {current.index} data has been tampered with (hash mismatch)."
            if current.previous_hash != prev.hash:
                return False, f"Block {current.index} is not correctly linked to block {prev.index}."
            if not current.hash.startswith("0" * DIFFICULTY):
                return False, f"Block {current.index} does not satisfy proof-of-work."
        return True, None

    # ---------- voting-specific helpers ----------
    def get_votes(self) -> List[dict]:
        return [b.data for b in self.chain if b.data.get("type") == "vote"]

    def has_voter_voted(self, voter_id: str) -> bool:
        return any(v.get("voter_id") == voter_id for v in self.get_votes())

    def tally(self) -> dict:
        counts: dict = {}
        for v in self.get_votes():
            party = v.get("party")
            counts[party] = counts.get(party, 0) + 1
        return counts

    def to_public_list(self) -> List[dict]:
        """Chain data safe to display in the admin ledger viewer."""
        return [
            {
                "index": b.index,
                "timestamp": b.timestamp,
                "data": b.data,
                "previous_hash": b.previous_hash,
                "hash": b.hash,
                "nonce": b.nonce,
            }
            for b in self.chain
        ]
