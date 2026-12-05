import hashlib
import sys
import time
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from ECC.main import ACTIVE_CURVE, PrivateKey, PublicKey, generate_keypair, sign, verify

GENESIS_PREVIOUS_HASH = "0" * 64
MINING_REWARD = 50


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def format_address(public_key: PublicKey) -> str:
    return f"{public_key.point.x:x}:{public_key.point.y:x}"


class Transaction:
    def __init__(self, sender: PublicKey, receiver: PublicKey, amount: int):
        self.sender = sender
        self.receiver = receiver
        self.amount = amount
        self.timestamp = time.time_ns()
        self.signature: tuple[int, int] | None = None

    def calculate_hash(self) -> str:
        sender = format_address(self.sender)
        receiver = format_address(self.receiver)
        return sha256_hex(f"{sender}|{receiver}|{self.amount}|{self.timestamp}")

    def add_signature(self, private_key: PrivateKey):
        self.signature = sign(int(self.calculate_hash(), 16), private_key)

    def is_valid(self) -> bool:
        if self.amount <= 0 or self.signature is None:
            return False
        return verify(self.signature, int(self.calculate_hash(), 16), self.sender)

    def __str__(self):
        sender = format_address(self.sender)[:16]
        receiver = format_address(self.receiver)[:16]
        return f"{sender} -> {receiver}: {self.amount}"


class CoinbaseTransaction:
    def __init__(self, receiver: PublicKey, amount: int):
        self.receiver = receiver
        self.amount = amount
        self.timestamp = time.time_ns()

    def calculate_hash(self) -> str:
        receiver = format_address(self.receiver)
        return sha256_hex(f"coinbase|{receiver}|{self.amount}|{self.timestamp}")

    def __str__(self):
        receiver = format_address(self.receiver)[:16]
        return f"jutalom -> {receiver}: {self.amount}"


class Block:
    def __init__(
        self,
        previous_hash: str,
        coinbase: CoinbaseTransaction,
        transactions: list[Transaction],
    ):
        self.timestamp = time.time_ns()
        self.previous_hash = previous_hash
        self.coinbase = coinbase
        self.transactions = transactions
        self.transactions_hash = self.calculate_transactions_hash()
        self.nonce = 0
        self.hash = self.calculate_hash()

    def fetch_transaction_hashes(self) -> list[str]:
        hashes = [self.coinbase.calculate_hash()]
        hashes += [transaction.calculate_hash() for transaction in self.transactions]
        return hashes

    def calculate_transactions_hash(self) -> str:
        return sha256_hex("".join(self.fetch_transaction_hashes()))

    def calculate_hash(self) -> str:
        fields = [
            self.timestamp,
            self.previous_hash,
            self.transactions_hash,
            self.nonce,
        ]
        return sha256_hex("|".join(str(field) for field in fields))

    def mine(self, difficulty: int):
        while not self.hash.startswith("0" * difficulty):
            self.nonce += 1
            self.hash = self.calculate_hash()

    def is_valid(self, previous_hash: str, difficulty: int) -> bool:
        return (
            self.previous_hash == previous_hash
            and self.hash == self.calculate_hash()
            and self.hash.startswith("0" * difficulty)
            and self.transactions_hash == self.calculate_transactions_hash()
            and self.coinbase.amount == MINING_REWARD
            and all(transaction.is_valid() for transaction in self.transactions)
        )

    def __str__(self):
        lines = [
            f"  Előző hash:  {self.previous_hash}",
            f"  Tranzakciók: {self.transactions_hash}",
            f"  Nonce:       {self.nonce}",
            f"  Hash:        {self.hash}",
        ]
        lines.append(f"    {self.coinbase}")
        lines += [f"    {transaction}" for transaction in self.transactions]
        return "\n".join(lines)


class Blockchain:
    def __init__(self, difficulty: int):
        self.difficulty = difficulty
        self.chain: list[Block] = []
        self.pending_transactions: list[Transaction] = []

    def fetch_last_hash(self) -> str:
        if not self.chain:
            return GENESIS_PREVIOUS_HASH
        return self.chain[-1].hash

    def add_transaction(self, transaction: Transaction) -> bool:
        if not transaction.is_valid():
            return False
        self.pending_transactions.append(transaction)
        return True

    def mine_pending_transactions(self, miner_public_key: PublicKey) -> Block:
        coinbase = CoinbaseTransaction(miner_public_key, MINING_REWARD)
        transactions = list(self.pending_transactions)
        block = Block(self.fetch_last_hash(), coinbase, transactions)
        block.mine(self.difficulty)
        return block

    def add_block(self, block: Block) -> bool:
        if not block.is_valid(self.fetch_last_hash(), self.difficulty):
            return False

        self.chain.append(block)
        self.pending_transactions = [
            transaction
            for transaction in self.pending_transactions
            if transaction not in block.transactions
        ]
        return True

    def is_chain_valid(self) -> bool:
        previous_hash = GENESIS_PREVIOUS_HASH
        for block in self.chain:
            if not block.is_valid(previous_hash, self.difficulty):
                return False
            previous_hash = block.hash
        return True

    def __str__(self):
        blocks = [f"Blokk {i}:\n{block}" for i, block in enumerate(self.chain)]
        return "\n".join(blocks)


def broadcast_block(block: Block, nodes: list[Blockchain]) -> list[bool]:
    return [node.add_block(block) for node in nodes]


def create_signed_transaction(
    sender_private_key: PrivateKey,
    sender_public_key: PublicKey,
    receiver_public_key: PublicKey,
    amount: int,
) -> Transaction:
    transaction = Transaction(sender_public_key, receiver_public_key, amount)
    transaction.add_signature(sender_private_key)
    return transaction


def main():
    difficulty = int(input("Nehézség (vezető nullák száma, 1-6): "))
    while difficulty < 1 or difficulty > 6:
        print("A nehézségnek 1 és 6 között kell lennie.")
        difficulty = int(input("Nehézség: "))

    nodes = [Blockchain(difficulty) for _ in range(3)]
    miner_node = nodes[0]
    alice_public_key, alice_private_key = generate_keypair(ACTIVE_CURVE)
    bob_public_key, bob_private_key = generate_keypair(ACTIVE_CURVE)
    miner_public_key, _ = generate_keypair(ACTIVE_CURVE)
    print("Alice címe:   ", format_address(alice_public_key))
    print("Bob címe:     ", format_address(bob_public_key))
    print("Bányász címe: ", format_address(miner_public_key))

    print("\nTranzakció Alice -> Bob:")
    amount = int(input("Összeg: "))
    while amount < 1:
        print("Az összegnek legalább 1-nek kell lennie.")
        amount = int(input("Összeg: "))

    payment = create_signed_transaction(
        alice_private_key, alice_public_key, bob_public_key, amount
    )
    print("Tranzakció érvényes:", payment.is_valid())
    print("Elfogadva:", miner_node.add_transaction(payment))

    forged = create_signed_transaction(
        bob_private_key, alice_public_key, bob_public_key, 1
    )
    print("Bob Alice nevében ír alá, elfogadva:", miner_node.add_transaction(forged))

    print("\nBányászás és közzététel:")
    block = miner_node.mine_pending_transactions(miner_public_key)
    print("Blokk hash:", block.hash, "nonce:", block.nonce)
    print("Csomópontok elfogadták:", broadcast_block(block, nodes))

    print("\nTranzakció Bob -> Alice, bányászás:")
    refund = create_signed_transaction(
        bob_private_key, bob_public_key, alice_public_key, 1
    )
    print("Elfogadva:", miner_node.add_transaction(refund))
    block = miner_node.mine_pending_transactions(miner_public_key)
    print("Blokk hash:", block.hash, "nonce:", block.nonce)
    print("Csomópontok elfogadták:", broadcast_block(block, nodes))

    print("\nTúl nagy jutalmú blokk közzététele:")
    greedy_coinbase = CoinbaseTransaction(miner_public_key, MINING_REWARD * 10)
    greedy_block = Block(miner_node.fetch_last_hash(), greedy_coinbase, [])
    greedy_block.mine(difficulty)
    print("Csomópontok elfogadták:", broadcast_block(greedy_block, nodes))

    print("\nLánc:")
    print(miner_node)

    print("\nLánc érvényes:", miner_node.is_chain_valid())
    payment.amount += 100
    print("Az összeg átírása után a lánc érvényes:", miner_node.is_chain_valid())


if __name__ == "__main__":
    main()
