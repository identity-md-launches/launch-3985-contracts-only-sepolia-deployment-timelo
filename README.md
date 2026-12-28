# TimeLockMerkleDropH13 (TLMD13)

Hour 13 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
"Hour 13 — Non-Latin Collations: Hangul, Tibetan, Burmese Above ASCII".

One standalone contract, `src/TimeLockMerkleDropH13.sol`, for a contracts-only launch on Sepolia
(chain id 11155111). It is a non-token, time-locked Merkle claim vault: during one fixed 24-hour
window, whoever presents a leaf of the fixed Merkle root with its proof records a claim under an
index. A claim transfers nothing. It sets a bit, stores the claimant, the leaf and the time, and
emits an event.

There is no token, no fee, no pause, no proxy, no upgrade path and no setter. The only privileged
action is the owner's sweep of native ETH after the drop has expired.

## Deployment parameters

The constructor takes **no arguments**, is not payable, reads nothing from the chain and calls no
other contract, so it cannot revert on `block.timestamp` or on an empty chain. Everything is a
compile-time constant in the bytecode:

| Constant      | Value                                                                | Meaning                                         |
| ------------- | -------------------------------------------------------------------- | ----------------------------------------------- |
| `DROP_HOUR`   | `13` (`uint8`)                                                       | Hour of the series                              |
| `UNLOCK_AT`   | `1798696800`                                                         | 2026-12-31T06:00:00Z, first second claims work  |
| `EXPIRES_AT`  | `1798783200`                                                         | 2027-01-01T06:00:00Z, first second they do not  |
| window        | `EXPIRES_AT - UNLOCK_AT = 86400`                                     | exactly 24 hours                                |
| `MERKLE_ROOT` | `0x5c1348f608ad4e65975bf3470277207c7f2d3b34fb323c57e49546129732a259` | Root the proofs are verified against            |
| `OWNER`       | `0x293a101C65A367263141E0F354f1c6fCD190CEf3`                         | The launch owner; sole caller of the sweep      |
| `symbol()`    | `"TLMD13"`                                                           | Identifier only                                 |

Launch facts for the manifest step (this repository contains no `launch.json`; that step writes it):

- one contract, Solidity name `TimeLockMerkleDropH13` (21 characters);
- `constructorArgs`: empty;
- no library is linked (every library function used is internal), runtime size 2 536 bytes;
- deployment sends no ETH.

The owner is written into the bytecode because the brief asks for zero constructor arguments. It is
the owner this launch names. It is not `msg.sender` (the factory) and not `tx.origin`, and it
cannot be transferred or renounced: there is no function for either.

## Interface

| Function                                                  | Who      | Behaviour |
| --------------------------------------------------------- | -------- | --------- |
| `claim(uint256 index, bytes32 leaf, bytes32[] proof)`     | anyone   | Records a claim; see the rules below |
| `sweepAfterExpiry(address payable to)`                    | `OWNER`  | Sends the whole ETH balance to `to` once `block.timestamp >= EXPIRES_AT` |
| `receive()`                                               | anyone   | Accepts optional ETH, emits `EthReceived` |
| `isWindowOpen()`                                          | view     | `block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT` |
| `isClaimed(uint256 index)`                                | view     | Bit of the packed bitmap |
| `claimRecord(uint256 index)`                              | view     | `(address claimant, bytes32 leaf, uint64 claimedAt)`, all zero if unclaimed |
| `verifyLeaf(bytes32 leaf, bytes32[] proof)`               | pure     | `MerkleProof.verify(proof, MERKLE_ROOT, leaf)`, nothing more (see the note under `claim`) |
| `symbol()` / `totalSupply()`                              | pure     | `"TLMD13"` / `0` |
| `owner()` / `OWNER()`                                     | pure     | The owner address |
| `DROP_HOUR()`, `UNLOCK_AT()`, `EXPIRES_AT()`, `MERKLE_ROOT()` | pure | The constants |

### `claim`

Checks run in this order, and the first that fails decides the error:

1. `block.timestamp < UNLOCK_AT` reverts `NotYetUnlocked()`;
2. `block.timestamp >= EXPIRES_AT` reverts `DropExpired()`;
3. `index` already claimed reverts `AlreadyClaimed()`;
4. an empty `proof`, or `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` false, reverts
   `InvalidProof()`.

A proof must have at least one sibling. With an empty proof `MerkleProof.verify` only compares
`leaf` with the root, and the root is a public constant, so without this rule an account that knows
nothing about the tree could record a claim at any index by passing `MERKLE_ROOT` as the "leaf".
`verifyLeaf` is left as the plain OpenZeppelin check the brief asks for, so
`verifyLeaf(MERKLE_ROOT, [])` is `true` while the same pair is refused by `claim`: a `true` answer
for an empty proof does not mean a claimable leaf.

On success it sets bit `index % 256` of bitmap word `index / 256`, stores
`(msg.sender, leaf, uint64(block.timestamp))` and emits

```solidity
event DropClaimed(
    uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt
);
```

`claim` is not payable and makes no external call.

### `sweepAfterExpiry`

Guarded by OpenZeppelin `ReentrancyGuard`. Reverts `NotOwner()` for any caller but `OWNER`,
`NotYetExpired()` while `block.timestamp < EXPIRES_AT`, `ZeroAddress()` for `to == address(0)`,
`SweepToSelf()` for `to == address(this)` (the ETH would not move, yet a sweep would be announced)
and `SweepFailed()` if `to` refuses the ETH (the balance then stays and can be swept elsewhere). It
emits `SweptAfterExpiry(to, amount)`. Sweeping an empty contract succeeds and sends nothing. It can
be called again for ETH that arrives later.

## Assumptions

- **Proof format.** Proofs are OpenZeppelin `MerkleProof` proofs: sorted-pair keccak256, as
  produced by `@openzeppelin/merkle-tree` or `merkletreejs` with `sortPairs: true`. The contract
  never hashes anything into a leaf; `leaf` is used exactly as passed.
- **The leaves are the requester's.** The leaf set under `MERKLE_ROOT` and its proofs are not in
  this repository and were not available to the tests.
- **The tree has at least two leaves.** `claim` refuses an empty proof (see `claim` above). In a
  tree of one leaf that leaf is the root and its only proof is the empty one, so a one-leaf
  hour-13 tree would be **unclaimable** with this contract, for good. The brief does not state
  the leaf count; a bitmap of indices and a proof argument describe a tree of many leaves, and that
  is what was built. The requester must confirm it before launch (see "Operational
  responsibilities").
- **ETH is optional.** Nothing in the drop needs ETH. ETH sent to the contract is not distributed
  to claimants; it waits for the owner's sweep after expiry.
- **Chosen by the builder, not stated in the brief:** the contract accepts ETH through `receive()`
  (the brief speaks of an "optional native ETH balance" to sweep); the sweep sends the whole
  balance; the owner is fixed and non-transferable (the brief allows no admin beyond the sweep).

## Security notes and trust assumptions

Read these before relying on the on-chain records. They follow from the behaviour the brief
specifies; none of them puts funds at risk, because a claim moves nothing.

1. **A claim is a bearer record, not an entitlement.** The brief defines validity as
   `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` on a caller-supplied `leaf`, with `index` chosen
   by the caller. The contract therefore does not bind a leaf to an index or to `msg.sender`:
   - whoever first submits a valid `(leaf, proof)` for an index holds that index, and a pending
     claim's leaf and proof are visible in the mempool and can be copied;
   - the same leaf can be recorded under any number of different indices;
   - the root itself with an empty proof is **refused** by `claim`, so nobody can record a claim
     without knowing at least one node of the tree below the root;
   - **an interior node of the tree, with the rest of its path, still verifies.** This is inherent
     to `MerkleProof.verify` over a raw leaf. Interior nodes are not secret: every genuine proof
     that is broadcast or published reveals the ones on its path. Once that happens anyone can
     record such a node as a "leaf" at any free index. Closing this on chain needs a value the
     brief does not give: the depth of a balanced tree (to require `proof.length == DEPTH`) or the
     leaf format (to compute the leaf from its preimage).

   Whoever consumes `DropClaimed` or `claimRecord` must, before treating a record as a genuine
   claim, check that
   - the recorded `leaf` is in the published leaf set (an interior node never is),
   - the `index` is the one that leaf was assigned, and
   - the recorded `claimant` is the recipient that leaf commits to off chain; a record whose
     claimant is someone else is a copied claim.

   Someone whose index was taken can still claim under another free index. If binding is wanted on
   chain, the leaf has to commit to `index` and the claimant and the contract has to compute it
   (`keccak256(bytes.concat(keccak256(abi.encode(index, msg.sender))))`); that is a different
   contract and a different root from the ones this brief fixes, and a decision for the requester.
2. **Owner power.** `OWNER` can do one thing: after `EXPIRES_AT`, send the contract's ETH to an
   address of its choice. It cannot pause, change the root or the times, claim for others, erase
   records or touch anything before expiry. If the owner key is lost, ETH in the contract is stuck
   for good; nobody else can sweep and ownership cannot move.
3. **Timestamps.** Both boundaries compare `block.timestamp`, which a block proposer can shift by
   a few seconds. A claim sent in the last seconds of the window may land in a block at or after
   `EXPIRES_AT` and revert.
4. **No value at claim time.** `totalSupply()` is always 0 and `symbol()` is an identifier. The
   contract is not an ERC-20 and implements no transfer, approval or balance function.
5. **Immutable.** No `DELEGATECALL`, `CALLCODE` or `SELFDESTRUCT`, no proxy, no initializer. A
   mistake in a constant cannot be corrected after deployment; a new contract would be needed.

## Operational responsibilities

Requester / owner (`0x293a101C65A367263141E0F354f1c6fCD190CEf3`):

- **Before launch:** confirm that the hour-13 tree has **two leaves or more**. If it has exactly
  one, do not launch this bytecode: that leaf is the root, its proof is empty, and `claim` refuses
  it. Check every published proof with `verifyLeaf(leaf, proof)` and make sure none is empty.
- **Before the window:** confirm that `MERKLE_ROOT` is the root of the hour-13 tree and that the
  tree was built with sorted pairs. Publish each participant's `index`, `leaf` and `proof` (or
  the leaf set so that proofs can be derived). The contract cannot be changed if the root is wrong.
- **During the window** (2026-12-31T06:00:00Z to 2027-01-01T05:59:59Z): nothing to operate. There
  is no switch to open or close the drop.
- **Reading results:** validate records as described in security note 1.
- **After expiry:** if the contract holds ETH, call `sweepAfterExpiry(to)` from the owner wallet.
  Keep that key; there is no recovery path.

IMD's deployer launches the contract through the project factory; nobody needs to broadcast from
this repository, and no key, RPC URL or environment variable is read anywhere in it.

## After launch

Nothing to configure. The contract has no setter and no initialization call.

## Compiler

`foundry.toml` pins `solc = "0.8.26"` with `evm_version = "cancun"`, optimizer on (200 runs) and
`bytecode_hash = "none"`. The brief asks for a Solidity 0.8.24 contract; the launch toolchain's
protected deployment tests are fixed to `pragma solidity 0.8.26` and its guidance is to pin 0.8.26,
the version every launch machine carries offline. A Foundry project compiles with one pinned
compiler, so the source is written for 0.8.24 (`pragma solidity ^0.8.24`, no later language
feature) and built with the launch's 0.8.26. The whole suite was also run with solc 0.8.24
(`forge test --use 0.8.24`): 76 of 76 tests pass there too. To ship 0.8.24 bytecode instead,
change the one `solc` line.

## Build and test

```sh
forge build
forge test
forge fmt --check
```

No network, `ffi`, file-system permission or environment variable is needed. Tests are independent
of each other and of the caller's address.

| Suite | What it proves |
| ----- | -------------- |
| `test/TimeLockMerkleDropH13.t.sol` (60 tests, 13 fuzz) | Constants; constructor at any timestamp and not payable; `isWindowOpen` boundaries; `claim` reverts at `UNLOCK_AT - 1`, succeeds at `UNLOCK_AT` and `EXPIRES_AT - 1`, reverts at `EXPIRES_AT`; duplicate claims by the same and by another account; invalid proofs; the production root with an empty proof refused at any index and time on the bytecode as deployed, and any value with an empty proof refused under fuzzing; the order of the checks; bitmap packing checked in storage; records; `sweepAfterExpiry` gating by caller and by time, zero recipient, the drop itself as recipient (revert, no event, balance intact), refusing recipient, repeated sweeps, a re-entering owner stopped by `ReentrancyGuard`; no pause, upgrade, mint or ownership function and no fallback; no forbidden opcode in the runtime |
| `test/PatchedRoot.t.sol` (12 tests, 3 fuzz) | Every leaf of the test tree claims with its proof; wrong, truncated, extended and tampered proofs fail; the root with an empty proof fails and leaves every index claimable; the time lock applies to valid proofs; the known limit of security note 1 (an interior node is recorded, and is recognisable as not being a published leaf) |
| `test/Invariants.t.sol` (4 invariants) | Under random sequences of valid claims, wrong-leaf claims, root-as-leaf claims, deposits, owner and stranger sweeps, sweeps to the drop itself and forward time jumps: claims only inside the window, once per index, only with a valid non-empty proof; bitmap and records equal the accepted claims; ETH is conserved and leaves only through the owner after expiry; supply stays 0 |

The production leaves are not available, and since `claim` refuses the root with an empty proof no
claim can succeed against the production root in a test. Refusals, views, constants and bytecode
checks run on the contract exactly as deployed. Wherever a claim must succeed, the suites run the
same compiled runtime bytecode with only its 32-byte root replaced by the root of an eight-leaf
tree (`test/DropTestBase.sol`); the fixture fails if the root is not found or if any other byte
differs from the deployed code.

Not done here: Slither and other static analysers were not available on the build machine, and
passing tests are not an audit. `forge lint` reports `block-timestamp` (the time lock is the
feature), and two false positives: `reentrancy-eth` on the sweep, which is `nonReentrant` and
owner-only, and `reentrancy-events` on `claim`, whose only call is the internal
`MerkleProof.verify`.

## Layout and dependencies

```
foundry.toml                      compiler pin, remappings, fuzz and invariant settings
src/TimeLockMerkleDropH13.sol     the contract
test/                             the three suites and their shared base
lib/forge-std/                    forge-std 1.9.7 (test only), vendored as plain files
lib/openzeppelin-contracts/       OpenZeppelin Contracts 5.4.0: ReentrancyGuard, MerkleProof, Hashes
```

Dependencies are ordinary committed files, not git submodules.
