// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title TimeLockMerkleDropH13 (TLMD13)
/// @notice Hour 13 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
/// "Hour 13 — Non-Latin Collations: Hangul, Tibetan, Burmese Above ASCII".
///
/// A non-token, time-locked Merkle claim vault. Between `UNLOCK_AT` (inclusive) and `EXPIRES_AT`
/// (exclusive) anyone holding a leaf of `MERKLE_ROOT` and its proof can record one claim per index.
/// A proof has at least one sibling: the public root itself, with an empty proof, is not a claim.
/// A claim moves no token and no ETH: it marks a bit, stores who claimed which leaf and when, and
/// emits `DropClaimed`.
///
/// There is no token, no fee, no pause, no proxy and no upgrade path. Every parameter is a
/// compile-time constant, the constructor takes no argument and reads nothing from the chain, so it
/// cannot revert on `block.timestamp`. The single privileged action is `sweepAfterExpiry`, which lets
/// `OWNER` move any native ETH the contract happens to hold, and only once the drop has expired.
contract TimeLockMerkleDropH13 is ReentrancyGuard {
    // ---------------------------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------------------------

    /// @notice Which hour of the 24-hour series this drop is.
    uint8 public constant DROP_HOUR = 13;

    /// @notice First second at which `claim` succeeds: 2026-12-31T06:00:00Z.
    uint256 public constant UNLOCK_AT = 1_798_696_800;

    /// @notice First second at which `claim` no longer succeeds and `sweepAfterExpiry` does:
    /// 2027-01-01T06:00:00Z, exactly 86 400 seconds after `UNLOCK_AT`.
    uint256 public constant EXPIRES_AT = 1_798_783_200;

    /// @notice Root of the Merkle tree whose leaves may be claimed.
    bytes32 public constant MERKLE_ROOT = 0x5c1348f608ad4e65975bf3470277207c7f2d3b34fb323c57e49546129732a259;

    /// @notice The launch owner, the only account that may call `sweepAfterExpiry`. It is fixed
    /// in the bytecode: ownership can be neither transferred nor renounced.
    address public constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    string private constant SYMBOL = "TLMD13";

    // ---------------------------------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------------------------------

    /// @dev What `claimRecord` returns for a claimed index. `claimant` and `claimedAt` share a slot.
    struct ClaimRecord {
        address claimant;
        uint64 claimedAt;
        bytes32 leaf;
    }

    /// @dev Packed claim bitmap: bit `index % 256` of word `index / 256` is set once `index` is claimed.
    mapping(uint256 wordIndex => uint256 word) private _claimedBitMap;

    mapping(uint256 index => ClaimRecord record) private _claimRecords;

    // ---------------------------------------------------------------------------------------------
    // Events and errors
    // ---------------------------------------------------------------------------------------------

    /// @notice A claim was recorded for `index`.
    event DropClaimed(
        uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt
    );

    /// @notice Native ETH was sent to the contract. It is not distributed to claimants.
    event EthReceived(address indexed from, uint256 amount);

    /// @notice The owner swept the contract's whole native ETH balance to `to` after expiry.
    event SweptAfterExpiry(address indexed to, uint256 amount);

    /// @notice `claim` was called before `UNLOCK_AT`.
    error NotYetUnlocked();
    /// @notice `claim` was called at or after `EXPIRES_AT`.
    error DropExpired();
    /// @notice `claim` was called for an index that already has a claim.
    error AlreadyClaimed();
    /// @notice `proof` is empty, or `leaf` and `proof` do not verify against `MERKLE_ROOT`.
    error InvalidProof();
    /// @notice `sweepAfterExpiry` was called by an account other than `OWNER`.
    error NotOwner();
    /// @notice `sweepAfterExpiry` was called before `EXPIRES_AT`.
    error NotYetExpired();
    /// @notice `sweepAfterExpiry` was given the zero address as recipient.
    error ZeroAddress();
    /// @notice `sweepAfterExpiry` was given this contract as recipient, which would move nothing.
    error SweepToSelf();
    /// @notice The recipient of `sweepAfterExpiry` refused the ETH.
    error SweepFailed();

    // ---------------------------------------------------------------------------------------------
    // Claiming
    // ---------------------------------------------------------------------------------------------

    /// @notice Records the caller's claim of `leaf` under `index`.
    /// @dev Checks run in this order: `NotYetUnlocked`, `DropExpired`, `AlreadyClaimed`,
    /// `InvalidProof`. Verification is `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` on a proof of at
    /// least one sibling. An empty proof is refused because the only value it verifies is
    /// `MERKLE_ROOT` itself, a public constant anyone could pass as a "leaf"; this assumes the tree
    /// has two leaves or more. The contract does not hash `index` or `msg.sender` into the leaf (see
    /// README, "Security notes").
    /// @param index Slot of the claim bitmap to mark; each index can be claimed once.
    /// @param leaf Leaf of the tree, as hashed off chain.
    /// @param proof Sibling hashes from `leaf` up to `MERKLE_ROOT`, sorted-pair keccak256; not empty.
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external {
        if (block.timestamp < UNLOCK_AT) revert NotYetUnlocked();
        if (block.timestamp >= EXPIRES_AT) revert DropExpired();

        uint256 wordIndex = index >> 8;
        uint256 mask = uint256(1) << (index & 0xff);
        uint256 word = _claimedBitMap[wordIndex];
        if (word & mask != 0) revert AlreadyClaimed();

        if (proof.length == 0 || !MerkleProof.verify(proof, MERKLE_ROOT, leaf)) revert InvalidProof();

        // casting to 'uint64' is safe because inside the window block.timestamp < EXPIRES_AT < 2**64
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 claimedAt = uint64(block.timestamp);
        _claimedBitMap[wordIndex] = word | mask;
        _claimRecords[index] = ClaimRecord({claimant: msg.sender, claimedAt: claimedAt, leaf: leaf});

        emit DropClaimed(DROP_HOUR, index, msg.sender, leaf, claimedAt);
    }

    // ---------------------------------------------------------------------------------------------
    // Owner: post-expiry sweep
    // ---------------------------------------------------------------------------------------------

    /// @notice Sends the contract's whole native ETH balance to `to`. Only `OWNER`, and only when
    /// `block.timestamp >= EXPIRES_AT`. Sweeping an empty contract succeeds and sends nothing.
    /// @param to Recipient of the balance; must be neither the zero address nor this contract.
    function sweepAfterExpiry(address payable to) external nonReentrant {
        if (msg.sender != OWNER) revert NotOwner();
        if (block.timestamp < EXPIRES_AT) revert NotYetExpired();
        if (to == address(0)) revert ZeroAddress();
        if (to == address(this)) revert SweepToSelf();

        uint256 amount = address(this).balance;
        emit SweptAfterExpiry(to, amount);

        (bool sent,) = to.call{value: amount}("");
        if (!sent) revert SweepFailed();
    }

    /// @notice Accepts optional native ETH. It stays here until `OWNER` sweeps it after expiry.
    receive() external payable {
        emit EthReceived(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------------------------------

    /// @notice The account allowed to call `sweepAfterExpiry`.
    function owner() external pure returns (address) {
        return OWNER;
    }

    /// @notice Short identifier of this drop. The contract is not a token.
    function symbol() external pure returns (string memory) {
        return SYMBOL;
    }

    /// @notice Always zero: the contract mints and holds no token.
    function totalSupply() external pure returns (uint256) {
        return 0;
    }

    /// @notice True from `UNLOCK_AT` (inclusive) until `EXPIRES_AT` (exclusive).
    function isWindowOpen() external view returns (bool) {
        return block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT;
    }

    /// @notice Whether `index` has been claimed.
    function isClaimed(uint256 index) public view returns (bool) {
        return _claimedBitMap[index >> 8] & (uint256(1) << (index & 0xff)) != 0;
    }

    /// @notice Who claimed `index`, with which leaf and when. All zero for an unclaimed index.
    function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt) {
        ClaimRecord storage record = _claimRecords[index];
        return (record.claimant, record.leaf, record.claimedAt);
    }

    /// @notice Whether `leaf` and `proof` verify against `MERKLE_ROOT`. Independent of time and of
    /// claim state.
    /// @dev Exactly OpenZeppelin's `MerkleProof.verify`, so it is true for `MERKLE_ROOT` with an empty
    /// proof, which `claim` refuses: a true answer for an empty proof is not a claimable leaf.
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) external pure returns (bool) {
        return MerkleProof.verify(proof, MERKLE_ROOT, leaf);
    }
}
