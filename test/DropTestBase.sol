// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";

/// @notice Values and helpers shared by the TimeLockMerkleDropH13 suites. The expected values are
/// written out here from the brief, not read back from the contract, so a wrong constant fails.
abstract contract DropTestBase is Test {
    uint8 internal constant DROP_HOUR = 13;
    uint256 internal constant UNLOCK_AT = 1_798_696_800;
    uint256 internal constant EXPIRES_AT = 1_798_783_200;
    bytes32 internal constant MERKLE_ROOT = 0x5c1348f608ad4e65975bf3470277207c7f2d3b34fb323c57e49546129732a259;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    event DropClaimed(
        uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt
    );
    event EthReceived(address indexed from, uint256 amount);
    event SweptAfterExpiry(address indexed to, uint256 amount);

    TimeLockMerkleDropH13 internal drop;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function _noProof() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    function _assertUnclaimed(uint256 index) internal view {
        _assertUnclaimed(drop, index);
    }

    function _assertUnclaimed(TimeLockMerkleDropH13 target, uint256 index) internal view {
        assertFalse(target.isClaimed(index), "index must be unclaimed");
        (address claimant, bytes32 leaf, uint64 claimedAt) = target.claimRecord(index);
        assertEq(claimant, address(0), "unclaimed claimant");
        assertEq(leaf, bytes32(0), "unclaimed leaf");
        assertEq(claimedAt, 0, "unclaimed time");
    }

    function _assertClaimed(uint256 index, address expectedClaimant, bytes32 expectedLeaf, uint256 expectedTime)
        internal
        view
    {
        assertTrue(drop.isClaimed(index), "index must be claimed");
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
        assertEq(claimant, expectedClaimant, "claimant");
        assertEq(leaf, expectedLeaf, "leaf");
        assertEq(uint256(claimedAt), expectedTime, "claimedAt");
    }

    /// @dev Sorted-pair keccak256, what OpenZeppelin's MerkleProof uses.
    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev Root and the proof of `leaves[target]` for a tree whose leaf count is a power of two.
    function _rootAndProof(bytes32[] memory leaves, uint256 target)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        uint256 width = leaves.length;
        require(width > 0 && width & (width - 1) == 0, "leaf count must be a power of two");
        uint256 depth;
        for (uint256 w = width; w > 1; w >>= 1) {
            ++depth;
        }
        proof = new bytes32[](depth);
        bytes32[] memory level = leaves;
        uint256 position = target;
        for (uint256 d; d < depth; ++d) {
            proof[d] = level[position ^ 1];
            bytes32[] memory next = new bytes32[](level.length / 2);
            for (uint256 i; i < next.length; ++i) {
                next[i] = _hashPair(level[2 * i], level[2 * i + 1]);
            }
            level = next;
            position >>= 1;
        }
        root = level[0];
    }

    // ------------------------------------------------------------------ the test tree
    //
    // `MERKLE_ROOT` is a compile-time constant, the leaves under it are not in this repository, and
    // `claim` refuses the root itself with an empty proof, so no claim can succeed against the
    // production root here. Wherever a claim must succeed, the suites take the runtime bytecode the
    // compiler produced for `TimeLockMerkleDropH13`, replace every occurrence of the 32-byte
    // production root with the root of the eight-leaf tree below, and put the result at the
    // contract's address with `vm.etch`. Every instruction and every other constant is the code that
    // is deployed.

    uint256 internal constant LEAF_COUNT = 8;

    bytes32[] internal leaves;
    address[] internal recipients;
    bytes32 internal testRoot;

    function _buildTree() internal {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            address recipient = makeAddr(string.concat("recipient-", vm.toString(i)));
            recipients.push(recipient);
            // Double-hashed leaf, as OpenZeppelin's StandardMerkleTree builds them.
            leaves.push(keccak256(bytes.concat(keccak256(abi.encode(DROP_HOUR, i, recipient)))));
        }
        (testRoot,) = _rootAndProof(leaves, 0);
    }

    /// @dev A fresh drop whose root is `testRoot`. Fails if the production root is not found in the
    /// runtime bytecode or if anything but the root changed, so a suite cannot silently run against
    /// an unpatched or otherwise altered contract.
    function _deployPatchedDrop() internal returns (TimeLockMerkleDropH13 patched) {
        if (leaves.length == 0) _buildTree();
        patched = new TimeLockMerkleDropH13();
        bytes memory original = address(patched).code;
        uint256 replaced = _replaceRoot(address(patched), MERKLE_ROOT, testRoot);
        assertGt(replaced, 0, "production root not found in runtime bytecode");
        assertEq(patched.MERKLE_ROOT(), testRoot, "patched root must be the one in force");

        bytes memory code = address(patched).code;
        assertEq(code.length, original.length, "patching must not change the code size");
        uint256 changed;
        for (uint256 i; i < code.length; ++i) {
            if (code[i] != original[i]) ++changed;
        }
        assertLe(changed, 32 * replaced, "only the root's bytes may differ from the deployed code");
    }

    function _replaceRoot(address target, bytes32 from, bytes32 to) internal returns (uint256 replaced) {
        bytes memory code = target.code;
        for (uint256 i; i + 32 <= code.length; ++i) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(code, 32), i))
            }
            if (word == from) {
                assembly ("memory-safe") {
                    mstore(add(add(code, 32), i), to)
                }
                ++replaced;
                i += 31;
            }
        }
        vm.etch(target, code);
    }

    /// @dev The leaf the suites present at `index`. The contract does not bind a leaf to an index
    /// (README, security note 1), so leaf `index % LEAF_COUNT` is a valid claim at any index.
    function _leaf(uint256 index) internal view returns (bytes32) {
        return leaves[index % LEAF_COUNT];
    }

    /// @dev The proof of `_leaf(index)`: three siblings.
    function _proof(uint256 index) internal view returns (bytes32[] memory proof) {
        (, proof) = _rootAndProof(leaves, index % LEAF_COUNT);
    }
}
