// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {DropTestBase} from "./DropTestBase.sol";

/// @notice Multi-leaf Merkle proofs against the deployed bytecode.
///
/// `MERKLE_ROOT` is a compile-time constant and the leaves under it are not in this repository, so
/// no real multi-leaf proof can be written against it. These tests take the runtime bytecode the
/// compiler produced for `TimeLockMerkleDropH13`, replace every occurrence of the 32-byte production
/// root with the root of an eight-leaf tree built here, and put the result at the contract's
/// address with `vm.etch`. Everything else, every instruction and every other constant, is the code
/// that is deployed. `setUp` fails if the root is not found, so the tests cannot silently run
/// against an unpatched contract.
contract TimeLockMerkleDropH13PatchedRootTest is DropTestBase {
    uint256 internal constant LEAF_COUNT = 8;

    bytes32[] internal leaves;
    address[] internal recipients;
    bytes32 internal testRoot;

    function setUp() public {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            address recipient = makeAddr(string.concat("recipient-", vm.toString(i)));
            recipients.push(recipient);
            // Double-hashed leaf, as OpenZeppelin's StandardMerkleTree builds them.
            leaves.push(keccak256(bytes.concat(keccak256(abi.encode(DROP_HOUR, i, recipient)))));
        }
        (testRoot,) = _rootAndProof(leaves, 0);

        drop = new TimeLockMerkleDropH13();
        uint256 replaced = _replaceRoot(address(drop), MERKLE_ROOT, testRoot);
        assertGt(replaced, 0, "production root not found in runtime bytecode");
        assertEq(drop.MERKLE_ROOT(), testRoot, "patched root must be the one in force");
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

    function _proof(uint256 i) internal view returns (bytes32[] memory proof) {
        (, proof) = _rootAndProof(leaves, i);
    }

    function test_Patched_OnlyTheRootChanged() public {
        assertEq(drop.DROP_HOUR(), 13);
        assertEq(drop.UNLOCK_AT(), UNLOCK_AT);
        assertEq(drop.EXPIRES_AT(), EXPIRES_AT);
        assertEq(drop.owner(), OWNER);
        assertEq(drop.symbol(), "TLMD13");
        assertEq(drop.totalSupply(), 0);
        assertEq(address(drop).code.length, address(new TimeLockMerkleDropH13()).code.length);
    }

    function test_VerifyLeaf_AcceptsEveryLeafWithItsProof() public view {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            bytes32[] memory proof = _proof(i);
            assertEq(proof.length, 3);
            assertTrue(drop.verifyLeaf(leaves[i], proof), "leaf with its own proof");
            assertTrue(MerkleProof.verify(proof, testRoot, leaves[i]), "same answer as OpenZeppelin");
        }
    }

    function test_VerifyLeaf_RejectsLeafWithAnotherLeafsProof() public view {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            // The sibling shares the proof's upper part but not its first element.
            assertFalse(drop.verifyLeaf(leaves[i], _proof((i + 2) % LEAF_COUNT)));
            assertFalse(drop.verifyLeaf(leaves[i], _noProof()));
        }
    }

    function test_VerifyLeaf_RejectsTamperedAndTruncatedProofs() public view {
        bytes32[] memory proof = _proof(4);
        bytes32[] memory truncated = new bytes32[](2);
        truncated[0] = proof[0];
        truncated[1] = proof[1];
        assertFalse(drop.verifyLeaf(leaves[4], truncated));

        bytes32[] memory extended = new bytes32[](4);
        for (uint256 i; i < 3; ++i) {
            extended[i] = proof[i];
        }
        assertFalse(drop.verifyLeaf(leaves[4], extended));

        proof[1] = bytes32(uint256(proof[1]) ^ 1);
        assertFalse(drop.verifyLeaf(leaves[4], proof));
    }

    function test_Claim_EveryLeaf_AcrossTheWindow() public {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            uint256 at = i == 0 ? UNLOCK_AT : i == LEAF_COUNT - 1 ? EXPIRES_AT - 1 : UNLOCK_AT + i * 3 hours;
            vm.warp(at);
            vm.expectEmit(true, true, true, true, address(drop));
            emit DropClaimed(13, i, recipients[i], leaves[i], uint64(at));
            vm.prank(recipients[i]);
            drop.claim(i, leaves[i], _proof(i));
            _assertClaimed(i, recipients[i], leaves[i], at);
        }
        _assertUnclaimed(LEAF_COUNT);
        assertEq(drop.totalSupply(), 0);
    }

    function test_Claim_TimeLockAppliesToValidProofs() public {
        bytes32[] memory proof = _proof(2);

        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetUnlocked.selector);
        vm.prank(recipients[2]);
        drop.claim(2, leaves[2], proof);

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        vm.prank(recipients[2]);
        drop.claim(2, leaves[2], proof);
        _assertUnclaimed(2);

        vm.warp(UNLOCK_AT);
        vm.prank(recipients[2]);
        drop.claim(2, leaves[2], proof);
        _assertClaimed(2, recipients[2], leaves[2], UNLOCK_AT);

        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        vm.prank(recipients[2]);
        drop.claim(2, leaves[2], proof);
    }

    function test_Claim_RevertsOnWrongProofForRealLeaf() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(1, leaves[1], _proof(5));
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(1, leaves[1], _noProof());
        // The production root is no longer a leaf of anything.
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(1, MERKLE_ROOT, _noProof());
        _assertUnclaimed(1);
    }

    function testFuzz_Claim_AnyLeafAnyTimeInsideWindow(uint256 leafSeed, uint256 timestamp, address claimant) public {
        uint256 i = bound(leafSeed, 0, LEAF_COUNT - 1);
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        vm.warp(timestamp);
        vm.prank(claimant);
        drop.claim(i, leaves[i], _proof(i));
        _assertClaimed(i, claimant, leaves[i], timestamp);
        for (uint256 j; j < LEAF_COUNT; ++j) {
            if (j != i) _assertUnclaimed(j);
        }
    }

    function testFuzz_Claim_TamperedProofReverts(uint256 leafSeed, uint256 position, uint256 flip) public {
        uint256 i = bound(leafSeed, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = _proof(i);
        position = bound(position, 0, proof.length - 1);
        flip = bound(flip, 1, type(uint256).max);
        proof[position] = bytes32(uint256(proof[position]) ^ flip);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(i, leaves[i], proof);
        _assertUnclaimed(i);
    }

    function testFuzz_VerifyLeaf_EqualsOpenZeppelinVerify(uint256 leafSeed, uint256 proofSeed) public view {
        uint256 i = bound(leafSeed, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = _proof(bound(proofSeed, 0, LEAF_COUNT - 1));
        assertEq(drop.verifyLeaf(leaves[i], proof), MerkleProof.verify(proof, testRoot, leaves[i]));
    }
}
