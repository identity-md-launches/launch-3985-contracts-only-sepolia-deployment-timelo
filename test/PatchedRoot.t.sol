// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {DropTestBase} from "./DropTestBase.sol";

/// @notice Multi-leaf Merkle proofs against the deployed bytecode.
///
/// The production leaves are not in this repository, so these tests run the deployed runtime
/// bytecode with only its 32-byte root replaced by the root of the eight-leaf tree in
/// `DropTestBase` (see there). `setUp` fails if the root is not found or anything else changed.
contract TimeLockMerkleDropH13PatchedRootTest is DropTestBase {
    function setUp() public {
        drop = _deployPatchedDrop();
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

    /// @dev The root is public. `MerkleProof.verify` accepts it as its own "leaf" with an empty
    /// proof; `claim` must not, at any index.
    function test_Claim_RevertsOnRootWithEmptyProof() public {
        vm.warp(UNLOCK_AT);
        assertTrue(drop.verifyLeaf(testRoot, _noProof()), "plain MerkleProof.verify accepts it");
        for (uint256 i; i < LEAF_COUNT; ++i) {
            vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
            vm.prank(recipients[i]);
            drop.claim(i, testRoot, _noProof());
            _assertUnclaimed(i);
        }
        // The refused attempts cost the participants nothing: every index is still theirs to claim.
        for (uint256 i; i < LEAF_COUNT; ++i) {
            vm.prank(recipients[i]);
            drop.claim(i, leaves[i], _proof(i));
            _assertClaimed(i, recipients[i], leaves[i], UNLOCK_AT);
        }
    }

    /// @dev Known limit, stated in the README (security note 1), not a guarantee: an interior node
    /// with the rest of its path still verifies, because the leaf is a raw caller-supplied hash and
    /// the brief gives neither the leaf format nor the depth of the tree. What this pins down is
    /// that such a record is detectable: its `leaf` is not in the published leaf set.
    function test_Claim_KnownLimit_InteriorNodeIsRecordedButIsNoPublishedLeaf() public {
        bytes32[] memory full = _proof(0);
        bytes32 node = _hashPair(leaves[0], leaves[1]);
        bytes32[] memory rest = new bytes32[](2);
        rest[0] = full[1];
        rest[1] = full[2];

        vm.warp(UNLOCK_AT);
        drop.claim(6, node, rest);
        (, bytes32 recorded,) = drop.claimRecord(6);
        assertEq(recorded, node);
        for (uint256 i; i < LEAF_COUNT; ++i) {
            assertTrue(recorded != leaves[i], "an interior node is never a published leaf");
        }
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
