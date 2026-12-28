// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {DropTestBase} from "./DropTestBase.sol";

/// @dev Refuses every ETH transfer.
contract RejectingRecipient {
    receive() external payable {
        revert("no ETH");
    }
}

/// @dev Stands in for the owner as a contract that calls back into `sweepAfterExpiry` while it is
/// being paid, and records how the inner call ended.
contract ReenteringOwner {
    TimeLockMerkleDropH13 public target;
    uint256 public reentries;
    bool public innerSucceeded;
    bytes public innerRevertData;

    function setTarget(TimeLockMerkleDropH13 target_) external {
        target = target_;
    }

    function sweepToSelf() external {
        target.sweepAfterExpiry(payable(address(this)));
    }

    receive() external payable {
        if (reentries == 0) {
            reentries = 1;
            try target.sweepAfterExpiry(payable(address(this))) {
                innerSucceeded = true;
            } catch (bytes memory data) {
                innerRevertData = data;
            }
        }
    }
}

/// @notice Unit, fuzz and vm.warp tests of the contract.
///
/// The leaves under the production root are the requester's and are not in this repository, and
/// `claim` refuses the one pair anyone can form for a known root, the root itself with an empty
/// proof. So no claim can succeed against the production root here. `production` is the contract
/// exactly as deployed: it carries the constants, the views, the refusals and the bytecode checks.
/// `drop` is the same runtime bytecode with only the 32-byte root replaced by the root of the test
/// tree in `DropTestBase`: it carries every test in which a claim must succeed, always with a real
/// leaf and its three-sibling proof.
contract TimeLockMerkleDropH13Test is DropTestBase {
    TimeLockMerkleDropH13 internal production;

    function setUp() public {
        production = new TimeLockMerkleDropH13();
        drop = _deployPatchedDrop();
    }

    function _claimAs(address claimant, uint256 index) internal {
        vm.prank(claimant);
        drop.claim(index, _leaf(index), _proof(index));
    }

    // ------------------------------------------------------------------ constants and views

    function test_Constants_MatchTheBrief() public view {
        assertEq(production.DROP_HOUR(), 13);
        assertEq(production.UNLOCK_AT(), 1_798_696_800);
        assertEq(production.EXPIRES_AT(), 1_798_783_200);
        assertEq(production.EXPIRES_AT() - production.UNLOCK_AT(), 86_400, "exact 24 hour window");
        assertEq(production.EXPIRES_AT() - production.UNLOCK_AT(), 24 hours);
        assertEq(production.MERKLE_ROOT(), 0x5c1348f608ad4e65975bf3470277207c7f2d3b34fb323c57e49546129732a259);
    }

    function test_SymbolIsTLMD13() public view {
        assertEq(production.symbol(), "TLMD13");
    }

    function test_TotalSupplyIsZero_BeforeDuringAndAfterClaims() public {
        assertEq(drop.totalSupply(), 0);
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 0);
        _claimAs(bob, 1);
        assertEq(drop.totalSupply(), 0);
        vm.warp(EXPIRES_AT + 1);
        assertEq(drop.totalSupply(), 0);
    }

    function test_Owner_IsTheLaunchOwner_NotTheDeployer() public view {
        assertEq(production.owner(), OWNER);
        assertEq(production.OWNER(), OWNER);
        assertTrue(production.owner() != address(this), "deployer must not be owner");
        assertTrue(production.owner() != tx.origin, "tx.origin must not be owner");
        assertTrue(production.owner() != address(0));
    }

    function test_Constructor_DoesNotRevertAtAnyBoundaryTimestamp() public {
        uint256[7] memory times =
            [uint256(0), 1, UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT, type(uint64).max];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            TimeLockMerkleDropH13 fresh = new TimeLockMerkleDropH13();
            assertEq(fresh.UNLOCK_AT(), UNLOCK_AT);
            assertEq(fresh.totalSupply(), 0);
        }
    }

    function testFuzz_Constructor_NeverRevertsOnTimestamp(uint256 timestamp) public {
        vm.warp(timestamp);
        TimeLockMerkleDropH13 fresh = new TimeLockMerkleDropH13();
        assertEq(fresh.owner(), OWNER);
        assertEq(fresh.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    function test_Constructor_IsNotPayable() public {
        bytes memory initCode = type(TimeLockMerkleDropH13).creationCode;
        address created;
        assembly {
            created := create(1, add(initCode, 32), mload(initCode))
        }
        assertEq(created, address(0), "deployment with value must fail");
    }

    function test_IsWindowOpen_Boundaries() public {
        vm.warp(0);
        assertFalse(production.isWindowOpen());
        vm.warp(UNLOCK_AT - 1);
        assertFalse(production.isWindowOpen());
        vm.warp(UNLOCK_AT);
        assertTrue(production.isWindowOpen());
        vm.warp(UNLOCK_AT + 12 hours);
        assertTrue(production.isWindowOpen());
        vm.warp(EXPIRES_AT - 1);
        assertTrue(production.isWindowOpen());
        vm.warp(EXPIRES_AT);
        assertFalse(production.isWindowOpen());
        vm.warp(EXPIRES_AT + 1);
        assertFalse(production.isWindowOpen());
    }

    function testFuzz_IsWindowOpen_MatchesDefinition(uint256 timestamp) public {
        vm.warp(timestamp);
        assertEq(production.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    // ------------------------------------------------------------------ verifyLeaf

    function test_VerifyLeaf_AcceptsRootWithEmptyProof() public view {
        assertTrue(production.verifyLeaf(MERKLE_ROOT, _noProof()));
    }

    function test_VerifyLeaf_RejectsWrongLeafAndPaddedProof() public view {
        assertFalse(production.verifyLeaf(bytes32(0), _noProof()));
        assertFalse(production.verifyLeaf(keccak256("not a leaf"), _noProof()));
        bytes32[] memory padded = new bytes32[](1);
        assertFalse(production.verifyLeaf(MERKLE_ROOT, padded), "root with a sibling is not the root");
    }

    function test_VerifyLeaf_IgnoresTimeAndClaimState() public {
        vm.warp(1);
        assertTrue(drop.verifyLeaf(_leaf(5), _proof(5)));
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 5);
        assertTrue(drop.verifyLeaf(_leaf(5), _proof(5)));
        vm.warp(EXPIRES_AT + 365 days);
        assertTrue(drop.verifyLeaf(_leaf(5), _proof(5)));
    }

    function testFuzz_VerifyLeaf_EqualsOpenZeppelinVerify(bytes32 leaf, bytes32[] calldata proof) public view {
        assertEq(production.verifyLeaf(leaf, proof), MerkleProof.verify(proof, MERKLE_ROOT, leaf));
    }

    // ------------------------------------------------------------------ claim: the time lock

    function test_Claim_RevertsOneSecondBeforeUnlock() public {
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetUnlocked.selector);
        vm.prank(alice);
        drop.claim(0, _leaf(0), _proof(0));
        _assertUnclaimed(0);
    }

    function test_Claim_SucceedsExactlyAtUnlock() public {
        vm.warp(UNLOCK_AT);
        vm.expectEmit(true, true, true, true, address(drop));
        emit DropClaimed(13, 0, alice, _leaf(0), uint64(UNLOCK_AT));
        vm.prank(alice);
        drop.claim(0, _leaf(0), _proof(0));
        _assertClaimed(0, alice, _leaf(0), UNLOCK_AT);
    }

    function test_Claim_SucceedsAtLastSecondOfWindow() public {
        vm.warp(EXPIRES_AT - 1);
        vm.expectEmit(true, true, true, true, address(drop));
        emit DropClaimed(13, 7, bob, _leaf(7), uint64(EXPIRES_AT - 1));
        vm.prank(bob);
        drop.claim(7, _leaf(7), _proof(7));
        _assertClaimed(7, bob, _leaf(7), EXPIRES_AT - 1);
    }

    function test_Claim_RevertsExactlyAtExpiry() public {
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        vm.prank(alice);
        drop.claim(0, _leaf(0), _proof(0));
        _assertUnclaimed(0);
    }

    function test_Claim_RevertsLongAfterExpiry() public {
        vm.warp(EXPIRES_AT + 3650 days);
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        drop.claim(0, _leaf(0), _proof(0));
        vm.warp(type(uint64).max);
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        drop.claim(0, _leaf(0), _proof(0));
    }

    function test_Claim_RevertsAtTimestampZero() public {
        vm.warp(0);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetUnlocked.selector);
        drop.claim(0, _leaf(0), _proof(0));
    }

    function testFuzz_Claim_RevertsBeforeUnlock(uint256 timestamp, uint256 index) public {
        timestamp = bound(timestamp, 0, UNLOCK_AT - 1);
        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetUnlocked.selector);
        vm.prank(alice);
        drop.claim(index, _leaf(index), _proof(index));
        _assertUnclaimed(index);
    }

    function testFuzz_Claim_RevertsFromExpiryOn(uint256 timestamp, uint256 index) public {
        timestamp = bound(timestamp, EXPIRES_AT, type(uint256).max);
        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        vm.prank(alice);
        drop.claim(index, _leaf(index), _proof(index));
        _assertUnclaimed(index);
    }

    function testFuzz_Claim_SucceedsAnywhereInsideWindow(uint256 timestamp, uint256 index, address claimant) public {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        vm.warp(timestamp);
        vm.expectEmit(true, true, true, true, address(drop));
        emit DropClaimed(13, index, claimant, _leaf(index), uint64(timestamp));
        vm.prank(claimant);
        drop.claim(index, _leaf(index), _proof(index));
        _assertClaimed(index, claimant, _leaf(index), timestamp);
        assertEq(drop.totalSupply(), 0);
    }

    // ------------------------------------------------------------------ claim: duplicates

    function test_Claim_RevertsOnDuplicateBySameClaimant() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 3);
        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        vm.prank(alice);
        drop.claim(3, _leaf(3), _proof(3));
    }

    function test_Claim_RevertsOnDuplicateByAnotherClaimant_RecordUnchanged() public {
        vm.warp(UNLOCK_AT + 100);
        _claimAs(alice, 3);
        vm.warp(UNLOCK_AT + 5000);
        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        vm.prank(bob);
        drop.claim(3, _leaf(3), _proof(3));
        _assertClaimed(3, alice, _leaf(3), UNLOCK_AT + 100);
    }

    function test_Claim_DuplicateStillRevertsAtLastSecond() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 3);
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        vm.prank(alice);
        drop.claim(3, _leaf(3), _proof(3));
    }

    function testFuzz_Claim_SecondClaimOfAnIndexAlwaysReverts(uint256 index, uint256 firstAt, uint256 secondAt) public {
        firstAt = bound(firstAt, UNLOCK_AT, EXPIRES_AT - 1);
        secondAt = bound(secondAt, firstAt, EXPIRES_AT - 1);
        vm.warp(firstAt);
        _claimAs(alice, index);
        vm.warp(secondAt);
        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        vm.prank(bob);
        drop.claim(index, _leaf(index), _proof(index));
        _assertClaimed(index, alice, _leaf(index), firstAt);
    }

    // ------------------------------------------------------------------ claim: proofs

    function test_Claim_RevertsOnInvalidProof() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(0, keccak256("not a leaf"), _noProof());

        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(0, bytes32(0), _noProof());

        bytes32[] memory padded = new bytes32[](1);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(0, MERKLE_ROOT, padded);

        _assertUnclaimed(0);
    }

    function test_Claim_InvalidProofLeavesIndexClaimable() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        vm.prank(bob);
        drop.claim(9, keccak256("wrong"), _noProof());
        _claimAs(alice, 9);
        _assertClaimed(9, alice, _leaf(9), UNLOCK_AT);
    }

    /// @dev The root is a public constant, and `MerkleProof.verify` accepts it as its own "leaf"
    /// with an empty proof. `claim` must not: an account that knows nothing about the tree could
    /// otherwise take any index. On the bytecode as deployed, with the production root.
    function test_Claim_RevertsOnProductionRootWithEmptyProof_AtAnyIndex() public {
        address stranger = makeAddr("stranger");
        assertTrue(production.verifyLeaf(MERKLE_ROOT, _noProof()), "plain MerkleProof.verify accepts it");
        uint256[3] memory times = [UNLOCK_AT, UNLOCK_AT + 12 hours, EXPIRES_AT - 1];
        uint256[6] memory indices = [uint256(0), 1, 2, 255, 256, type(uint256).max];
        for (uint256 t; t < times.length; ++t) {
            vm.warp(times[t]);
            for (uint256 i; i < indices.length; ++i) {
                vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
                vm.prank(stranger);
                production.claim(indices[i], MERKLE_ROOT, _noProof());
                _assertUnclaimed(production, indices[i]);
            }
        }
    }

    function test_Claim_RevertsOnRootWithEmptyProof_IndexStaysClaimable() public {
        vm.warp(UNLOCK_AT);
        assertTrue(drop.verifyLeaf(testRoot, _noProof()), "plain MerkleProof.verify accepts it");
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        vm.prank(bob);
        drop.claim(2, testRoot, _noProof());
        _assertUnclaimed(2);

        _claimAs(alice, 2);
        _assertClaimed(2, alice, _leaf(2), UNLOCK_AT);
    }

    function testFuzz_Claim_EmptyProofNeverClaims(
        uint256 index,
        uint256 timestamp,
        bytes32 leaf,
        address claimant,
        bool useRoot
    ) public {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        vm.warp(timestamp);

        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        vm.prank(claimant);
        production.claim(index, useRoot ? MERKLE_ROOT : leaf, _noProof());
        _assertUnclaimed(production, index);

        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        vm.prank(claimant);
        drop.claim(index, useRoot ? testRoot : leaf, _noProof());
        _assertUnclaimed(index);
    }

    function testFuzz_Claim_RevertsOnArbitraryLeafAndProof(
        uint256 index,
        uint256 timestamp,
        bytes32 leaf,
        bytes32[] calldata proof
    ) public {
        vm.assume(proof.length == 0 || !MerkleProof.verify(proof, MERKLE_ROOT, leaf));
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        production.claim(index, leaf, proof);
        _assertUnclaimed(production, index);
    }

    // ------------------------------------------------------------------ claim: order of checks

    function test_Claim_CheckOrder_TimeLockBeforeProof() public {
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetUnlocked.selector);
        drop.claim(0, keccak256("wrong"), _noProof());
    }

    function test_Claim_CheckOrder_ExpiryBeforeClaimedAndProof() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 0);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        drop.claim(0, _leaf(0), _proof(0));
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        drop.claim(1, keccak256("wrong"), _noProof());
    }

    function test_Claim_CheckOrder_ClaimedBeforeProof() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 0);
        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        drop.claim(0, keccak256("wrong"), _noProof());
    }

    function test_Claim_CheckOrder_TimeLockAndClaimedBeforeEmptyProof() public {
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetUnlocked.selector);
        drop.claim(0, testRoot, _noProof());

        vm.warp(UNLOCK_AT);
        _claimAs(alice, 0);
        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        drop.claim(0, testRoot, _noProof());

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.DropExpired.selector);
        drop.claim(1, testRoot, _noProof());
    }

    // ------------------------------------------------------------------ claim: bitmap and records

    function test_Claim_BitmapPacks256IndicesPerWord() public {
        vm.warp(UNLOCK_AT);
        uint256[6] memory indices = [uint256(0), 1, 255, 256, 511, 512];
        for (uint256 i; i < indices.length; ++i) {
            _assertUnclaimed(indices[i]);
        }
        _claimAs(alice, 0);
        _claimAs(alice, 255);
        _claimAs(bob, 256);

        assertTrue(drop.isClaimed(0));
        assertFalse(drop.isClaimed(1));
        assertFalse(drop.isClaimed(254));
        assertTrue(drop.isClaimed(255));
        assertTrue(drop.isClaimed(256));
        assertFalse(drop.isClaimed(257));
        assertFalse(drop.isClaimed(511));
        assertFalse(drop.isClaimed(512));

        // Storage: slot 0 is ReentrancyGuard's status, slot 1 the bitmap mapping, slot 2 the records.
        bytes32 word0 = vm.load(address(drop), keccak256(abi.encode(uint256(0), uint256(1))));
        bytes32 word1 = vm.load(address(drop), keccak256(abi.encode(uint256(1), uint256(1))));
        assertEq(uint256(word0), (uint256(1) << 255) | 1, "indices 0 and 255 share word 0");
        assertEq(uint256(word1), 1, "index 256 is bit 0 of word 1");
    }

    function test_Claim_WorksAtTheLargestIndex() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, type(uint256).max);
        _assertClaimed(type(uint256).max, alice, _leaf(type(uint256).max), UNLOCK_AT);
        _assertUnclaimed(type(uint256).max - 1);
        _assertUnclaimed(0);
    }

    function testFuzz_Claim_TouchesOnlyItsOwnIndex(uint256 index, uint256 other) public {
        vm.assume(index != other);
        vm.warp(UNLOCK_AT + 1);
        _claimAs(alice, index);
        _assertClaimed(index, alice, _leaf(index), UNLOCK_AT + 1);
        _assertUnclaimed(other);
        _claimAs(bob, other);
        _assertClaimed(other, bob, _leaf(other), UNLOCK_AT + 1);
        _assertClaimed(index, alice, _leaf(index), UNLOCK_AT + 1);
    }

    function test_Claim_RecordsSurviveExpiry() public {
        vm.warp(UNLOCK_AT + 42);
        _claimAs(alice, 11);
        vm.warp(EXPIRES_AT + 30 days);
        _assertClaimed(11, alice, _leaf(11), UNLOCK_AT + 42);
    }

    function test_Claim_IsNotPayable() public {
        vm.warp(UNLOCK_AT);
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) =
            address(drop).call{value: 1 wei}(abi.encodeCall(TimeLockMerkleDropH13.claim, (0, _leaf(0), _proof(0))));
        assertFalse(ok, "claim must refuse ETH");
        _assertUnclaimed(0);
    }

    // ------------------------------------------------------------------ ETH in

    function test_Receive_AcceptsEthAndEmits() public {
        vm.deal(alice, 3 ether);
        vm.expectEmit(true, true, true, true, address(drop));
        emit EthReceived(alice, 2 ether);
        vm.prank(alice);
        (bool ok,) = address(drop).call{value: 2 ether}("");
        assertTrue(ok);
        assertEq(address(drop).balance, 2 ether);
    }

    function test_Claim_NeverMovesEth() public {
        vm.deal(address(drop), 5 ether);
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 0);
        _claimAs(bob, 1);
        assertEq(address(drop).balance, 5 ether);
        assertEq(alice.balance, 0);
        assertEq(bob.balance, 0);
    }

    // ------------------------------------------------------------------ sweepAfterExpiry

    function test_Sweep_RevertsForOwnerOneSecondBeforeExpiry() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));
        assertEq(address(drop).balance, 1 ether);
    }

    function test_Sweep_RevertsForOwnerBeforeUnlockAndDuringWindow() public {
        vm.deal(address(drop), 1 ether);
        uint256[3] memory times = [uint256(1), UNLOCK_AT - 1, UNLOCK_AT];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            vm.expectRevert(TimeLockMerkleDropH13.NotYetExpired.selector);
            vm.prank(OWNER);
            drop.sweepAfterExpiry(payable(bob));
        }
        assertEq(address(drop).balance, 1 ether);
    }

    function test_Sweep_SucceedsForOwnerExactlyAtExpiry() public {
        vm.deal(address(drop), 1.5 ether);
        vm.warp(EXPIRES_AT);
        vm.expectEmit(true, true, true, true, address(drop));
        emit SweptAfterExpiry(bob, 1.5 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));
        assertEq(address(drop).balance, 0);
        assertEq(bob.balance, 1.5 ether);
    }

    function test_Sweep_CanBeRepeatedForLaterDeposits() public {
        vm.warp(EXPIRES_AT + 1 days);
        vm.deal(address(drop), 1 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));
        vm.deal(address(drop), 2 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(OWNER));
        assertEq(bob.balance, 1 ether);
        assertEq(OWNER.balance, 2 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_Sweep_OfEmptyContractSucceedsAndSendsNothing() public {
        vm.warp(EXPIRES_AT);
        vm.expectEmit(true, true, true, true, address(drop));
        emit SweptAfterExpiry(bob, 0);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));
        assertEq(bob.balance, 0);
    }

    function test_Sweep_RevertsForNonOwner_BeforeAndAfterExpiry() public {
        vm.deal(address(drop), 1 ether);
        uint256[4] memory times = [UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT, EXPIRES_AT + 365 days];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            vm.expectRevert(TimeLockMerkleDropH13.NotOwner.selector);
            vm.prank(alice);
            drop.sweepAfterExpiry(payable(alice));
        }
        // The deployer has no power either.
        vm.expectRevert(TimeLockMerkleDropH13.NotOwner.selector);
        drop.sweepAfterExpiry(payable(address(this)));
        assertEq(address(drop).balance, 1 ether);
    }

    function testFuzz_Sweep_OnlyOwnerOnlyFromExpiry(address caller, uint256 timestamp, uint96 balance) public {
        address payable to = payable(makeAddr("sweep recipient"));
        vm.deal(address(drop), balance);
        vm.warp(timestamp);
        if (caller != OWNER) {
            vm.expectRevert(TimeLockMerkleDropH13.NotOwner.selector);
        } else if (timestamp < EXPIRES_AT) {
            vm.expectRevert(TimeLockMerkleDropH13.NotYetExpired.selector);
        }
        vm.prank(caller);
        drop.sweepAfterExpiry(to);
        bool swept = caller == OWNER && timestamp >= EXPIRES_AT;
        assertEq(to.balance, swept ? balance : 0);
        assertEq(address(drop).balance, swept ? 0 : balance);
    }

    function testFuzz_Sweep_OwnerGatedByTime(uint256 timestamp, uint96 balance) public {
        vm.deal(address(drop), balance);
        vm.warp(timestamp);
        if (timestamp < EXPIRES_AT) vm.expectRevert(TimeLockMerkleDropH13.NotYetExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));
        assertEq(bob.balance, timestamp < EXPIRES_AT ? 0 : balance);
    }

    function test_Sweep_RevertsForZeroRecipient() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.ZeroAddress.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(0)));
        assertEq(address(drop).balance, 1 ether);
    }

    /// @dev Paying the drop itself would move nothing and still announce a sweep.
    function test_Sweep_RevertsWhenRecipientIsTheDropItself_NoEventNoMove() public {
        vm.deal(address(production), 1 ether);
        vm.warp(EXPIRES_AT);
        bytes memory sweepToSelf =
            abi.encodeCall(TimeLockMerkleDropH13.sweepAfterExpiry, (payable(address(production))));
        vm.recordLogs();
        vm.prank(OWNER);
        (bool ok, bytes memory data) = address(production).call(sweepToSelf);
        assertFalse(ok, "sweeping to the drop itself must revert");
        assertEq(data, abi.encodeWithSelector(TimeLockMerkleDropH13.SweepToSelf.selector));
        assertEq(vm.getRecordedLogs().length, 0, "neither SweptAfterExpiry nor EthReceived");
        assertEq(address(production).balance, 1 ether);

        vm.prank(OWNER);
        production.sweepAfterExpiry(payable(bob));
        assertEq(bob.balance, 1 ether);
        assertEq(address(production).balance, 0);
    }

    function test_Sweep_CheckOrder_CallerAndTimeBeforeRecipient() public {
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.NotOwner.selector);
        vm.prank(alice);
        drop.sweepAfterExpiry(payable(address(drop)));
        vm.expectRevert(TimeLockMerkleDropH13.NotOwner.selector);
        vm.prank(alice);
        drop.sweepAfterExpiry(payable(address(0)));

        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(drop)));
        vm.expectRevert(TimeLockMerkleDropH13.NotYetExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(0)));
    }

    function test_Sweep_RevertsWhenRecipientRefuses_ThenAnotherRecipientWorks() public {
        RejectingRecipient rejecting = new RejectingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.SweepFailed.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(rejecting)));
        assertEq(address(drop).balance, 1 ether, "a refused sweep must leave the balance");

        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));
        assertEq(bob.balance, 1 ether);
    }

    function test_Sweep_ReentrantCallIsBlockedByReentrancyGuard() public {
        // Give the owner address code that re-enters while it is being paid.
        vm.etch(OWNER, address(new ReenteringOwner()).code);
        ReenteringOwner reentering = ReenteringOwner(payable(OWNER));
        reentering.setTarget(drop);
        vm.deal(address(drop), 4 ether);
        vm.warp(EXPIRES_AT);

        reentering.sweepToSelf();

        assertEq(reentering.reentries(), 1, "the owner did call back");
        assertFalse(reentering.innerSucceeded(), "the inner sweep must fail");
        assertEq(
            reentering.innerRevertData(), abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector)
        );
        assertEq(OWNER.balance, 4 ether, "paid exactly once");
        assertEq(address(drop).balance, 0);
    }

    function test_Sweep_DoesNotTouchClaimRecords() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 2);
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));
        _assertClaimed(2, alice, _leaf(2), UNLOCK_AT);
    }

    // ------------------------------------------------------------------ no other surface

    function _isKnownSelector(bytes4 selector) internal view returns (bool) {
        bytes4[14] memory known = [
            drop.DROP_HOUR.selector,
            drop.UNLOCK_AT.selector,
            drop.EXPIRES_AT.selector,
            drop.MERKLE_ROOT.selector,
            drop.OWNER.selector,
            drop.owner.selector,
            drop.symbol.selector,
            drop.totalSupply.selector,
            drop.isWindowOpen.selector,
            drop.isClaimed.selector,
            drop.claimRecord.selector,
            drop.verifyLeaf.selector,
            drop.claim.selector,
            drop.sweepAfterExpiry.selector
        ];
        for (uint256 i; i < known.length; ++i) {
            if (known[i] == selector) return true;
        }
        return false;
    }

    function test_NoPauseUpgradeMintOrOwnershipFunctions() public {
        vm.warp(EXPIRES_AT);
        bytes[9] memory calls = [
            abi.encodeWithSignature("pause()"),
            abi.encodeWithSignature("unpause()"),
            abi.encodeWithSignature("paused()"),
            abi.encodeWithSignature("upgradeTo(address)", address(this)),
            abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(this), ""),
            abi.encodeWithSignature("mint(address,uint256)", address(this), 1),
            abi.encodeWithSignature("transferOwnership(address)", address(this)),
            abi.encodeWithSignature("renounceOwnership()"),
            abi.encodeWithSignature("setMerkleRoot(bytes32)", bytes32(uint256(1)))
        ];
        for (uint256 i; i < calls.length; ++i) {
            vm.prank(OWNER);
            (bool ok,) = address(production).call(calls[i]);
            assertFalse(ok, "function must not exist");
        }
        assertEq(production.owner(), OWNER);
    }

    function testFuzz_UnknownSelectorsRevert(bytes4 selector, bytes calldata data, address caller) public {
        vm.assume(!_isKnownSelector(selector));
        vm.warp(EXPIRES_AT);
        vm.prank(caller);
        (bool ok,) = address(production).call(bytes.concat(selector, data));
        assertFalse(ok, "there is no fallback");
    }

    function test_Runtime_HasNoDelegatecallCallcodeOrSelfdestruct() public view {
        bytes memory code = address(production).code;
        assertGt(code.length, 0);
        assertLe(code.length, 24_576);
        bool reachable = true;
        for (uint256 j; j < code.length; ++j) {
            uint8 op = uint8(code[j]);
            if (op == 0x5b) reachable = true;
            if (op >= 0x60 && op <= 0x7f) {
                j += op - 0x5f;
                continue;
            }
            if (reachable) assertTrue(op != 0xf4 && op != 0xf2 && op != 0xff, "forbidden opcode");
            if (op == 0x00 || op == 0x56 || op == 0xf3 || op == 0xfd || op == 0xfe || op == 0xff) reachable = false;
        }
    }
}
