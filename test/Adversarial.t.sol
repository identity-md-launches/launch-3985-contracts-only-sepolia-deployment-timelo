// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {TreeDropBase} from "./TreeDropBase.sol";
import {WalletGas} from "./WalletGas.sol";

/// @dev Does real work with the ETH it is sent, so it needs far more than a 2300 gas stipend.
contract WorkingRecipient {
    event Booked(uint256 entry, uint256 amount);

    uint256[] public entries;

    receive() external payable {
        for (uint256 i; i < 5; ++i) {
            entries.push(msg.value + i);
        }
        emit Booked(entries.length, msg.value);
    }
}

/// @dev Sends half of what it is paid straight back while the sweep is still running.
contract RefundingRecipient {
    receive() external payable {
        (bool ok,) = msg.sender.call{value: msg.value / 2}("");
        require(ok, "refund refused");
    }
}

/// @dev Not the owner: tries to sweep and to claim while it is being paid, and keeps both answers.
contract ProbingRecipient {
    bytes public sweepAnswer;
    bytes public claimAnswer;
    bool public anySucceeded;

    receive() external payable {
        bool ok;
        (ok, sweepAnswer) =
            msg.sender.call(abi.encodeCall(TimeLockMerkleDropH13.sweepAfterExpiry, (payable(address(this)))));
        anySucceeded = ok;
        (ok, claimAnswer) =
            msg.sender.call(abi.encodeCall(TimeLockMerkleDropH13.claim, (1, bytes32(0), new bytes32[](0))));
        anySucceeded = anySucceeded || ok;
    }
}

/// @dev Refuses with a long reason: the sweep must still answer with its own error.
contract LoudRejectingRecipient {
    receive() external payable {
        bytes memory reason = new bytes(4096);
        assembly {
            revert(add(reason, 32), mload(reason))
        }
    }
}

/// @dev Pushes ETH into an address without calling it.
contract ForceFeeder {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @notice Inputs the first suites leave out: a wallet's gas, hostile sweep recipients, ETH that
/// never passed through `receive`, malformed calldata, and trees of every size.
contract TimeLockMerkleDropH13AdversarialTest is TreeDropBase, WalletGas {
    function setUp() public {
        drop = _deployPatchedDrop();
    }

    function _sweepTo(address to) internal {
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(to));
    }

    function _guardStatus() internal view returns (uint256) {
        return uint256(vm.load(address(drop), bytes32(0)));
    }

    // ------------------------------------------------------------------ a wallet's gas

    function test_WalletGas_ClaimOnAFreshWord() public {
        vm.warp(UNLOCK_AT);
        assertSameAtWalletGas(
            recipients[3], address(drop), abi.encodeCall(TimeLockMerkleDropH13.claim, (3, leaves[3], _proof(3)))
        );
    }

    function test_WalletGas_ClaimOnAUsedWord() public {
        vm.warp(UNLOCK_AT);
        vm.prank(recipients[0]);
        drop.claim(0, leaves[0], _proof(0));
        assertSameAtWalletGas(
            recipients[3], address(drop), abi.encodeCall(TimeLockMerkleDropH13.claim, (3, leaves[3], _proof(3)))
        );
    }

    function test_WalletGas_Deposit() public {
        vm.deal(alice, 1 ether);
        assertSameAtWalletGas(alice, address(drop), 1 ether, "");
    }

    function test_WalletGas_SweepToAnAccount() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(
            OWNER, address(drop), abi.encodeCall(TimeLockMerkleDropH13.sweepAfterExpiry, (payable(bob)))
        );
    }

    /// @dev `sweepAfterExpiry` catches a failed call. Running short inside the recipient must revert
    /// the sweep, not leave it successful with the ETH still here or the recipient's work undone.
    function test_WalletGas_SweepToAContractThatNeedsGas() public {
        WorkingRecipient working = new WorkingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        bytes memory data = abi.encodeCall(TimeLockMerkleDropH13.sweepAfterExpiry, (payable(address(working))));
        assertSameAtWalletGas(OWNER, address(drop), data);
    }

    /// @dev At any gas limit the sweep either pays everything or changes nothing.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_Sweep_IsAllOrNothingAtAnyGas(uint256 gasLimit) public {
        WorkingRecipient working = new WorkingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        gasLimit = bound(gasLimit, 0, 400_000);
        vm.prank(OWNER);
        (bool ok,) = address(drop).call{gas: gasLimit}(
            abi.encodeCall(TimeLockMerkleDropH13.sweepAfterExpiry, (payable(address(working))))
        );
        assertEq(address(drop).balance, ok ? 0 : 1 ether, "drop balance");
        assertEq(address(working).balance, ok ? 1 ether : 0, "recipient balance");
        assertEq(_guardStatus(), 1, "guard must be released");
    }

    // ------------------------------------------------------------------ hostile sweep recipients

    function test_Sweep_EthSentBackDuringTheSweepStaysSweepable() public {
        RefundingRecipient refunding = new RefundingRecipient();
        vm.deal(address(drop), 4 ether);
        vm.warp(EXPIRES_AT);
        _sweepTo(address(refunding));
        assertEq(address(refunding).balance, 2 ether);
        assertEq(address(drop).balance, 2 ether);

        _sweepTo(bob);
        assertEq(bob.balance, 2 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_Sweep_RecipientCanNeitherSweepNorClaimWhileBeingPaid() public {
        ProbingRecipient probing = new ProbingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        _sweepTo(address(probing));
        assertFalse(probing.anySucceeded());
        assertEq(probing.sweepAnswer(), abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector));
        assertEq(probing.claimAnswer(), abi.encodeWithSelector(TimeLockMerkleDropH13.DropExpired.selector));
        assertEq(address(probing).balance, 1 ether);
        _assertUnclaimed(1);
    }

    function test_Sweep_RefusalWithALongReasonStillGivesSweepFailed() public {
        LoudRejectingRecipient loud = new LoudRejectingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.SweepFailed.selector);
        _sweepTo(address(loud));
        assertEq(address(drop).balance, 1 ether);
        assertEq(_guardStatus(), 1, "guard must be released");
    }

    /// @dev Naming the drop itself as recipient is an owner's mistake: refused, and it costs nothing.
    function test_Sweep_NamingTheDropItselfLosesNothing() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH13.SweepToSelf.selector);
        _sweepTo(address(drop));
        assertEq(address(drop).balance, 1 ether);
        assertEq(_guardStatus(), 1, "guard must be released");
        _sweepTo(bob);
        assertEq(bob.balance, 1 ether);
    }

    function test_Sweep_OwnerCheckComesBeforeTimeAndRecipientChecks() public {
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        vm.expectRevert(TimeLockMerkleDropH13.NotOwner.selector);
        drop.sweepAfterExpiry(payable(address(0)));

        // The zero recipient changes nothing about the time gate.
        vm.warp(EXPIRES_AT - 1);
        vm.prank(OWNER);
        vm.expectRevert(TimeLockMerkleDropH13.NotYetExpired.selector);
        drop.sweepAfterExpiry(payable(address(0)));
    }

    function test_Sweep_IsNotPayable() public {
        vm.deal(OWNER, 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        (bool ok,) =
            address(drop).call{value: 1}(abi.encodeCall(TimeLockMerkleDropH13.sweepAfterExpiry, (payable(bob))));
        assertFalse(ok);
        assertEq(bob.balance, 0);
    }

    // ------------------------------------------------------------------ ETH in, by every route

    function test_ForcedEthIsSweptWithTheRest() public {
        vm.deal(address(this), 3 ether);
        (bool ok,) = address(drop).call{value: 1 ether}("");
        assertTrue(ok);
        new ForceFeeder{value: 2 ether}(payable(address(drop)));
        assertEq(address(drop).balance, 3 ether);

        vm.warp(EXPIRES_AT);
        _sweepTo(bob);
        assertEq(bob.balance, 3 ether);
        assertEq(address(drop).balance, 0);
    }

    function testFuzz_DepositsAreAcceptedAtAnyTimeAndOpenNothing(uint256 timestamp, uint96 amount) public {
        vm.warp(timestamp);
        vm.deal(alice, amount);
        vm.prank(alice);
        (bool ok,) = address(drop).call{value: amount}("");
        assertTrue(ok);
        assertEq(address(drop).balance, amount);
        assertEq(drop.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
        _assertUnclaimed(0);
    }

    // ------------------------------------------------------------------ claim

    function test_Claim_EmitsOneEventWithTheBriefsSignatureAndTopics() public {
        vm.warp(EXPIRES_AT - 1);
        vm.recordLogs();
        vm.prank(recipients[5]);
        drop.claim(5, leaves[5], _proof(5));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(drop));
        assertEq(logs[0].topics.length, 4);
        assertEq(logs[0].topics[0], keccak256("DropClaimed(uint8,uint256,address,bytes32,uint64)"));
        assertEq(uint256(logs[0].topics[1]), 13);
        assertEq(uint256(logs[0].topics[2]), 5);
        assertEq(address(uint160(uint256(logs[0].topics[3]))), recipients[5]);
        assertEq(logs[0].data, abi.encode(leaves[5], EXPIRES_AT - 1));
    }

    /// @dev A refused claim, whatever refused it, writes no storage at all.
    function test_Claim_RefusalsWriteNothing() public {
        bytes32[] memory proof = _proof(2);
        uint256[4] memory times = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            vm.record();
            bytes32 leaf = i == 0 || i == 3 ? leaves[2] : leaves[3]; // right leaf outside, wrong leaf inside
            (bool ok,) = address(drop).call(abi.encodeCall(TimeLockMerkleDropH13.claim, (2, leaf, proof)));
            assertFalse(ok);
            (, bytes32[] memory writes) = vm.accesses(address(drop));
            assertEq(writes.length, 0);
        }
    }

    function test_Claim_OverlongProofIsInvalidNotAccepted() public {
        bytes32[] memory proof = _proof(0);
        bytes32[] memory long = new bytes32[](1000);
        for (uint256 i; i < proof.length; ++i) {
            long[i] = proof[i];
        }
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(0, leaves[0], long);
    }

    function test_MalformedCalldataIsRefused() public {
        vm.warp(UNLOCK_AT);
        bytes4 claim = TimeLockMerkleDropH13.claim.selector;
        bytes32 leaf = leaves[0];
        bytes[6] memory bad = [
            abi.encodePacked(claim), // no arguments
            abi.encodePacked(claim, uint256(0), leaf), // proof missing
            abi.encodePacked(claim, uint256(0), leaf, uint256(0x60)), // offset past the end
            abi.encodePacked(claim, uint256(0), leaf, type(uint256).max, uint256(0)), // absurd offset
            abi.encodePacked(claim, uint256(0), leaf, uint256(0x60), uint256(3)), // three elements, none sent
            abi.encodePacked(claim, uint256(0), leaf, uint256(0x60), type(uint256).max) // length overflow
        ];
        for (uint256 i; i < bad.length; ++i) {
            (bool ok, bytes memory answer) = address(drop).call(bad[i]);
            assertFalse(ok);
            assertEq(answer.length, 0, "refused by the decoder, before any rule");
        }
        _assertUnclaimed(0);

        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        (bool swept,) = address(drop)
            .call(abi.encodePacked(TimeLockMerkleDropH13.sweepAfterExpiry.selector, uint256(uint160(bob)) | (1 << 160)));
        assertFalse(swept, "an address with dirty upper bits");
        assertEq(address(drop).balance, 1 ether);
    }

    /// @dev The shortest proof there is, one sibling, is accepted: refusing the empty proof must not
    /// cost the smallest tree its claims.
    function test_Claim_OneSiblingIsEnough() public {
        bytes32[] memory pair = new bytes32[](2);
        pair[0] = _leafOf(0, alice);
        pair[1] = _leafOf(1, bob);
        (bytes32 root, bytes32[] memory proofOfAlice) = _rootAndProof(pair, 0);
        (, bytes32[] memory proofOfBob) = _rootAndProof(pair, 1);
        assertEq(proofOfAlice.length, 1);
        drop = _deployWithRoot(root);

        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(0, root, _noProof());

        vm.prank(alice);
        drop.claim(0, pair[0], proofOfAlice);
        _assertClaimed(0, alice, pair[0], UNLOCK_AT);
        vm.prank(bob);
        drop.claim(1, pair[1], proofOfBob);
        _assertClaimed(1, bob, pair[1], UNLOCK_AT);
    }

    /// @dev Trees of 2 to 128 leaves: each participant's own leaf and proof work once, at their own
    /// index, and nobody else's proof does. A tree of one leaf is left out: its only proof is empty,
    /// and the README tells the requester to rule such a tree out before launch.
    function testFuzz_Claim_TreesOfEverySize(uint256 seed, uint256 depth, uint256 who, uint256 base) public {
        depth = bound(depth, 1, 7);
        uint256 count = 1 << depth;
        who = bound(who, 0, count - 1);
        base = bound(base, 0, type(uint256).max - count);
        address claimant = address(uint160(uint256(keccak256(abi.encode(seed, who)))));
        bytes32[] memory tree = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            tree[i] = _leafOf(base + i, address(uint160(uint256(keccak256(abi.encode(seed, i))))));
        }
        (bytes32 root, bytes32[] memory proof) = _rootAndProof(tree, who);
        drop = _deployWithRoot(root);
        vm.warp(UNLOCK_AT + seed % 1 days);

        (, bytes32[] memory others) = _rootAndProof(tree, (who + 1) % count);
        vm.expectRevert(TimeLockMerkleDropH13.InvalidProof.selector);
        drop.claim(base + who, tree[who], others);
        vm.prank(claimant);
        drop.claim(base + who, tree[who], proof);
        _assertClaimed(base + who, claimant, tree[who], UNLOCK_AT + seed % 1 days);
        _assertUnclaimed(base + who + 1);

        vm.prank(claimant);
        vm.expectRevert(TimeLockMerkleDropH13.AlreadyClaimed.selector);
        drop.claim(base + who, tree[who], proof);
    }
}
