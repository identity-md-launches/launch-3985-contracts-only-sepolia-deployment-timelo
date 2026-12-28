// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {TreeDropBase} from "./TreeDropBase.sol";

/// @dev Takes ETH only while `open`.
contract MoodyRecipient {
    bool public open = true;

    function setOpen(bool open_) external {
        open = open_;
    }

    receive() external payable {
        require(open, "closed");
    }
}

/// @dev Pushes ETH into an address without calling it.
contract Forcer {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @dev Sixteen participants, each with one leaf bound to one index. The indices sit on the edges of
/// bitmap words and at both ends of uint256. Every call states, from the brief's rules, the answer it
/// must get (success or one exact error); any other answer is kept as a violation.
contract TreeDropHandler is TreeDropBase {
    uint256 public constant SLOTS = 16;

    uint256[SLOTS] public indices;
    address[SLOTS] public participants;
    bytes32[] public slotLeaves;

    uint256 public time;
    MoodyRecipient public recipient = new MoodyRecipient();

    // What was accepted
    uint256 public accepted;
    uint256 public acceptedAtExpiry;
    mapping(uint256 slot => uint256) public claimedAt;

    // ETH, counted at the callers' side
    uint256 public moneyIn;
    uint256 public moneyOut;

    // What must stay empty
    string public violation;

    // Reached outcomes, so a unit test can show the handler gets to all of them
    mapping(bytes4 answer => uint256) public answers;
    uint256 public sweeps;

    constructor() {
        indices = [
            0,
            1,
            7,
            254,
            255,
            256,
            257,
            511,
            512,
            type(uint64).max,
            uint256(type(uint64).max) + 1,
            1 << 255,
            (1 << 255) + 256,
            type(uint256).max - 256,
            type(uint256).max - 1,
            type(uint256).max
        ];
        for (uint256 i; i < SLOTS; ++i) {
            participants[i] = makeAddr(string.concat("tree-participant-", vm.toString(i)));
            slotLeaves.push(_leafOf(indices[i], participants[i]));
        }
        (bytes32 root,) = _rootAndProof(slotLeaves, 0);
        drop = _deployWithRoot(root);
        time = UNLOCK_AT - 1 hours;
    }

    function dropAddress() external view returns (TimeLockMerkleDropH13) {
        return drop;
    }

    // ------------------------------------------------------------------ time

    function pass(uint256 delta) external {
        _moveTo(time + bound(delta, 1, 3 hours));
    }

    function toNextBoundary() external {
        uint256[4] memory edges = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        for (uint256 i; i < edges.length; ++i) {
            if (edges[i] > time) return _moveTo(edges[i]);
        }
    }

    function _moveTo(uint256 to) private {
        if (time < EXPIRES_AT && to >= EXPIRES_AT) acceptedAtExpiry = accepted;
        time = to;
    }

    // ------------------------------------------------------------------ claims

    function claimOwn(uint256 slot) public {
        slot %= SLOTS;
        bytes4 expected = claimedAt[slot] != 0 ? TimeLockMerkleDropH13.AlreadyClaimed.selector : bytes4(0);
        _claim(slot, slot, participants[slot], expected);
    }

    /// @dev A leaf with another leaf's proof.
    function claimWithAnothersProof(uint256 slot, uint256 other, address caller) public {
        slot %= SLOTS;
        other = (slot + bound(other, 1, SLOTS - 1)) % SLOTS;
        bytes4 expected = claimedAt[slot] != 0
            ? TimeLockMerkleDropH13.AlreadyClaimed.selector
            : TimeLockMerkleDropH13.InvalidProof.selector;
        _claim(slot, other, caller, expected);
    }

    function _claim(uint256 slot, uint256 proofSlot, address caller, bytes4 expectedInWindow) private {
        bytes4 expected = expectedInWindow;
        if (time < UNLOCK_AT) expected = TimeLockMerkleDropH13.NotYetUnlocked.selector;
        if (time >= EXPIRES_AT) expected = TimeLockMerkleDropH13.DropExpired.selector;
        (, bytes32[] memory proof) = _rootAndProof(slotLeaves, proofSlot);
        bool ok = _send(
            caller, abi.encodeCall(TimeLockMerkleDropH13.claim, (indices[slot], slotLeaves[slot], proof)), expected
        );
        if (ok) {
            ++accepted;
            claimedAt[slot] = time;
        }
    }

    /// @dev What anyone can form without the tree: its public root as the "leaf", and no proof.
    function claimRootWithoutProof(uint256 slot, address caller) public {
        slot %= SLOTS;
        bytes4 expected = claimedAt[slot] != 0
            ? TimeLockMerkleDropH13.AlreadyClaimed.selector
            : TimeLockMerkleDropH13.InvalidProof.selector;
        if (time < UNLOCK_AT) expected = TimeLockMerkleDropH13.NotYetUnlocked.selector;
        if (time >= EXPIRES_AT) expected = TimeLockMerkleDropH13.DropExpired.selector;
        bytes32 root = drop.MERKLE_ROOT();
        _send(caller, abi.encodeCall(TimeLockMerkleDropH13.claim, (indices[slot], root, _noProof())), expected);
    }

    // ------------------------------------------------------------------ ETH

    function deposit(uint256 amount) external {
        amount = bound(amount, 0, 10 ether);
        vm.deal(alice, amount);
        vm.warp(time);
        vm.prank(alice);
        (bool ok,) = address(drop).call{value: amount}("");
        if (!ok) violation = "a deposit was refused";
        moneyIn += amount;
    }

    function force(uint256 amount) external {
        amount = bound(amount, 0, 10 ether);
        vm.deal(address(this), amount);
        new Forcer{value: amount}(payable(address(drop)));
        moneyIn += amount;
    }

    function setRecipientMood(bool open) external {
        recipient.setOpen(open);
    }

    function sweep() public {
        bytes4 expected;
        if (time < EXPIRES_AT) expected = TimeLockMerkleDropH13.NotYetExpired.selector;
        else if (!recipient.open()) expected = TimeLockMerkleDropH13.SweepFailed.selector;
        uint256 before = address(recipient).balance;
        if (_send(OWNER, _sweepCall(address(recipient)), expected)) {
            ++sweeps;
            if (address(drop).balance != 0) violation = "a sweep left ETH behind";
        }
        moneyOut += address(recipient).balance - before;
    }

    function sweepToZero() external {
        _send(
            OWNER,
            _sweepCall(address(0)),
            time < EXPIRES_AT
                ? TimeLockMerkleDropH13.NotYetExpired.selector
                : TimeLockMerkleDropH13.ZeroAddress.selector
        );
    }

    function sweepToTheDrop() external {
        _send(
            OWNER,
            _sweepCall(address(drop)),
            time < EXPIRES_AT
                ? TimeLockMerkleDropH13.NotYetExpired.selector
                : TimeLockMerkleDropH13.SweepToSelf.selector
        );
    }

    function sweepAsStranger(address caller) external {
        if (caller == OWNER) caller = alice;
        _send(caller, _sweepCall(caller), TimeLockMerkleDropH13.NotOwner.selector);
    }

    function _sweepCall(address to) private pure returns (bytes memory) {
        return abi.encodeCall(TimeLockMerkleDropH13.sweepAfterExpiry, (payable(to)));
    }

    // ------------------------------------------------------------------ the one way in

    /// @param expected The error selector the call must fail with, or zero if it must succeed.
    function _send(address caller, bytes memory data, bytes4 expected) private returns (bool ok) {
        vm.warp(time);
        vm.prank(caller);
        bytes memory answer;
        (ok, answer) = address(drop).call(data);
        bytes4 got = ok ? bytes4(0) : bytes4(answer);
        ++answers[got];
        if (ok != (expected == 0)) violation = ok ? "a call that must fail succeeded" : "a call that must work failed";
        else if (got != expected) violation = "a call failed with the wrong error";
    }
}

/// @notice Random sequences over a tree of real leaves, checked after every call.
contract TimeLockMerkleDropH13TreeInvariantTest is TreeDropBase {
    TreeDropHandler internal handler;

    function setUp() public {
        handler = new TreeDropHandler();
        drop = handler.dropAddress();

        bytes4[] memory selectors = new bytes4[](13);
        selectors[0] = TreeDropHandler.pass.selector;
        selectors[1] = TreeDropHandler.toNextBoundary.selector;
        selectors[2] = TreeDropHandler.claimOwn.selector;
        selectors[3] = TreeDropHandler.claimWithAnothersProof.selector;
        selectors[4] = TreeDropHandler.deposit.selector;
        selectors[5] = TreeDropHandler.force.selector;
        selectors[6] = TreeDropHandler.setRecipientMood.selector;
        selectors[7] = TreeDropHandler.sweep.selector;
        selectors[8] = TreeDropHandler.sweepToZero.selector;
        selectors[9] = TreeDropHandler.sweepAsStranger.selector;
        // Twice, so that claims are common enough to repeat.
        selectors[10] = TreeDropHandler.claimOwn.selector;
        selectors[11] = TreeDropHandler.claimRootWithoutProof.selector;
        selectors[12] = TreeDropHandler.sweepToTheDrop.selector;
        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// @dev Every call got the answer the brief gives it, down to the error.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 100
    function invariant_EveryCallGetsTheAnswerTheBriefGivesIt() public view {
        assertEq(handler.violation(), "");
    }

    /// @dev All ETH that came in is either still here or with the recipient of a sweep, and until
    /// expiry all of it is still here.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 100
    function invariant_EthInEqualsEthHeldPlusEthSwept() public view {
        assertEq(address(drop).balance + handler.moneyOut(), handler.moneyIn());
        if (handler.time() < EXPIRES_AT) assertEq(address(drop).balance, handler.moneyIn());
    }

    /// @dev A record, once written, never changes, and an index nobody claimed has none.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 100
    function invariant_RecordsAreWrittenOnceForTheirOwnIndex() public view {
        for (uint256 slot; slot < handler.SLOTS(); ++slot) {
            uint256 at = handler.claimedAt(slot);
            if (at == 0) {
                _assertUnclaimed(handler.indices(slot));
            } else {
                assertTrue(at >= UNLOCK_AT && at < EXPIRES_AT, "recorded outside the window");
                _assertClaimed(handler.indices(slot), handler.participants(slot), handler.slotLeaves(slot), at);
            }
        }
    }

    /// @dev Exactly one bit is set per accepted claim across the words in play: no claim marks a
    /// neighbour. The bitmap is at storage slot 1.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 100
    function invariant_OneBitPerAcceptedClaim() public view {
        uint256 bits;
        for (uint256 slot; slot < handler.SLOTS(); ++slot) {
            uint256 word = handler.indices(slot) / 256;
            // Indices ascend, so a repeated word directly follows itself.
            if (slot != 0 && word == handler.indices(slot - 1) / 256) continue;
            uint256 value = uint256(vm.load(address(drop), keccak256(abi.encode(word, uint256(1)))));
            for (; value != 0; value &= value - 1) {
                ++bits;
            }
        }
        assertEq(bits, handler.accepted());
    }

    /// @dev An expired drop stays expired, the guard is never left engaged, and nothing moves the
    /// owner or the supply.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 100
    function invariant_ExpiryIsFinalAndNothingElseMoves() public {
        vm.warp(handler.time());
        if (handler.time() >= EXPIRES_AT) {
            assertFalse(drop.isWindowOpen());
            assertEq(handler.accepted(), handler.acceptedAtExpiry(), "claimed after expiry");
        }
        assertEq(uint256(vm.load(address(drop), bytes32(0))), 1, "guard left engaged");
        assertEq(drop.owner(), OWNER);
        assertEq(drop.totalSupply(), 0);
    }

    /// @dev The invariants would hold for a handler that never got anywhere. This walks it through
    /// one sequence and shows that it reaches every answer the contract can give.
    function test_HandlerReachesEveryAnswer() public {
        handler.deposit(1 ether);
        handler.force(2 ether);
        handler.claimOwn(0);
        handler.sweep();
        handler.toNextBoundary();
        handler.toNextBoundary();
        assertEq(handler.time(), UNLOCK_AT);
        for (uint256 slot; slot < handler.SLOTS(); ++slot) {
            handler.claimWithAnothersProof(slot, slot, bob);
            handler.claimRootWithoutProof(slot, bob);
            handler.claimOwn(slot);
            handler.claimOwn(slot);
        }
        handler.toNextBoundary();
        handler.toNextBoundary();
        assertEq(handler.time(), EXPIRES_AT);
        handler.claimOwn(0);
        handler.sweepAsStranger(OWNER);
        handler.sweepToZero();
        handler.sweepToTheDrop();
        handler.setRecipientMood(false);
        handler.sweep();
        handler.setRecipientMood(true);
        handler.sweep();

        assertEq(handler.accepted(), 16);
        assertEq(handler.sweeps(), 1);
        assertEq(handler.moneyOut(), 3 ether);
        bytes4[9] memory errors = [
            TimeLockMerkleDropH13.NotYetUnlocked.selector,
            TimeLockMerkleDropH13.DropExpired.selector,
            TimeLockMerkleDropH13.AlreadyClaimed.selector,
            TimeLockMerkleDropH13.InvalidProof.selector,
            TimeLockMerkleDropH13.NotOwner.selector,
            TimeLockMerkleDropH13.NotYetExpired.selector,
            TimeLockMerkleDropH13.ZeroAddress.selector,
            TimeLockMerkleDropH13.SweepToSelf.selector,
            TimeLockMerkleDropH13.SweepFailed.selector
        ];
        for (uint256 i; i < errors.length; ++i) {
            assertGt(handler.answers(errors[i]), 0, "an error was never reached");
        }

        invariant_EveryCallGetsTheAnswerTheBriefGivesIt();
        invariant_EthInEqualsEthHeldPlusEthSwept();
        invariant_RecordsAreWrittenOnceForTheirOwnIndex();
        invariant_OneBitPerAcceptedClaim();
        invariant_ExpiryIsFinalAndNothingElseMoves();
    }
}
