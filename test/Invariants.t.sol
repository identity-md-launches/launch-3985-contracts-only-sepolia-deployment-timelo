// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {DropTestBase} from "./DropTestBase.sol";

/// @dev Drives the drop with claims, deposits, sweeps and forward time jumps, and counts everything
/// that should never happen. It never reverts: each call that may fail is caught. The drop it is
/// given carries the test tree of `DropTestBase`, which the handler rebuilds to form valid claims.
contract DropHandler is DropTestBase {
    uint256 public constant INDEX_SPACE = 32;

    address[3] internal actors;
    address payable[2] internal sweepRecipients;

    uint256 public currentTime;
    uint256 public funded;
    uint256 public swept;

    mapping(uint256 index => bool claimed) public ghostClaimed;
    mapping(uint256 index => address claimant) public ghostClaimant;
    mapping(uint256 index => uint256 time) public ghostClaimedAt;
    uint256 public ghostClaimCount;

    uint256 public claimsOutsideWindow;
    uint256 public duplicateClaimsAccepted;
    uint256 public validClaimsRefused;
    uint256 public invalidClaimsAccepted;
    uint256 public sweepsBeforeExpiry;
    uint256 public sweepsByStranger;
    uint256 public ownerSweepsRefusedAfterExpiry;
    uint256 public selfSweepsAccepted;

    constructor(TimeLockMerkleDropH13 drop_) {
        drop = drop_;
        _buildTree();
        require(drop_.MERKLE_ROOT() == testRoot, "drop does not carry the test tree");
        actors = [makeAddr("actor-0"), makeAddr("actor-1"), makeAddr("actor-2")];
        sweepRecipients = [payable(makeAddr("sweep-0")), payable(makeAddr("sweep-1"))];
        currentTime = UNLOCK_AT - 2 hours;
    }

    modifier atCurrentTime() {
        vm.warp(currentTime);
        _;
    }

    function _windowOpen() internal view returns (bool) {
        return currentTime >= UNLOCK_AT && currentTime < EXPIRES_AT;
    }

    function advanceTime(uint256 delta) external {
        currentTime += bound(delta, 1, 6 hours);
        vm.warp(currentTime);
    }

    function jumpToBoundary(uint256 seed) external {
        uint256[4] memory boundaries = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        uint256 boundary = boundaries[seed % 4];
        if (boundary > currentTime) currentTime = boundary;
        vm.warp(currentTime);
    }

    function claim(uint256 indexSeed, uint256 actorSeed) external atCurrentTime {
        uint256 index = bound(indexSeed, 0, INDEX_SPACE - 1);
        address actor = actors[actorSeed % actors.length];
        bool shouldSucceed = _windowOpen() && !ghostClaimed[index];
        vm.prank(actor);
        try drop.claim(index, _leaf(index), _proof(index)) {
            if (!_windowOpen()) ++claimsOutsideWindow;
            if (ghostClaimed[index]) ++duplicateClaimsAccepted;
            ghostClaimed[index] = true;
            ghostClaimant[index] = actor;
            ghostClaimedAt[index] = currentTime;
            ++ghostClaimCount;
        } catch {
            if (shouldSucceed) ++validClaimsRefused;
        }
    }

    function claimWithWrongLeaf(uint256 indexSeed, bytes32 leaf) external atCurrentTime {
        uint256 index = bound(indexSeed, 0, INDEX_SPACE - 1);
        try drop.claim(index, leaf, new bytes32[](0)) {
            ++invalidClaimsAccepted;
        } catch {}
    }

    /// @dev The public root as "leaf" with an empty proof: what anyone can form without the tree.
    function claimWithRootAndNoProof(uint256 indexSeed, uint256 actorSeed) external atCurrentTime {
        uint256 index = bound(indexSeed, 0, INDEX_SPACE - 1);
        vm.prank(actors[actorSeed % actors.length]);
        try drop.claim(index, testRoot, new bytes32[](0)) {
            ++invalidClaimsAccepted;
        } catch {}
    }

    function fund(uint256 amount) external atCurrentTime {
        amount = bound(amount, 0, 1 ether);
        vm.deal(address(this), amount);
        (bool ok,) = address(drop).call{value: amount}("");
        require(ok, "deposit refused");
        funded += amount;
    }

    function sweepAsOwner(uint256 recipientSeed) external atCurrentTime {
        address payable to = sweepRecipients[recipientSeed % sweepRecipients.length];
        uint256 before = to.balance;
        vm.prank(OWNER);
        try drop.sweepAfterExpiry(to) {
            if (currentTime < EXPIRES_AT) ++sweepsBeforeExpiry;
            swept += to.balance - before;
        } catch {
            if (currentTime >= EXPIRES_AT) ++ownerSweepsRefusedAfterExpiry;
        }
    }

    function sweepToTheDropItself() external atCurrentTime {
        vm.prank(OWNER);
        try drop.sweepAfterExpiry(payable(address(drop))) {
            ++selfSweepsAccepted;
        } catch {}
    }

    function sweepAsStranger(uint256 actorSeed) external atCurrentTime {
        address actor = actors[actorSeed % actors.length];
        vm.prank(actor);
        try drop.sweepAfterExpiry(payable(actor)) {
            ++sweepsByStranger;
        } catch {}
    }
}

/// @notice Stateful fuzzing: whatever order claims, deposits, sweeps and time jumps come in.
contract TimeLockMerkleDropH13InvariantTest is DropTestBase {
    DropHandler internal handler;

    function setUp() public {
        drop = _deployPatchedDrop();
        handler = new DropHandler(drop);

        bytes4[] memory selectors = new bytes4[](9);
        selectors[0] = DropHandler.advanceTime.selector;
        selectors[1] = DropHandler.jumpToBoundary.selector;
        selectors[2] = DropHandler.claim.selector;
        selectors[3] = DropHandler.claimWithWrongLeaf.selector;
        selectors[4] = DropHandler.fund.selector;
        selectors[5] = DropHandler.sweepAsOwner.selector;
        selectors[6] = DropHandler.sweepAsStranger.selector;
        selectors[7] = DropHandler.claimWithRootAndNoProof.selector;
        selectors[8] = DropHandler.sweepToTheDropItself.selector;
        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// @dev Claims happen only inside the window, once per index, and only with a valid proof of
    /// at least one sibling: never with the root itself or any other value and an empty proof.
    function invariant_ClaimsFollowTheRules() public view {
        assertEq(handler.claimsOutsideWindow(), 0, "claim outside window");
        assertEq(handler.duplicateClaimsAccepted(), 0, "duplicate claim");
        assertEq(handler.invalidClaimsAccepted(), 0, "invalid proof accepted");
        assertEq(handler.validClaimsRefused(), 0, "valid claim refused");
    }

    /// @dev The bitmap and the records agree with every claim that was accepted, and nothing else.
    function invariant_BitmapAndRecordsMatchAcceptedClaims() public view {
        uint256 claimed;
        for (uint256 index; index < handler.INDEX_SPACE(); ++index) {
            (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
            if (handler.ghostClaimed(index)) {
                ++claimed;
                assertTrue(drop.isClaimed(index));
                assertEq(claimant, handler.ghostClaimant(index));
                assertEq(leaf, _leaf(index));
                assertEq(uint256(claimedAt), handler.ghostClaimedAt(index));
            } else {
                assertFalse(drop.isClaimed(index));
                assertEq(claimant, address(0));
                assertEq(leaf, bytes32(0));
                assertEq(claimedAt, 0);
            }
        }
        assertEq(claimed, handler.ghostClaimCount());
        assertFalse(drop.isClaimed(handler.INDEX_SPACE()));
    }

    /// @dev ETH only leaves through the owner's sweep, never before expiry, and none goes missing.
    function invariant_EthIsConservedAndLeavesOnlyAfterExpiry() public view {
        assertEq(address(drop).balance, handler.funded() - handler.swept(), "conservation");
        assertEq(handler.sweepsBeforeExpiry(), 0, "sweep before expiry");
        assertEq(handler.sweepsByStranger(), 0, "sweep by non-owner");
        assertEq(handler.ownerSweepsRefusedAfterExpiry(), 0, "owner sweep refused after expiry");
        assertEq(handler.selfSweepsAccepted(), 0, "sweep to the drop itself accepted");
        if (handler.currentTime() < EXPIRES_AT) assertEq(handler.swept(), 0, "ETH left before expiry");
    }

    /// @dev There is never a token supply.
    function invariant_TotalSupplyIsZero() public view {
        assertEq(drop.totalSupply(), 0);
        assertEq(drop.symbol(), "TLMD13");
    }
}
