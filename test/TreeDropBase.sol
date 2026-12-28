// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {DropTestBase} from "./DropTestBase.sol";

/// @notice Runs the compiled runtime code of `TimeLockMerkleDropH13` over any tree a test builds.
///
/// `DropTestBase` does this for its one eight-leaf tree. The suites built on this base also need
/// trees of other sizes and with other indices in their leaves.
abstract contract TreeDropBase is DropTestBase {
    function _deployWithRoot(bytes32 root) internal returns (TimeLockMerkleDropH13 deployed) {
        deployed = new TimeLockMerkleDropH13();
        require(
            _replaceRoot(address(deployed), MERKLE_ROOT, root) != 0, "production root not found in the runtime code"
        );
        require(deployed.MERKLE_ROOT() == root, "test root is not in force");
    }

    /// @dev Double-hashed leaf over (hour, index, recipient), as StandardMerkleTree hashes one.
    function _leafOf(uint256 index, address recipient) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(DROP_HOUR, index, recipient))));
    }
}
