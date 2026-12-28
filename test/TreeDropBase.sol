// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH13} from "../src/TimeLockMerkleDropH13.sol";
import {DropTestBase} from "./DropTestBase.sol";

/// @notice Runs the compiled runtime code of `TimeLockMerkleDropH13` over a tree the test knows.
///
/// The leaves under the production root are not in this repository. The only pair that can be formed
/// for it without them is the root itself with an empty proof, which is no participant's claim (it
/// is reported as a finding), so the suites built on this base never use it as a valid claim: they
/// put the root of their own tree in the runtime code and claim with real leaves and proofs.
abstract contract TreeDropBase is DropTestBase {
    function _deployWithRoot(bytes32 root) internal returns (TimeLockMerkleDropH13 deployed) {
        deployed = new TimeLockMerkleDropH13();
        bytes memory code = address(deployed).code;
        bytes32 from = MERKLE_ROOT;
        uint256 replaced;
        for (uint256 i = 32; i <= code.length; ++i) {
            assembly ("memory-safe") {
                let at := add(code, i)
                if eq(mload(at), from) {
                    mstore(at, root)
                    replaced := add(replaced, 1)
                }
            }
        }
        require(replaced != 0, "production root not found in the runtime code");
        vm.etch(address(deployed), code);
        require(deployed.MERKLE_ROOT() == root, "test root is not in force");
    }

    /// @dev Double-hashed leaf over (hour, index, recipient), as StandardMerkleTree hashes one.
    function _leafOf(uint256 index, address recipient) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(DROP_HOUR, index, recipient))));
    }
}
