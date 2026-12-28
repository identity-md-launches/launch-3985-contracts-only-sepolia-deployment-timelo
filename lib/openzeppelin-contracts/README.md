# OpenZeppelin Contracts (vendored subset)

Source: npm package `@openzeppelin/contracts` version **5.4.0**
(`https://registry.npmjs.org/@openzeppelin/contracts/-/contracts-5.4.0.tgz`,
sha256 `4e4d51f18935b32f0c877bf666ac37f5e5a98e75f03e7a77eb7569f84701f680`).

Only the three files `TimeLockMerkleDropH13` compiles against are vendored, byte for byte and at
their upstream paths:

- `contracts/utils/ReentrancyGuard.sol`
- `contracts/utils/cryptography/MerkleProof.sol`
- `contracts/utils/cryptography/Hashes.sol` (imported by `MerkleProof.sol`)

They are ordinary files, not a git submodule, so the project builds with no network.
Licence: MIT, see `LICENSE`.
