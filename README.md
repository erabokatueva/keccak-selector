# keccak-selector

Turn a human-readable signature into the 4-byte selector that calldata actually
uses. Everything runs locally against a small Keccak-256 implementation: no node,
no RPC, no network access.

```
$ cargo run --quiet -- "transfer(address,uint256)"
0xa9059cbb  transfer(address,uint256)
```

## Quick start

```
git clone https://github.com/erabokatueva/keccak-selector
cd keccak-selector
cargo build --release
./target/release/selector "balanceOf(address)"
```

Several signatures in one call work too:

```
$ ./target/release/selector "transfer(address,uint256)" "approve(address,uint)"
0xa9059cbb  transfer(address,uint256)
0x095ea7b3  approve(address,uint256)
```

## Canonical form

Selectors are hashed over the canonical signature, not the text you typed:

- whitespace around the name, the commas and the types is dropped
- `uint` becomes `uint256`, `int` becomes `int256`, `byte` becomes `bytes1`
- array suffixes such as `[]` and `[4]` are kept as written

So `approve(address,uint)` and `approve( address , uint256 )` hash to the same
four bytes.

## Options

| Flag | Meaning |
| --- | --- |
| `--json` | print a JSON object instead of the aligned text form |
| `--file <path>` | read one signature per line, `#` starts a comment |
| `--help` | print usage and exit zero |

## Batch input

`--file` streams the list through a `BufReader`, so a large signature dump does
not have to fit in memory at once. Blank lines and comment lines are skipped.

```
$ cat selectors.txt
# erc20
transfer(address,uint256)
approve(address,uint256)

$ ./target/release/selector --file selectors.txt --json
{"selectors":[{"signature":"transfer(address,uint256)","selector":"0xa9059cbb"},{"signature":"approve(address,uint256)","selector":"0x095ea7b3"}]}
```

## How it works

`src/keccak.rs` implements the Keccak-f[1600] permutation with the original
`0x01` padding Ethereum uses. `src/selector.rs` parses and normalizes
signatures, hashes the canonical string and keeps the first four bytes.
`src/main.rs` is a thin argument parser on top of those two modules.

## Tests

```
cargo test
```

The suite pins the empty-input Keccak vector, the `transfer` selector, alias
expansion and the rejection paths for malformed signatures.

## Limits

Only the canonical string is hashed, so tuple and struct type names are not
resolved. Parameter types are checked for shape, not against the full Solidity
type list.
