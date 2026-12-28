# Contributing

Pull requests are welcome! If it's more than a fix, please open an issue first so we can agree on it before you spend time writing it.

## Contribution license

The software in this repository is offered under the [PolyForm Perimeter License 1.0.1](LICENSE) with [Additional Terms](ADDITIONAL_TERMS.md). The relay's wire crate is also built into the closed-source vrc-WiredExpressions client, so contributions need broader terms than the license gives back.

By submitting a contribution (a pull request, patch, or any other material) to this repository, you:

1. confirm that you wrote it, or otherwise have the right to submit it under these terms;
2. grant oblivius a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, reproduce, modify, distribute, sublicense and relicense your contribution, under any terms, including in proprietary software;
3. grant oblivius a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license under any patent claims you can license that your contribution would infringe, for the same uses.

You keep the copyright in your contribution.

## Checks

Every pull request must pass these:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

If you changed a dependency, update [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt) in the same commit:

```bash
cargo about generate --locked about.hbs -o THIRD-PARTY-NOTICES.txt
```

If you changed `ClientFrame` or `ServerFrame`, raise `WIRE_VERSION` in `crates/relay-wire`.

## Commit messages

`Area: what changed (why)`, several items joined with ` + `.
