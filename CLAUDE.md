# telegraph

The Rust library that marshalyard's components share.

**Before you edit any file, however small the change, invoke the `marshalyard:change-code` skill.**
If you do not have it, follow the rules below.

## Checks

Run these before every commit:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

## Rules

- `main` changes only through a pull request. A person approves every merge.
- Each change also has a pull request in `marshalyard/docs` that adds an entry to
  `src/changes/telegraph.md`. The two link to each other; the docs one is merged second.
- `README.md` and `docs/` change in the same pull request as the code they describe.
- The pull request title starts with its kind: `feat:`, `fix:`, `docs:` or `chore:`. It sets the
  version, and merging releases it.
- A change in behaviour comes with a test.
- Only what two components need goes in here. What one needs stays in that component.
- Every component gets every dependency added here. Ask before adding one.
- A change that breaks a component says so, with `BREAKING CHANGE:` in the pull request.
- No AI attribution lines in commits or pull requests.

## Working

- One task per session. Write decisions into the documents, not only the conversation.
- Search before reading whole files.
