# llm-inspect

Rust のワークスペース。クレートは `crates/` 配下の `llm-inspect`(本体)、`llm-inspect-cli`、`llm-inspect-server`、`llm-inspect-wasm`。

## 検証

CI と同じ順で実行する。

- `cargo fmt --all --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features`
- `cargo doc --workspace --no-deps`
- `cargo build -p llm-inspect --target wasm32-unknown-unknown`: 本体クレートは wasm でもビルドできる状態を保つ。

`demo/pkg` は `wasm-pack` の生成物なので手で編集しない。
