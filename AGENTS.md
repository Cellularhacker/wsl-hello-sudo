# AGENTS.md

Instructions for coding agents and contributors. This file is plain Markdown and self-contained: if your tool does not load it automatically, paste it into the conversation.

## What this is

A fork of [lzlrd/wsl-hello-sudo](https://github.com/lzlrd/wsl-hello-sudo) that carries security and feature patches. It lets Linux applications in WSL authenticate through Windows Hello.

- `wsl_hello_pam/`: the PAM module (`pam_wsl_hello.so`), built on Linux.
- `win_hello_bridge/`: the Windows program (`WindowsHelloBridge.exe`) that calls Windows Hello.
- `install.sh`, `pam-config`: installation and PAM configuration.

Plans, the patch list and the upstream sync procedure are in [wsl-hello-sudo-meta](https://github.com/Cellularhacker/wsl-hello-sudo-meta).

## Branches

- `main`: this fork's patched code, and the default branch. Change it only through pull requests.
- `master`: a mirror of `upstream/master`. Never commit to it.
- Start work for this fork from `main`. Start work intended for upstream from `master`, so that fork-only files (`AGENTS.md`, `CLAUDE.md`, the `.gitignore` additions) stay out of it.
- Never push to `upstream`.

## Build and check

Linux needs `libpam0g-dev`, a C compiler, `make` and Perl (OpenSSL is built from source).

```sh
cargo build --locked --release -p wsl_hello_pam
cargo test --locked -p wsl_hello_pam
cargo clippy --locked -p wsl_hello_pam -- -D warnings
shellcheck install.sh
```

Check the Windows program from Linux (this does not link it):

```sh
rustup target add x86_64-pc-windows-msvc
cargo clippy --locked --target x86_64-pc-windows-msvc -p win_hello_bridge -- -D warnings
```

`make` builds both parts, and needs `cargo.exe` on the Windows side. CI builds x86_64 and AArch64.

CodeQL scans only the GitHub Actions workflows, because its Rust analysis did not finish on this repository. For Rust, rely on clippy, the tests and review.

## Rules for changes

- This code decides whether `sudo` succeeds. Every error path must deny authentication; only a verified signature may return `PAM_SUCCESS`.
- Do not run `install.sh` or edit `/etc/pam.d` on someone's machine without their explicit approval. A mistake can lock them out of `sudo`.
- Do not change the credential name (`pam_wsl_hello_<user>`), the paths under `/etc/pam_wsl_hello/`, or the bridge's exit codes without a migration path. Existing installations depend on them.
- A successful build does not prove that authentication works. Say which paths you ran, and whether Windows Hello itself was exercised.
- Keep the difference from upstream small: no unrelated reformatting or renaming.
- Never commit keys, tokens, personal paths or host names.
- Do not describe an unfixed vulnerability in a public issue, commit or pull request.

## Commits

Use `type(scope): description`. Do not add tool-generated trailers or session links.
