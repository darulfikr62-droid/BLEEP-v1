# BLEEP Token Tutorial

This tutorial covers local wallet creation and recovery, account funding, and a signed transfer using the BLEEP CLI.

## Prerequisites

- A BLEEP node running and listening on port `8545` for local development.
- `cargo` installed to build and run the CLI, plus `curl` and `jq` for optional read-only RPC checks.
- A server-issued `BLEEP_JWT_TOKEN` for write requests such as transfers.

The CLI defaults to `http://127.0.0.1:8545`. Set `BLEEP_RPC` to change the endpoint. Cleartext HTTP is permitted only for localhost/loopback; remote RPC endpoints must use HTTPS. The CLI disables redirects on requests that carry bearer credentials.

## 1. Create or restore a wallet

Create a BIP-39-backed version-2 SLH-DSA wallet:

```bash
cargo run -p bleep-cli -- wallet create
```

The CLI stores an encrypted signing key in `~/.bleep/wallets.json`, prompts for a password without echo, and displays the recovery phrase once. New wallet passwords must contain at least 12 characters. Back up the phrase offline; it is not stored in the wallet file.

To restore, use hidden prompts:

```bash
cargo run -p bleep-cli -- wallet import
```

To feed recovery material through stdin without placing it in command arguments or the environment, use Bash's silent `read` built-in:

```bash
IFS= read -r -s -p "Recovery phrase: " RECOVERY_PHRASE; printf '\n'
IFS= read -r -s -p "BIP-39 passphrase (blank if none): " BIP39_PASSPHRASE; printf '\n'
printf '%s\n%s\n' "$RECOVERY_PHRASE" "$BIP39_PASSPHRASE" | \
  cargo run -p bleep-cli -- wallet import --stdin
unset RECOVERY_PHRASE BIP39_PASSPHRASE
```

Stdin mode does not hide text typed directly into a terminal; Bash's `read -s` hides it. Avoid shell history, process arguments, environment variables, logs, or source files for recovery phrases. The optional BIP-39 passphrase is part of key derivation: using a different passphrase restores a different account.

New mnemonic wallets use canonical `BLEEP2` addresses (`BLEEP2` plus 40 lowercase hexadecimal characters). The separate `bleep-wallet-core` utility creates encrypted legacy `BLEEP1` signing wallets; it does not provide mnemonic recovery or network operations.

## 2. Check a balance

The CLI queries live node state and falls back to local RocksDB state if the node is unreachable:

```bash
cargo run -p bleep-cli -- wallet balance
```

A read-only RPC check is also available:

```bash
curl "${BLEEP_RPC:-http://127.0.0.1:8545}/rpc/state/BLEEP20000000000000000000000000000000000000000" | jq .
```

Balances are represented in 8-decimal base units (`100,000,000` base units per BLEEP); the CLI formats live balances as BLEEP.

## 3. Fund a development account

The faucet is disabled unless `BLEEP_FAUCET_ENABLED=true` is set on a development/test network. It is intended only for isolated development: it refuses direct credits when the RPC server is attached to a live consensus chain, and enforces per-address and per-IP cooldowns. Public testnet funding is not promised.

For a standalone development node with the faucet explicitly enabled, request a drip with a canonical address:

```bash
curl -X POST "${BLEEP_RPC:-http://127.0.0.1:8545}/faucet/BLEEP20000000000000000000000000000000000000000" | jq .
```

The configured drip is 10 BLEEP. A newly created CLI wallet also attempts a faucet request, but wallet creation succeeds even if the faucet is unavailable.

## 4. Submit a signed transfer

Use `tx send` to fetch the node's chain ID and account nonce, sign the transaction locally, and submit it through the authenticated RPC endpoint:

```bash
export BLEEP_JWT_TOKEN="<server-issued-session-token>"
cargo run -p bleep-cli -- tx send BLEEP20000000000000000000000000000000000000000 100000000
```

`tx send` takes a canonical recipient address and an integer amount in base units (the example is 1 BLEEP). The CLI unlocks the local wallet, validates the sender/key binding and transaction authorization, uses the chain ID reported by `/rpc/health`, and rejects a conflicting `BLEEP_CHAIN_ID` override. Obtain a session token through the target node's registration/login endpoints; `BLEEP_JWT_SECRET` is a node secret, not a CLI session token.

For unattended use, `BLEEP_WALLET_PASSWORD` can provide the wallet password, but environment variables may be visible to other processes and should only be used in a protected environment. The CLI does not follow redirects on authenticated requests.

Do not submit fabricated or unsigned JSON to `POST /rpc/tx`. Transaction signatures cover the chain ID, sender, receiver, amount, fee, timestamp, and nonce; use the CLI so those fields are built and signed consistently.

## 5. Verify the transfer

Check account state or transaction history after submission:

```bash
curl "${BLEEP_RPC:-http://127.0.0.1:8545}/rpc/state/BLEEP20000000000000000000000000000000000000000" | jq .
curl "${BLEEP_RPC:-http://127.0.0.1:8545}/rpc/tx/history" | jq .
```

The RPC health endpoint reports the chain ID used for signing:

```bash
curl "${BLEEP_RPC:-http://127.0.0.1:8545}/rpc/health" | jq .
```
