# bleep-cli

**Command-Line Interface for the BLEEP Blockchain**

`bleep-cli` is the primary operator and developer interface for BLEEP nodes. It provides commands for node management, wallet operations, transaction submission, validator staking, governance participation, AI advisory utilities, ZKP verification, and faucet access.

---

## License

Licensed under **MIT**.
Copyright © 2025 Muhammad Attahir.

---

## Installation

Build from source:

```bash
cargo build --release -p bleep-cli
# Binary: target/release/bleep-cli (or use cargo run -p bleep-cli -- <command>)
```

---

## Command Reference

### `start-node`

Start a full BLEEP node with the default or specified config.

```bash
bleep-cli start-node
```

---

### `wallet`

Manage BLEEP transaction-signing wallets stored in `~/.bleep/wallets.json`.

| Subcommand | Description |
|------------|-------------|
| `wallet create` | Generate a version-2 SLH-DSA keypair and BIP-39 recovery phrase |
| `wallet import` | Restore from hidden recovery-phrase and optional BIP-39 passphrase prompts |
| `wallet import --stdin` | Read the phrase and optional passphrase from up to two stdin lines |
| `wallet change-password <address>` | Rotate the encryption password and rewrite the key as BWK3 |
| `wallet export` | Display stored wallet addresses (does not export secrets) |
| `wallet balance` | Query live RPC state, with an offline local-state fallback |
| `wallet delete <address>` | Delete a wallet record |

```bash
bleep-cli wallet create
# Output:
# ✅ Wallet created
#    Address: BLEEP2...
#    Type:    SLH-DSA SHAKE-256f (FIPS 205, version 2)
#    Signing: ✅ ready (Argon2id + AES-256-GCM)
#    Recovery phrase (write this down; shown only once):
#    [24 words — store offline; anyone with this phrase controls the wallet]
```

Wallet creation and import use hidden prompts for the wallet password and
require at least 12 characters for new passwords. `BLEEP_WALLET_PASSWORD` is
available for automation but is visible in the process environment; use it
only in a suitably protected environment. To feed recovery material to the CLI
without passing it in process arguments, use Bash's silent `read` built-in and
pipe the phrase as stdin line one and optional BIP-39 passphrase as line two:

```bash
# Bash built-ins keep the phrase out of command history, process arguments, and the environment.
IFS= read -r -s -p "Recovery phrase: " RECOVERY_PHRASE; printf '\n'
IFS= read -r -s -p "BIP-39 passphrase (blank if none): " BIP39_PASSPHRASE; printf '\n'
printf '%s\n%s\n' "$RECOVERY_PHRASE" "$BIP39_PASSPHRASE" | bleep-cli wallet import --stdin
unset RECOVERY_PHRASE BIP39_PASSPHRASE
```

`--stdin` avoids command-line arguments but does not hide text typed directly
into its terminal input; use a protected pipe. Do not put a recovery phrase in
shell history, environment variables, or source files. `--stdin` accepts at
most 4096 bytes and two lines. Public-testnet
wallets must use encrypted storage; plaintext development storage is limited
to an opted-in single-node `dev`, `development`, or `test` network with no P2P
seeds and a loopback P2P listener. Existing SHA3-derived legacy records and
older BWK2 key envelopes are upgraded to BWK3 when the CLI unlocks them. The
legacy password is initially preserved; use `wallet change-password <address>`
to rotate it. For an unattended password rotation, set both
`BLEEP_WALLET_PASSWORD` (current password) and `BLEEP_WALLET_NEW_PASSWORD`
(new password) in a protected environment.

Version-2 wallets derive their SLH-DSA SHAKE-256f keypair from the BIP-39
phrase and use `BLEEP2` addresses. Legacy `BLEEP1` wallets retain their
SPHINCS+-SHAKE-256f-simple signing scheme. The two derivation versions cannot
be mixed in one `~/.bleep/wallets.json`; use separate wallet directories if
both are needed. Version-2 wallets can send regular transactions; validator
staking and oracle updates still require a legacy `BLEEP1` wallet.

---

### `tx`

Submit and inspect transactions.

| Subcommand | Description |
|------------|-------------|
| `tx send <addr> <amount>` | Sign and submit an integer base-unit transfer |
| `tx history` | Retrieve transaction history from RPC |

```bash
# Amounts are integer BLEEP base units; use a canonical BLEEP1/BLEEP2 address.
bleep-cli tx send BLEEP20000000000000000000000000000000000000000 100000000

# Set wallet password via env only for protected automation environments.
BLEEP_WALLET_PASSWORD="a-long-wallet-password" bleep-cli tx send BLEEP20000000000000000000000000000000000000000 100000000
```

Before signing, `tx send` reads `/rpc/health`, uses that node's reported
`chain_id`, and rejects a conflicting `BLEEP_CHAIN_ID` override. RPC endpoints
must use HTTPS; plain HTTP is allowed only for localhost or loopback. The CLI
disables redirects on RPC clients so bearer tokens are never forwarded to a
redirect target. Keep `BLEEP_JWT_TOKEN` scoped to the selected RPC node.

Write commands require `BLEEP_JWT_TOKEN` to contain a session token issued by
the target node. Obtain one from `/rpc/auth/register/dapp` or `/rpc/auth/login`.
Do not use `BLEEP_JWT_SECRET` in the CLI: that secret configures the node and
does not create a session recognized by its RPC server.

---

### `validator`

Manage validator staking and monitoring.

| Subcommand | Description |
|------------|-------------|
| `validator stake --amount <n> [--label <label>]` | Submit a signed validator stake transaction |
| `validator unstake --validator-id <id>` | Submit an authenticated validator exit request |
| `validator list` | List active validators and their stakes |
| `validator status [--validator-id <id>]` | Query a validator's status |
| `validator submit-evidence --evidence-file <file>` | Submit slashing evidence from JSON |

Staking currently requires a legacy `BLEEP1` signing wallet, a server-issued
`BLEEP_JWT_TOKEN`, and the validator node's hex-encoded
`BLEEP_VALIDATOR_KYBER_PUBLIC_KEY` and `BLEEP_VALIDATOR_VRF_PUBLIC_KEY`. The
CLI fetches the node chain ID before signing; the configured RPC transport
must satisfy the HTTPS/loopback policy described above.

```bash
bleep-cli validator stake --amount <amount> --label my-validator
bleep-cli validator list
bleep-cli validator status
```

---

### `governance`

Participate in on-chain governance.

| Subcommand | Description |
|------------|-------------|
| `governance propose <payload-file>` | Submit a governance proposal |
| `governance vote <proposal-id> <yes\|no>` | Cast a vote on an active proposal |
| `governance list` | List active proposals |
| `governance status <proposal-id>` | Show proposal detail and tally |

```bash
bleep-cli governance propose ./upgrade_proposal.json
bleep-cli governance vote 42 yes
bleep-cli governance list
```

---

### `ai`

Interact with the AI advisory subsystem.

| Subcommand | Description |
|------------|-------------|
| `ai status` | Show current AI model registry and inference engine status |
| `ai recommend` | Request an AI advisory recommendation for current network state |

---

### `zkp`

Verify a zero-knowledge proof.

```bash
bleep-cli zkp <proof-hex-string>
```

---

### `state`

Create and restore local state snapshots.

| Subcommand | Description |
|------------|-------------|
| `state snapshot` | Write a snapshot of the local state database |
| `state restore --path <file>` | Restore a snapshot using `BLEEP_CHAIN_ID`, or the chain ID selected by `BLEEP_NETWORK_MODE` |

---

### `faucet`

Request funds from a node's explicitly enabled dev/test faucet.

| Subcommand | Description |
|------------|-------------|
| `faucet request <address>` | Request 10 BLEEP from the configured faucet |
| `faucet status` | Show faucet balance, drip amount, and cooldown |

```bash
bleep-cli faucet request BLEEP20000000000000000000000000000000000000000
# ✅ 10 test BLEEP sent to BLEEP20000000000000000000000000000000000000000. Valid on bleep-testnet-1.

bleep-cli faucet status
# 🚰 Faucet Status:
#   Balance     : 99990 BLEEP
#   Drip amount : 10 BLEEP
#   Cooldown    : 86400 seconds
#   Total drips : 1
```

> Testnet faucet drip: **10 BLEEP** per address per 24 hours.
> New wallets attempt a faucet request on creation; this can fail without
> affecting wallet creation. The faucet only answers on standalone dev/test RPC nodes
> (`BLEEP_FAUCET_ENABLED=true`, no consensus chain attached). On a live
> consensus node it returns HTTP 409 — fund accounts from a genesis
> allocation or a transfer instead.

---

## Default RPC Endpoint

The CLI targets `http://127.0.0.1:8545` by default. Override with `BLEEP_RPC`.
Cleartext HTTP is allowed only for localhost or loopback; remote RPC endpoints
must use HTTPS. The endpoint must be an origin URL without a path, query, or
fragment:

```bash
BLEEP_RPC=https://rpc.example.org bleep-cli wallet balance
```

---

## Wallet Storage

Wallet key material is stored at `~/.bleep/wallets.json`. Unix files use mode
`0600`, and new wallet directories use mode `0700`. Signing keys are encrypted
at rest with Argon2id and AES-256-GCM using a fresh per-envelope salt and
nonce (BWK3). New passwords require at least 12 characters; the CLI prompts
without echo when creating, importing, or unlocking a wallet.

---

*Part of the [BLEEP Ecosystem](https://github.com/BleepEcosystem/BLEEP-V1)*
