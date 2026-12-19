//! # bleep-cli — Sprint 6
//!
//! Command-line interface library for the BLEEP node.
//! Sprint 6 additions:
//!   - `validator stake`   — register as a validator by locking stake
//!   - `validator unstake` — initiate graceful exit and stake withdrawal
//!   - `validator list`    — list all active validators and their stakes
//!   - `validator status`  — show own validator status and slashing history

use clap::{Parser, Subcommand};
use std::net::IpAddr;

/// Reject cleartext RPC except for loopback development endpoints. The CLI may
/// send bearer session tokens, so a non-local `http://` URL is never safe.
pub fn validate_rpc_transport(endpoint: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(endpoint)
        .map_err(|error| format!("Invalid BLEEP_RPC URL: {error}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("BLEEP_RPC must not embed credentials in its URL".into());
    }
    if url.scheme() == "https" {
        return Ok(());
    }

    let serialized_host = url.host_str().unwrap_or_default();
    let host = serialized_host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(serialized_host);
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|address| address.is_loopback())
            .unwrap_or(false);
    if url.scheme() == "http" && loopback {
        return Ok(());
    }

    Err("BLEEP_RPC must use HTTPS except for localhost/loopback development".into())
}

/// Resolve the chain ID reported by the node, rejecting an explicit local
/// override that would cause the wallet to sign for a different chain.
pub fn validate_rpc_chain_id(reported: &str, configured: Option<&str>) -> Result<String, String> {
    let reported = reported.trim();
    if reported.is_empty() {
        return Err("RPC health response did not include a chain_id".into());
    }
    if let Some(configured) = configured {
        let configured = configured.trim();
        if configured.is_empty() {
            return Err("BLEEP_CHAIN_ID must not be empty".into());
        }
        if configured != reported {
            return Err(format!(
                "BLEEP_CHAIN_ID '{configured}' does not match RPC chain '{reported}'"
            ));
        }
    }
    Ok(reported.to_owned())
}

#[derive(Parser)]
#[command(name = "bleep-cli")]
#[command(about = "BLEEP Blockchain CLI — Sprint 6", long_about = None)]
#[command(version = "1.1.0")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Start a full BLEEP node
    StartNode,

    /// Wallet operations
    Wallet {
        #[command(subcommand)]
        action: WalletCommand,
    },

    /// Send and manage transactions
    Tx {
        #[command(subcommand)]
        action: TxCommand,
    },

    /// Validator staking operations (Sprint 6)
    Validator {
        #[command(subcommand)]
        action: ValidatorCommand,
    },

    /// AI advisory utilities
    Ai {
        #[command(subcommand)]
        task: AiCommand,
    },

    /// Governance proposals and voting
    Governance {
        #[command(subcommand)]
        task: GovernanceCommand,
    },

    /// Verify ZKPs
    Zkp { proof: String },

    /// State management
    State {
        #[command(subcommand)]
        task: StateCommand,
    },

    /// Print telemetry metrics
    Telemetry,

    /// PAT (Programmable Asset Token) tasks
    Pat {
        #[command(subcommand)]
        task: PatCommand,
    },

    /// Display node information
    Info,

    /// Blockchain operations
    Block {
        #[command(subcommand)]
        task: BlockCommand,
    },

    /// Oracle price feed operations (Sprint 7)
    Oracle {
        #[command(subcommand)]
        task: OracleCommand,
    },

    /// Tokenomics and economics queries (Sprint 7)
    Economics {
        #[command(subcommand)]
        task: EconomicsCommand,
    },

    /// Request testnet faucet funds
    Faucet {
        #[command(subcommand)]
        action: FaucetCommand,
    },
}

// ── Wallet ────────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum WalletCommand {
    /// Create a deterministic SLH-DSA wallet and display its BIP-39 recovery phrase
    Create,
    /// Query balance from /rpc/state (offline fallback to local RocksDB)
    Balance,
    /// Restore a version-2 SLH-DSA wallet from a hidden recovery-phrase prompt
    /// or from two newline-delimited stdin values (phrase, optional BIP-39 passphrase).
    Import {
        /// Read the recovery phrase and optional BIP-39 passphrase from stdin.
        /// The phrase is never accepted as a command-line argument.
        #[arg(long)]
        stdin: bool,
    },
    /// Export wallet addresses
    Export,
    /// Delete a wallet by address
    Delete { address: String },
    /// Change a wallet password and upgrade it to the current BWK3 envelope
    ChangePassword { address: String },
}

// ── Transactions ──────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum TxCommand {
    /// Sign and broadcast a transfer transaction
    Send {
        /// Recipient versioned BLEEP account address
        to: String,
        /// Amount in BLEEP base units
        amount: u64,
    },
    /// Retrieve transaction history
    History,
}

// ── Validator (Sprint 6) ──────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum ValidatorCommand {
    /// Register as a validator by locking stake on-chain.
    ///
    /// Builds and broadcasts a `StakeTx` that locks `amount` BLEEP from your wallet
    /// into the validator bond contract. The node must be running and reachable at
    /// BLEEP_RPC. Your SPHINCS+ signing key is loaded from the wallet and used to
    /// authenticate the transaction.
    Stake {
        /// Amount to stake in BLEEP (minimum: 1,000 BLEEP)
        #[arg(long)]
        amount: u64,
        /// Human-readable label for this validator identity
        #[arg(long, default_value = "my-validator")]
        label: String,
    },

    /// Initiate a graceful validator exit and begin the stake unbonding period.
    ///
    /// After submitting the unstake transaction the validator enters `PendingExit`
    /// state. Stake becomes withdrawable after the unbonding period (1 epoch).
    /// The validator continues to sign blocks and earn rewards during this period.
    Unstake {
        /// Validator ID (hex prefix of public key) to unstake
        #[arg(long)]
        validator_id: String,
    },

    /// List all active validators, their stakes, and liveness scores.
    List,

    /// Show the status of your own validator (stake, slashing history, state).
    Status {
        /// Validator ID to query (defaults to the wallet's derived validator ID)
        #[arg(long)]
        validator_id: Option<String>,
    },

    /// Submit slashing evidence for a misbehaving validator.
    ///
    /// Evidence format: JSON-encoded `SlashingEvidence` (DoubleSigning | Equivocation).
    /// SPHINCS+ proofs are checked against the registered validator key. Downtime
    /// counters are rejected because they have no independently verifiable proof.
    SubmitEvidence {
        /// Path to JSON file containing SlashingEvidence
        #[arg(long)]
        evidence_file: String,
    },
}

// ── AI ────────────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum AiCommand {
    Ask { prompt: String },
    Status,
}

// ── Governance ────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum GovernanceCommand {
    Propose { proposal: String },
    Vote { proposal_id: u32, yes: bool },
    List,
}

// ── State ─────────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum StateCommand {
    Snapshot,
    Restore {
        #[arg(long = "path")]
        snapshot_path: String,
    },
}

// ── PAT ───────────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum PatCommand {
    Status,
    List,
    /// Create a new PAT (owner only; sets supply cap and burn rate)
    Create {
        /// Token symbol (e.g. USDB, WETH-PAT)
        #[arg(long)]
        symbol: String,
        /// Human-readable name
        #[arg(long)]
        name: String,
        /// Decimal places (default 8)
        #[arg(long, default_value = "8")]
        decimals: u8,
        /// Owner address (sole minter)
        #[arg(long)]
        owner: String,
        /// Maximum supply cap (0 = unlimited)
        #[arg(long, default_value = "0")]
        supply_cap: u128,
        /// Deflationary burn rate on transfers (basis points, max 1000)
        #[arg(long, default_value = "50")]
        burn_rate_bps: u16,
        /// Allow token transfers to be frozen by the owner
        #[arg(long, default_value = "false")]
        freezable: bool,
    },
    /// Mint new PAT tokens (owner only)
    Mint {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Caller / owner address (hex)
        #[arg(long)]
        from: String,
        /// Recipient address (hex)
        #[arg(long)]
        to: String,
        /// Amount to mint (base units, 8 decimal places)
        #[arg(long)]
        amount: u64,
    },
    /// Burn PAT tokens (holder burns their own tokens)
    Burn {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Address burning tokens (hex)
        #[arg(long)]
        from: String,
        /// Amount to burn (base units)
        #[arg(long)]
        amount: u64,
    },
    /// Transfer PAT tokens (burn_rate_bps applied automatically)
    Transfer {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Sender address (hex)
        #[arg(long)]
        from: String,
        /// Recipient address (hex)
        #[arg(long)]
        to: String,
        /// Amount to transfer (base units)
        #[arg(long)]
        amount: u64,
    },
    /// Approve a spender to transfer up to `amount` from caller's balance
    Approve {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Owner / caller address (hex)
        #[arg(long)]
        owner: String,
        /// Spender address (hex)
        #[arg(long)]
        spender: String,
        /// Approved amount (base units)
        #[arg(long)]
        amount: u64,
    },
    /// Freeze or unfreeze all transfers for a token (owner only, token must be freezable)
    Freeze {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Owner address (hex)
        #[arg(long)]
        owner: String,
        /// true = freeze, false = unfreeze
        #[arg(long)]
        frozen: bool,
    },
    /// Update the deflationary burn rate (owner only)
    SetBurnRate {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Owner address (hex)
        #[arg(long)]
        owner: String,
        /// New burn rate in basis points (0–1000)
        #[arg(long)]
        rate_bps: u16,
    },
    /// Transfer token ownership to a new address (owner only)
    SetOwner {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Current owner address (hex)
        #[arg(long)]
        owner: String,
        /// New owner address (hex)
        #[arg(long)]
        new_owner: String,
    },
    /// Query PAT balance for an address
    Balance {
        /// Token symbol
        #[arg(long)]
        symbol: String,
        /// Address to query (hex)
        address: String,
    },
    /// Show PAT token info (supply, burn rate, owner, frozen state)
    Info {
        /// Token symbol
        symbol: String,
    },
}

// ── Oracle ────────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum OracleCommand {
    /// Query the aggregated oracle price for an asset (e.g. "BLEEP/USD")
    Price {
        /// Asset pair, e.g. BLEEP/USD
        asset: String,
    },
    /// Register an operator's SPHINCS+ public key with the node.
    Register {
        /// Operator public key (hex-encoded)
        #[arg(long)]
        operator_id: String,
        /// Slashing balance reserved for this operator
        #[arg(long, default_value = "0")]
        slashing_balance: u128,
    },
    /// Submit a price update as an oracle operator
    Submit {
        /// Asset pair
        #[arg(long)]
        asset: String,
        /// Price in micro-units (6 decimals for USD)
        #[arg(long)]
        price: u128,
        /// Confidence in basis points (e.g. 100 = 1%)
        #[arg(long, default_value = "100")]
        confidence_bps: u16,
        /// Operator ID (hex-encoded public key)
        #[arg(long)]
        operator_id: String,
    },
}

// ── Economics ─────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum EconomicsCommand {
    /// Show current token supply (circulating, minted, burned)
    Supply,
    /// Show current base fee
    Fee,
    /// Show epoch economics output
    Epoch {
        /// Epoch number to query
        epoch: u64,
    },
}

// ── Faucet ────────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum FaucetCommand {
    /// Request faucet funds for an address
    Request {
        /// Address to fund
        address: String,
    },
    /// Check faucet status
    Status,
}

// ── Block ─────────────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub enum BlockCommand {
    /// Print the latest block
    Latest,
    /// Get a block by hash or height
    Get { identifier: String },
    /// Validate a block by hash
    Validate { hash: String },
}

#[cfg(test)]
mod wallet_cli_security_tests {
    use super::{validate_rpc_chain_id, validate_rpc_transport, Cli};
    use clap::Parser;

    #[test]
    fn mnemonic_import_never_accepts_a_phrase_as_a_cli_argument() {
        assert!(Cli::try_parse_from([
            "bleep-cli",
            "wallet",
            "import",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        ])
        .is_err());
        assert!(Cli::try_parse_from(["bleep-cli", "wallet", "import", "--stdin"]).is_ok());
    }

    #[test]
    fn rpc_transport_allows_https_and_loopback_only() {
        assert!(validate_rpc_transport("https://rpc.example.org").is_ok());
        assert!(validate_rpc_transport("http://127.0.0.1:8545").is_ok());
        assert!(validate_rpc_transport("http://[::1]:8545").is_ok());
        assert!(validate_rpc_transport("http://localhost:8545").is_ok());
        assert!(validate_rpc_transport("http://rpc.example.org").is_err());
        assert!(validate_rpc_transport("ftp://127.0.0.1").is_err());
        assert!(validate_rpc_transport("https://user:password@rpc.example.org").is_err());
    }

    #[test]
    fn wallet_signing_uses_reported_chain_id_and_rejects_override_mismatch() {
        assert_eq!(
            validate_rpc_chain_id(" BLEEP-Testnet ", None).unwrap(),
            "BLEEP-Testnet"
        );
        assert!(validate_rpc_chain_id("BLEEP-Testnet", Some("BLEEP-PreTestnet-001")).is_err());
        assert!(validate_rpc_chain_id("", None).is_err());
    }
}
