use soroban_sdk::{contracterror, contracttype, Address, BytesN, Vec};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GuardError {
    VaultPaused = 1,
    AgentNotFound = 2,
    AgentRevoked = 3,
    AgentExpired = 4,
    InvalidAmount = 5,
    MaxPerTxExceeded = 6,
    WindowLimitExceeded = 7,
    RecipientNotAllowed = 8,
    IntentExpired = 9,
    NonceAlreadyUsed = 10,
    ReceiptAlreadyExists = 11,
    UnauthorizedContext = 12,
    UnsupportedToken = 13,
    InvalidPolicy = 14,
    PqRootNotSet = 15,
    PqNonceUsed = 16,
    MaxWatchtowersReached = 17,
    InvalidBlsSubgroup = 18,
    InvalidBlsPop = 19,
    InvalidQuorumConfig = 20,
    InsufficientQuorum = 21,
    InvalidBlsQuorumSig = 22,
    ReceiptNotFound = 23,
    AlreadySlashed = 24,
    ProviderBondEmpty = 25,
    InsufficientVaultFunds = 26,
    DuplicateWatchtower = 27,
    PqRootAlreadySet = 28,
    PqLocked = 29,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPolicy {
    pub active: bool,
    pub max_per_tx: i128,
    pub window_limit: i128,
    pub window_secs: u64,
    pub window_start: u64,
    pub spent_in_window: i128,
    pub expires_at: u64,
    pub allowed_recipients: Vec<Address>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentReceipt {
    pub agent_pk: BytesN<32>,
    pub recipient: Address,
    pub token: Address,
    pub amount: i128,
    pub request_hash: BytesN<32>,
    pub nonce: u64,
    pub paid_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderBond {
    pub provider: Address,
    pub staked: i128,
    pub total_slashed: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Watchtower {
    pub addr: Address,
    pub pk_g1: BytesN<96>,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlashResult {
    pub provider: Address,
    pub slashed_total: i128,
    pub refunded_to_vault: i128,
    pub watchtower_bounty_each: i128,
    pub quorum_signers: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultInfo {
    pub owner: Address,
    pub owner_pk: BytesN<32>,
    pub token: Address,
    pub paused: bool,
    pub total_paid: i128,
    pub receipt_count: u64,
    pub pq_root_configured: bool,
    pub watchtower_count: u32,
    pub jury_quorum_k: u32,
    pub total_slashed: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountSignature {
    Owner(BytesN<64>),
    Agent(BytesN<32>, BytesN<64>),
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Owner,
    OwnerPk,
    PqOwnerPk,
    Token,
    Paused,
    PqLocked,
    TotalPaid,
    ReceiptCount,
    TotalSlashed,
    TotalBondsStaked,
    WatchtowerCount,
    JuryQuorumK,
    Agent(BytesN<32>),
    UsedNonce(BytesN<32>, u64),
    PqUsedNonce(u64),
    Receipt(BytesN<32>),
    SlashedReceipt(BytesN<32>),
    ProviderBond(Address),
    Watchtower(u32),
}
