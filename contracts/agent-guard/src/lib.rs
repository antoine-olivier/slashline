#![no_std]

mod types;

pub use types::{
    AccountSignature, AgentPolicy, DataKey, GuardError, PaymentReceipt, ProviderBond, SlashResult,
    VaultInfo, Watchtower,
};

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    bytesn, contract, contractevent, contractimpl,
    crypto::{
        bls12_381::{Bls12381G1Affine, Bls12381G2Affine},
        Hash,
    },
    symbol_short, token, vec, xdr::ToXdr, Address, Bytes, BytesN, Env, TryFromVal, Vec,
};

const MAX_WATCHTOWERS: u32 = 16;
const INSTANCE_TTL_THRESHOLD: u32 = 17_280; // ~1 day
const INSTANCE_TTL_BUMP: u32 = 518_400; // ~30 days
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_BUMP: u32 = 518_400;
const DST_POP: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const DST_SIG: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const PQ_CTX: &[u8] = b"SAG_PQ_V1";

#[contractevent(topics = ["agent_reg"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRegistered {
    #[topic]
    pub agent_pk: BytesN<32>,
    pub max_per_tx: i128,
    pub window_limit: i128,
    pub window_secs: u64,
    pub expires_at: u64,
}

#[contractevent(topics = ["agent_rev"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRevoked {
    #[topic]
    pub agent_pk: BytesN<32>,
}

#[contractevent(topics = ["paused"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultPausedChanged {
    pub paused: bool,
}

#[contractevent(topics = ["x402_paid"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X402Paid {
    #[topic]
    pub agent_pk: BytesN<32>,
    #[topic]
    pub request_hash: BytesN<32>,
    pub recipient: Address,
    pub amount: i128,
    pub nonce: u64,
}

#[contractevent(topics = ["pq_root"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqRootConfigured {
    pub configured: bool,
}

#[contractevent(topics = ["wt_reg"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchtowerRegistered {
    #[topic]
    pub index: u32,
    pub addr: Address,
}

#[contractevent(topics = ["slashed"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderSlashed {
    #[topic]
    pub provider: Address,
    #[topic]
    pub request_hash: BytesN<32>,
    pub slashed_total: i128,
    pub quorum_signers: u32,
}

#[contract]
pub struct AgentGuardContract;

#[contractimpl]
impl AgentGuardContract {
    /// Atomic constructor executed once at contract deployment.
    pub fn __constructor(env: Env, owner: Address, owner_pk: BytesN<32>, token: Address) {
        env.storage().instance().set(&DataKey::Owner, &owner);
        env.storage().instance().set(&DataKey::OwnerPk, &owner_pk);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::Paused, &false);
        env.storage().instance().set(&DataKey::PqLocked, &false);
        env.storage().instance().set(&DataKey::TotalPaid, &0i128);
        env.storage().instance().set(&DataKey::ReceiptCount, &0u64);
        env.storage().instance().set(&DataKey::TotalSlashed, &0i128);
        env.storage().instance().set(&DataKey::TotalBondsStaked, &0i128);
        env.storage().instance().set(&DataKey::WatchtowerCount, &0u32);
        env.storage().instance().set(&DataKey::JuryQuorumK, &1u32);
        Self::bump_instance(&env);
    }

    // =========================================================================
    // 1. POST-QUANTUM ROOT GOVERNANCE (CAP-0087 ML-DSA-44, NIST FIPS 204)
    // =========================================================================

    /// Bind a NIST FIPS 204 ML-DSA-44 post-quantum root public key (1312 bytes) once (immutable).
    pub fn set_pq_root(env: Env, pq_owner_pk: BytesN<1312>) -> Result<(), GuardError> {
        Self::require_owner(&env);
        if env.storage().persistent().has(&DataKey::PqOwnerPk) {
            return Err(GuardError::PqRootAlreadySet);
        }
        Self::set_persistent(&env, &DataKey::PqOwnerPk, &pq_owner_pk);
        Self::bump_instance(&env);
        PqRootConfigured { configured: true }.publish(&env);
        Ok(())
    }

    /// Emergency vault pause/unpause authorized by an off-chain ML-DSA-44 post-quantum signature.
    /// Can be relayed by any account (gas-sponsored) without exposing the classic owner key.
    pub fn pq_emergency_pause(
        env: Env,
        paused: bool,
        nonce: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<(), GuardError> {
        let pq_pk: BytesN<1312> = env
            .storage()
            .persistent()
            .get(&DataKey::PqOwnerPk)
            .ok_or(GuardError::PqRootNotSet)?;

        let nonce_key = DataKey::PqUsedNonce(nonce);
        if env.storage().persistent().has(&nonce_key) {
            return Err(GuardError::PqNonceUsed);
        }

        let mut msg = Bytes::new(&env);
        msg.append(&Bytes::from_slice(&env, b"SAG_PQ_PAUSE:"));
        msg.append(&env.current_contract_address().to_xdr(&env));
        msg.append(&Bytes::from_slice(&env, &[if paused { 1u8 } else { 0u8 }]));
        msg.append(&Bytes::from_slice(&env, &nonce.to_be_bytes()));

        let ctx = Bytes::from_slice(&env, PQ_CTX);
        env.crypto().ml_dsa_44_verify(&pq_pk, &msg, &pq_sig, &ctx);

        Self::set_persistent(&env, &nonce_key, &true);
        env.storage().instance().set(&DataKey::Paused, &paused);
        env.storage().instance().set(&DataKey::PqLocked, &paused);
        Self::bump_instance(&env);
        VaultPausedChanged { paused }.publish(&env);
        Ok(())
    }

    /// Revoke a compromised AI agent session key using a Post-Quantum ML-DSA-44 signature.
    pub fn pq_revoke_agent(
        env: Env,
        agent_pk: BytesN<32>,
        nonce: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<(), GuardError> {
        let pq_pk: BytesN<1312> = env
            .storage()
            .persistent()
            .get(&DataKey::PqOwnerPk)
            .ok_or(GuardError::PqRootNotSet)?;

        let nonce_key = DataKey::PqUsedNonce(nonce);
        if env.storage().persistent().has(&nonce_key) {
            return Err(GuardError::PqNonceUsed);
        }

        let mut msg = Bytes::new(&env);
        msg.append(&Bytes::from_slice(&env, b"SAG_PQ_REVOKE:"));
        msg.append(&env.current_contract_address().to_xdr(&env));
        msg.append(&Bytes::from_slice(&env, &agent_pk.to_array()));
        msg.append(&Bytes::from_slice(&env, &nonce.to_be_bytes()));

        let ctx = Bytes::from_slice(&env, PQ_CTX);
        env.crypto().ml_dsa_44_verify(&pq_pk, &msg, &pq_sig, &ctx);

        Self::set_persistent(&env, &nonce_key, &true);

        let key = DataKey::Agent(agent_pk.clone());
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(GuardError::AgentNotFound)?;
        policy.active = false;
        Self::set_persistent(&env, &key, &policy);
        Self::bump_instance(&env);
        AgentRevoked { agent_pk }.publish(&env);
        Ok(())
    }

    // =========================================================================
    // 2. BUY-SIDE AGENT SESSION GUARDRAILS & X402 PAYMENTS
    // =========================================================================

    /// Register or update an AI agent session key with explicit on-chain spending guardrails.
    pub fn register_agent(
        env: Env,
        agent_pk: BytesN<32>,
        max_per_tx: i128,
        window_limit: i128,
        window_secs: u64,
        expires_at: u64,
        allowed_recipients: Vec<Address>,
    ) -> Result<(), GuardError> {
        Self::require_owner(&env);
        Self::require_not_pq_locked(&env)?;
        if max_per_tx <= 0 || window_limit <= 0 || window_secs == 0 || max_per_tx > window_limit {
            return Err(GuardError::InvalidPolicy);
        }
        let now = env.ledger().timestamp();
        let policy = AgentPolicy {
            active: true,
            max_per_tx,
            window_limit,
            window_secs,
            window_start: now,
            spent_in_window: 0,
            expires_at,
            allowed_recipients,
        };
        Self::set_persistent(&env, &DataKey::Agent(agent_pk.clone()), &policy);
        Self::bump_instance(&env);
        AgentRegistered {
            agent_pk,
            max_per_tx,
            window_limit,
            window_secs,
            expires_at,
        }
        .publish(&env);
        Ok(())
    }

    /// Immediately revoke an AI agent session key without moving vault funds.
    pub fn revoke_agent(env: Env, agent_pk: BytesN<32>) -> Result<(), GuardError> {
        Self::require_owner(&env);
        let key = DataKey::Agent(agent_pk.clone());
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(GuardError::AgentNotFound)?;
        policy.active = false;
        Self::set_persistent(&env, &key, &policy);
        Self::bump_instance(&env);
        AgentRevoked { agent_pk }.publish(&env);
        Ok(())
    }

    /// Emergency circuit breaker controlled by the vault owner (cannot clear a Post-Quantum lock).
    pub fn set_paused(env: Env, paused: bool) -> Result<(), GuardError> {
        Self::require_owner(&env);
        if !paused {
            Self::require_not_pq_locked(&env)?;
        }
        env.storage().instance().set(&DataKey::Paused, &paused);
        Self::bump_instance(&env);
        VaultPausedChanged { paused }.publish(&env);
        Ok(())
    }

    /// Owner withdrawal of unencumbered vault funds (blocked while paused/PQ-locked; never touches provider bonds).
    pub fn withdraw(env: Env, to: Address, amount: i128) -> Result<(), GuardError> {
        Self::require_owner(&env);
        Self::require_not_pq_locked(&env)?;
        if env.storage().instance().get(&DataKey::Paused).unwrap_or(false) {
            return Err(GuardError::VaultPaused);
        }
        if amount <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        Self::require_unencumbered_balance(&env, amount)?;
        Self::bump_instance(&env);
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&env.current_contract_address(), &to, &amount);
        Ok(())
    }

    /// Execute an x402/MPP micro-payment authorized by an AI agent session key.
    #[allow(clippy::too_many_arguments)]
    pub fn pay_x402(
        env: Env,
        agent_pk: BytesN<32>,
        recipient: Address,
        amount: i128,
        request_hash: BytesN<32>,
        nonce: u64,
        deadline: u64,
        signature: BytesN<64>,
    ) -> Result<PaymentReceipt, GuardError> {
        let now = env.ledger().timestamp();
        if now > deadline {
            return Err(GuardError::IntentExpired);
        }

        let nonce_key = DataKey::UsedNonce(agent_pk.clone(), nonce);
        if env.storage().persistent().has(&nonce_key) {
            return Err(GuardError::NonceAlreadyUsed);
        }

        let receipt_key = DataKey::Receipt(request_hash.clone());
        if env.storage().persistent().has(&receipt_key) {
            return Err(GuardError::ReceiptAlreadyExists);
        }

        let digest = Self::compute_intent_digest(
            &env,
            &recipient,
            amount,
            &request_hash,
            nonce,
            deadline,
        );
        env.crypto()
            .ed25519_verify(&agent_pk, &digest.into(), &signature);

        Self::enforce_and_record_spend(&env, &agent_pk, &recipient, amount)?;
        Self::require_unencumbered_balance(&env, amount)?;

        // Checks-Effects-Interactions: commit nonce, receipt & counters before external token transfer.
        Self::set_persistent(&env, &nonce_key, &true);

        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let receipt = PaymentReceipt {
            agent_pk: agent_pk.clone(),
            recipient: recipient.clone(),
            token: token_addr.clone(),
            amount,
            request_hash: request_hash.clone(),
            nonce,
            paid_at: now,
        };
        Self::set_persistent(&env, &receipt_key, &receipt);

        let total_paid: i128 = env.storage().instance().get(&DataKey::TotalPaid).unwrap_or(0);
        let receipt_count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::ReceiptCount)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalPaid, &(total_paid + amount));
        env.storage()
            .instance()
            .set(&DataKey::ReceiptCount, &(receipt_count + 1));
        Self::bump_instance(&env);

        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&env.current_contract_address(), &recipient, &amount);

        X402Paid {
            agent_pk,
            request_hash,
            recipient,
            amount,
            nonce,
        }
        .publish(&env);

        Ok(receipt)
    }

    // =========================================================================
    // 3. SELL-SIDE X402 PROVIDER BONDS & BLS12-381 WATCHTOWER SLASHING JURY
    //    (CAP-0059 native pairing_check + Proof-of-Possession anti-rogue-key)
    // =========================================================================

    /// An x402 API provider stakes a SAC token bond as cryptographic SLA collateral.
    pub fn stake_provider_bond(
        env: Env,
        provider: Address,
        amount: i128,
    ) -> Result<ProviderBond, GuardError> {
        provider.require_auth();
        if amount <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&provider, &env.current_contract_address(), &amount);

        let key = DataKey::ProviderBond(provider.clone());
        let mut bond: ProviderBond = env.storage().persistent().get(&key).unwrap_or(ProviderBond {
            provider: provider.clone(),
            staked: 0,
            total_slashed: 0,
        });
        bond.staked += amount;
        Self::set_persistent(&env, &key, &bond);
        let total_bonds: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalBondsStaked)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalBondsStaked, &(total_bonds + amount));
        Self::bump_instance(&env);
        Ok(bond)
    }

    /// Register a Watchtower AI verifier agent with a BLS12-381 G1 public key
    /// and verify its Proof of Possession (PoP) on-chain to prevent rogue-key & infinity attacks.
    pub fn register_watchtower(
        env: Env,
        addr: Address,
        pk_g1: BytesN<96>,
        pop_g2: BytesN<192>,
    ) -> Result<u32, GuardError> {
        Self::require_owner(&env);
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::WatchtowerCount)
            .unwrap_or(0);
        if count >= MAX_WATCHTOWERS {
            return Err(GuardError::MaxWatchtowersReached);
        }

        // Reject point-at-infinity (bit 0x40 in CAP-0059 uncompressed header byte) which trivially passes pairing.
        if (pk_g1.get_unchecked(0) & 0x40) != 0 || (pop_g2.get_unchecked(0) & 0x40) != 0 {
            return Err(GuardError::InvalidBlsSubgroup);
        }

        // Prevent duplicate watchtower address or pk_g1 from inflating quorum count.
        for i in 0..count {
            if let Some(existing) = env
                .storage()
                .persistent()
                .get::<DataKey, Watchtower>(&DataKey::Watchtower(i))
            {
                if existing.addr == addr || existing.pk_g1 == pk_g1 {
                    return Err(GuardError::DuplicateWatchtower);
                }
            }
        }

        let bls = env.crypto().bls12_381();
        let pk_point = Bls12381G1Affine::from_bytes(pk_g1.clone());
        let pop_point = Bls12381G2Affine::from_bytes(pop_g2);

        if !bls.g1_is_in_subgroup(&pk_point) || !bls.g2_is_in_subgroup(&pop_point) {
            return Err(GuardError::InvalidBlsSubgroup);
        }

        // Verify PoP: e(pk_g1, H_pop(pk_g1)) * e(-G1, pop_g2) == 1
        let pk_msg = Bytes::from_slice(&env, &pk_g1.to_array());
        let dst_pop = Bytes::from_slice(&env, DST_POP);
        let h_pop = bls.hash_to_g2(&pk_msg, &dst_pop);
        let neg_g1 = -Self::g1_generator(&env);

        let ok = bls.pairing_check(vec![&env, pk_point, neg_g1], vec![&env, h_pop, pop_point]);
        if !ok {
            return Err(GuardError::InvalidBlsPop);
        }

        let wt = Watchtower {
            addr: addr.clone(),
            pk_g1,
            active: true,
        };
        Self::set_persistent(&env, &DataKey::Watchtower(count), &wt);
        env.storage()
            .instance()
            .set(&DataKey::WatchtowerCount, &(count + 1));
        Self::bump_instance(&env);

        WatchtowerRegistered { index: count, addr }.publish(&env);
        Ok(count)
    }

    /// Configure the k-of-N Watchtower quorum required to slash a rogue x402 API provider.
    pub fn set_jury_quorum(env: Env, quorum_k: u32) -> Result<(), GuardError> {
        Self::require_owner(&env);
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::WatchtowerCount)
            .unwrap_or(0);
        if quorum_k == 0 || quorum_k > count {
            return Err(GuardError::InvalidQuorumConfig);
        }
        env.storage().instance().set(&DataKey::JuryQuorumK, &quorum_k);
        Ok(())
    }

    /// Atomically slash a rogue x402 provider's staked SAC bond using ONE constant-cost
    /// BLS12-381 aggregate signature pairing check across >= k watchtower AI agents.
    pub fn slash_with_quorum(
        env: Env,
        request_hash: BytesN<32>,
        reason_hash: BytesN<32>,
        signer_bitmap: u32,
        agg_sig_g2: BytesN<192>,
    ) -> Result<SlashResult, GuardError> {
        let receipt: PaymentReceipt = env
            .storage()
            .persistent()
            .get(&DataKey::Receipt(request_hash.clone()))
            .ok_or(GuardError::ReceiptNotFound)?;

        let slash_key = DataKey::SlashedReceipt(request_hash.clone());
        if env.storage().persistent().has(&slash_key) {
            return Err(GuardError::AlreadySlashed);
        }

        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::WatchtowerCount)
            .unwrap_or(0);
        let quorum_k: u32 = env
            .storage()
            .instance()
            .get(&DataKey::JuryQuorumK)
            .unwrap_or(1);

        let bls = env.crypto().bls12_381();
        let mut pk_agg: Option<Bls12381G1Affine> = None;
        let mut signers: Vec<Address> = Vec::new(&env);

        for i in 0..count {
            if (signer_bitmap & (1u32 << i)) != 0 {
                if let Some(wt) = env
                    .storage()
                    .persistent()
                    .get::<DataKey, Watchtower>(&DataKey::Watchtower(i))
                {
                    if wt.active {
                        let p = Bls12381G1Affine::from_bytes(wt.pk_g1);
                        pk_agg = Some(match pk_agg {
                            None => p,
                            Some(acc) => bls.g1_add(&acc, &p),
                        });
                        signers.push_back(wt.addr);
                    }
                }
            }
        }

        let num_signers = signers.len();
        if num_signers < quorum_k {
            return Err(GuardError::InsufficientQuorum);
        }
        let agg_pk = pk_agg.ok_or(GuardError::InsufficientQuorum)?;

        if (agg_sig_g2.get_unchecked(0) & 0x40) != 0 {
            return Err(GuardError::InvalidBlsSubgroup);
        }
        let sig_point = Bls12381G2Affine::from_bytes(agg_sig_g2);
        if !bls.g2_is_in_subgroup(&sig_point) {
            return Err(GuardError::InvalidBlsSubgroup);
        }

        // Verify 1 constant-cost pairing: e(pk_agg, H_sig(breach_msg)) * e(-G1, agg_sig) == 1
        let breach_msg = Self::compute_slash_message(&env, &request_hash, &reason_hash);
        let dst_sig = Bytes::from_slice(&env, DST_SIG);
        let h_msg = bls.hash_to_g2(&breach_msg, &dst_sig);
        let neg_g1 = -Self::g1_generator(&env);

        let valid = bls.pairing_check(vec![&env, agg_pk, neg_g1], vec![&env, h_msg, sig_point]);
        if !valid {
            return Err(GuardError::InvalidBlsQuorumSig);
        }

        // Slash up to 2x payment amount from provider's staked SAC bond:
        // 1x refunds buyer vault, remaining penalty splits pro-rata to watchtowers.
        let bond_key = DataKey::ProviderBond(receipt.recipient.clone());
        let mut bond: ProviderBond = env
            .storage()
            .persistent()
            .get(&bond_key)
            .ok_or(GuardError::ProviderBondEmpty)?;
        if bond.staked <= 0 {
            return Err(GuardError::ProviderBondEmpty);
        }

        let target_slash = receipt.amount.saturating_mul(2);
        let slashed_total = if bond.staked < target_slash {
            bond.staked
        } else {
            target_slash
        };
        bond.staked -= slashed_total;
        bond.total_slashed += slashed_total;
        Self::set_persistent(&env, &bond_key, &bond);
        Self::set_persistent(&env, &slash_key, &true);

        let total_bonds: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalBondsStaked)
            .unwrap_or(0);
        env.storage().instance().set(
            &DataKey::TotalBondsStaked,
            &total_bonds.saturating_sub(slashed_total),
        );
        Self::bump_instance(&env);

        let refunded_to_vault = if slashed_total < receipt.amount {
            slashed_total
        } else {
            receipt.amount
        };
        let bounty_pool = slashed_total - refunded_to_vault;
        let bounty_each = bounty_pool / (num_signers as i128);

        if bounty_each > 0 {
            let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
            let token_client = token::Client::new(&env, &token_addr);
            let self_addr = env.current_contract_address();
            for addr in signers.iter() {
                token_client.transfer(&self_addr, &addr, &bounty_each);
            }
        }

        let prev_slashed: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalSlashed)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalSlashed, &(prev_slashed + slashed_total));

        ProviderSlashed {
            provider: receipt.recipient.clone(),
            request_hash,
            slashed_total,
            quorum_signers: num_signers,
        }
        .publish(&env);

        Ok(SlashResult {
            provider: receipt.recipient,
            slashed_total,
            refunded_to_vault,
            watchtower_bounty_each: bounty_each,
            quorum_signers: num_signers,
        })
    }

    // =========================================================================
    // 4. DETERMINISTIC DIGESTS & PUBLIC VIEWS
    // =========================================================================

    pub fn compute_intent_digest(
        env: &Env,
        recipient: &Address,
        amount: i128,
        request_hash: &BytesN<32>,
        nonce: u64,
        deadline: u64,
    ) -> BytesN<32> {
        let mut payload = Bytes::new(env);
        payload.append(&Bytes::from_slice(env, b"SAG_X402_V1:"));
        payload.append(&env.current_contract_address().to_xdr(env));
        payload.append(&recipient.to_xdr(env));
        payload.append(&Bytes::from_slice(env, &amount.to_be_bytes()));
        payload.append(&Bytes::from_slice(env, &request_hash.to_array()));
        payload.append(&Bytes::from_slice(env, &nonce.to_be_bytes()));
        payload.append(&Bytes::from_slice(env, &deadline.to_be_bytes()));
        env.crypto().sha256(&payload).into()
    }

    pub fn compute_slash_message(
        env: &Env,
        request_hash: &BytesN<32>,
        reason_hash: &BytesN<32>,
    ) -> Bytes {
        let mut msg = Bytes::new(env);
        msg.append(&Bytes::from_slice(env, b"SAG_SLASH_V1:"));
        msg.append(&env.current_contract_address().to_xdr(env));
        msg.append(&Bytes::from_slice(env, &request_hash.to_array()));
        msg.append(&Bytes::from_slice(env, &reason_hash.to_array()));
        msg
    }

    pub fn get_info(env: Env) -> VaultInfo {
        VaultInfo {
            owner: env.storage().instance().get(&DataKey::Owner).unwrap(),
            owner_pk: env.storage().instance().get(&DataKey::OwnerPk).unwrap(),
            token: env.storage().instance().get(&DataKey::Token).unwrap(),
            paused: env.storage().instance().get(&DataKey::Paused).unwrap_or(false),
            total_paid: env.storage().instance().get(&DataKey::TotalPaid).unwrap_or(0),
            receipt_count: env
                .storage()
                .instance()
                .get(&DataKey::ReceiptCount)
                .unwrap_or(0),
            pq_root_configured: env.storage().persistent().has(&DataKey::PqOwnerPk),
            watchtower_count: env
                .storage()
                .instance()
                .get(&DataKey::WatchtowerCount)
                .unwrap_or(0),
            jury_quorum_k: env
                .storage()
                .instance()
                .get(&DataKey::JuryQuorumK)
                .unwrap_or(1),
            total_slashed: env
                .storage()
                .instance()
                .get(&DataKey::TotalSlashed)
                .unwrap_or(0),
        }
    }

    pub fn get_agent(env: Env, agent_pk: BytesN<32>) -> Option<AgentPolicy> {
        env.storage().persistent().get(&DataKey::Agent(agent_pk))
    }

    pub fn get_receipt(env: Env, request_hash: BytesN<32>) -> Option<PaymentReceipt> {
        env.storage()
            .persistent()
            .get(&DataKey::Receipt(request_hash))
    }

    pub fn get_provider_bond(env: Env, provider: Address) -> Option<ProviderBond> {
        env.storage()
            .persistent()
            .get(&DataKey::ProviderBond(provider))
    }

    pub fn balance(env: Env) -> i128 {
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token_addr);
        token_client.balance(&env.current_contract_address())
    }

    fn g1_generator(env: &Env) -> Bls12381G1Affine {
        Bls12381G1Affine::from_bytes(bytesn!(
            env,
            0x17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1
        ))
    }

    fn require_owner(env: &Env) {
        let owner: Address = env.storage().instance().get(&DataKey::Owner).unwrap();
        owner.require_auth();
    }

    fn require_not_pq_locked(env: &Env) -> Result<(), GuardError> {
        let locked: bool = env
            .storage()
            .instance()
            .get(&DataKey::PqLocked)
            .unwrap_or(false);
        if locked {
            return Err(GuardError::PqLocked);
        }
        Ok(())
    }

    fn bump_instance(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_BUMP);
    }

    fn set_persistent<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(
        env: &Env,
        key: &DataKey,
        val: &V,
    ) {
        env.storage().persistent().set(key, val);
        env.storage()
            .persistent()
            .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_BUMP);
    }

    fn require_unencumbered_balance(env: &Env, amount: i128) -> Result<(), GuardError> {
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let bal = token::Client::new(env, &token_addr).balance(&env.current_contract_address());
        let total_bonds: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalBondsStaked)
            .unwrap_or(0);
        if bal.saturating_sub(total_bonds) < amount {
            return Err(GuardError::InsufficientVaultFunds);
        }
        Ok(())
    }

    fn enforce_and_record_spend(
        env: &Env,
        agent_pk: &BytesN<32>,
        recipient: &Address,
        amount: i128,
    ) -> Result<(), GuardError> {
        let paused: bool = env.storage().instance().get(&DataKey::Paused).unwrap_or(false);
        if paused {
            return Err(GuardError::VaultPaused);
        }
        if amount <= 0 {
            return Err(GuardError::InvalidAmount);
        }

        let key = DataKey::Agent(agent_pk.clone());
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(GuardError::AgentNotFound)?;

        if !policy.active {
            return Err(GuardError::AgentRevoked);
        }

        let now = env.ledger().timestamp();
        if now > policy.expires_at {
            return Err(GuardError::AgentExpired);
        }

        if amount > policy.max_per_tx {
            return Err(GuardError::MaxPerTxExceeded);
        }

        if !policy.allowed_recipients.is_empty() && !policy.allowed_recipients.contains(recipient) {
            return Err(GuardError::RecipientNotAllowed);
        }

        if now >= policy.window_start.saturating_add(policy.window_secs) {
            policy.window_start = now;
            policy.spent_in_window = 0;
        }

        let next_spent = policy
            .spent_in_window
            .checked_add(amount)
            .ok_or(GuardError::WindowLimitExceeded)?;
        if next_spent > policy.window_limit {
            return Err(GuardError::WindowLimitExceeded);
        }

        policy.spent_in_window = next_spent;
        Self::set_persistent(env, &key, &policy);
        Ok(())
    }
}

#[contractimpl]
impl CustomAccountInterface for AgentGuardContract {
    type Signature = AccountSignature;
    type Error = GuardError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: AccountSignature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), GuardError> {
        if auth_contexts.is_empty() {
            return Err(GuardError::UnauthorizedContext);
        }
        let configured_token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        match signature {
            AccountSignature::Owner(sig) => {
                Self::require_not_pq_locked(&env)?;
                if env.storage().instance().get(&DataKey::Paused).unwrap_or(false) {
                    return Err(GuardError::VaultPaused);
                }
                let owner_pk: BytesN<32> = env.storage().instance().get(&DataKey::OwnerPk).unwrap();
                env.crypto()
                    .ed25519_verify(&owner_pk, &signature_payload.into(), &sig);
                // Force all owner vault exits through `withdraw()` so staked provider bonds can never be drained.
                for ctx in auth_contexts.iter() {
                    if let Context::Contract(c) = ctx {
                        if c.contract == configured_token {
                            return Err(GuardError::UnauthorizedContext);
                        }
                    }
                }
                Ok(())
            }
            AccountSignature::Agent(agent_pk, sig) => {
                env.crypto()
                    .ed25519_verify(&agent_pk, &signature_payload.into(), &sig);
                let self_addr = env.current_contract_address();
                let mut total_requested: i128 = 0;

                for ctx in auth_contexts.iter() {
                    match ctx {
                        Context::Contract(c) => {
                            if c.contract != configured_token {
                                return Err(GuardError::UnsupportedToken);
                            }
                            if c.fn_name != symbol_short!("transfer") || c.args.len() != 3 {
                                return Err(GuardError::UnauthorizedContext);
                            }
                            let from = Address::try_from_val(&env, &c.args.get(0).unwrap())
                                .map_err(|_| GuardError::UnauthorizedContext)?;
                            let to = Address::try_from_val(&env, &c.args.get(1).unwrap())
                                .map_err(|_| GuardError::UnauthorizedContext)?;
                            let amount = i128::try_from_val(&env, &c.args.get(2).unwrap())
                                .map_err(|_| GuardError::UnauthorizedContext)?;

                            if from != self_addr {
                                return Err(GuardError::UnauthorizedContext);
                            }
                            total_requested = total_requested
                                .checked_add(amount)
                                .ok_or(GuardError::InsufficientVaultFunds)?;
                            Self::enforce_and_record_spend(&env, &agent_pk, &to, amount)?;
                        }
                        _ => return Err(GuardError::UnauthorizedContext),
                    }
                }
                // Cumulative bond-segregation check across all batched transfer contexts.
                Self::require_unencumbered_balance(&env, total_requested)?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod test;
