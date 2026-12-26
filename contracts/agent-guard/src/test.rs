#![cfg(test)]

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    crypto::bls12_381::{Bls12381Fr, Bls12381G1Affine, Bls12381G2Affine},
    symbol_short,
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    vec, Address, Bytes, BytesN, Env, IntoVal, U256,
};

struct TestFixture {
    env: Env,
    _owner: Address,
    merchant: Address,
    attacker: Address,
    token_id: Address,
    contract_id: Address,
    agent_signing: SigningKey,
    agent_pk: BytesN<32>,
}

fn setup() -> TestFixture {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_700_000_000);

    let owner = Address::generate(&env);
    let merchant = Address::generate(&env);
    let attacker = Address::generate(&env);

    let token_admin = Address::generate(&env);
    let token_id = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();

    let owner_signing = SigningKey::from_bytes(&[7u8; 32]);
    let owner_pk = BytesN::from_array(&env, &owner_signing.verifying_key().to_bytes());

    let contract_id = env.register(AgentGuardContract, (&owner, &owner_pk, &token_id));

    // Fund vault with 1_000_0000000 stroops (1,000 units)
    StellarAssetClient::new(&env, &token_id).mint(&contract_id, &1_000_0000000);

    let agent_signing = SigningKey::from_bytes(&[42u8; 32]);
    let agent_pk = BytesN::from_array(&env, &agent_signing.verifying_key().to_bytes());

    TestFixture {
        env,
        _owner: owner,
        merchant,
        attacker,
        token_id,
        contract_id,
        agent_signing,
        agent_pk,
    }
}

fn sign_intent(
    f: &TestFixture,
    recipient: &Address,
    amount: i128,
    request_hash: &BytesN<32>,
    nonce: u64,
    deadline: u64,
) -> BytesN<64> {
    let digest = f.env.as_contract(&f.contract_id, || {
        AgentGuardContract::compute_intent_digest(
            &f.env,
            recipient,
            amount,
            request_hash,
            nonce,
            deadline,
        )
    });
    let sig = f.agent_signing.sign(&digest.to_array());
    BytesN::from_array(&f.env, &sig.to_bytes())
}

#[test]
fn test_happy_path_x402_payment_and_receipt() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);
    let token = TokenClient::new(&f.env, &f.token_id);

    let allowed = vec![&f.env, f.merchant.clone()];
    client.register_agent(
        &f.agent_pk,
        &10_0000000,   // max 10 units per tx
        &25_0000000,   // max 25 units per window
        &3600,         // 1h window
        &1_700_086_400,
        &allowed,
    );

    let req_hash = BytesN::from_array(&f.env, &[1u8; 32]);
    let deadline = 1_700_000_600;
    let sig = sign_intent(&f, &f.merchant, 10_0000000, &req_hash, 1, deadline);

    let receipt = client.pay_x402(
        &f.agent_pk,
        &f.merchant,
        &10_0000000,
        &req_hash,
        &1,
        &deadline,
        &sig,
    );

    assert_eq!(receipt.amount, 10_0000000);
    assert_eq!(receipt.recipient, f.merchant);
    assert_eq!(token.balance(&f.merchant), 10_0000000);
    assert_eq!(client.balance(), 990_0000000);
    assert_eq!(client.get_receipt(&req_hash), Some(receipt));
    assert_eq!(client.get_info().receipt_count, 1);
}

#[test]
fn test_hostile_max_per_tx_exceeded() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);
    let allowed = vec![&f.env, f.merchant.clone()];
    client.register_agent(&f.agent_pk, &10_0000000, &50_0000000, &3600, &1_700_086_400, &allowed);

    let req_hash = BytesN::from_array(&f.env, &[2u8; 32]);
    let deadline = 1_700_000_600;
    let sig = sign_intent(&f, &f.merchant, 15_0000000, &req_hash, 1, deadline);

    let res = client.try_pay_x402(
        &f.agent_pk,
        &f.merchant,
        &15_0000000,
        &req_hash,
        &1,
        &deadline,
        &sig,
    );
    assert_eq!(res, Err(Ok(GuardError::MaxPerTxExceeded)));
}

#[test]
fn test_hostile_window_budget_exhausted_then_rolls_over() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);
    let allowed = vec![&f.env, f.merchant.clone()];
    client.register_agent(&f.agent_pk, &10_0000000, &15_0000000, &3600, &1_700_086_400, &allowed);

    let deadline = 1_700_010_000;
    let h1 = BytesN::from_array(&f.env, &[11u8; 32]);
    let s1 = sign_intent(&f, &f.merchant, 10_0000000, &h1, 1, deadline);
    client.pay_x402(&f.agent_pk, &f.merchant, &10_0000000, &h1, &1, &deadline, &s1);

    // Second 10-unit call exceeds 15-unit window budget
    let h2 = BytesN::from_array(&f.env, &[12u8; 32]);
    let s2 = sign_intent(&f, &f.merchant, 10_0000000, &h2, 2, deadline);
    let res = client.try_pay_x402(&f.agent_pk, &f.merchant, &10_0000000, &h2, &2, &deadline, &s2);
    assert_eq!(res, Err(Ok(GuardError::WindowLimitExceeded)));

    // Advance ledger past 1h window -> budget resets
    f.env.ledger().set_timestamp(1_700_003_601);
    client.pay_x402(&f.agent_pk, &f.merchant, &10_0000000, &h2, &2, &deadline, &s2);
    assert_eq!(client.get_info().total_paid, 20_0000000);
}

#[test]
fn test_hostile_unallowlisted_recipient_blocked() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);
    let allowed = vec![&f.env, f.merchant.clone()];
    client.register_agent(&f.agent_pk, &10_0000000, &50_0000000, &3600, &1_700_086_400, &allowed);

    let h = BytesN::from_array(&f.env, &[20u8; 32]);
    let deadline = 1_700_000_600;
    let sig = sign_intent(&f, &f.attacker, 5_0000000, &h, 1, deadline);

    let res = client.try_pay_x402(&f.agent_pk, &f.attacker, &5_0000000, &h, &1, &deadline, &sig);
    assert_eq!(res, Err(Ok(GuardError::RecipientNotAllowed)));
}

#[test]
fn test_hostile_revoked_and_replayed_blocked() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);
    let allowed = vec![&f.env, f.merchant.clone()];
    client.register_agent(&f.agent_pk, &10_0000000, &50_0000000, &3600, &1_700_086_400, &allowed);

    let h1 = BytesN::from_array(&f.env, &[30u8; 32]);
    let deadline = 1_700_000_600;
    let s1 = sign_intent(&f, &f.merchant, 5_0000000, &h1, 7, deadline);
    client.pay_x402(&f.agent_pk, &f.merchant, &5_0000000, &h1, &7, &deadline, &s1);

    // Replay same nonce -> blocked
    let h2 = BytesN::from_array(&f.env, &[31u8; 32]);
    let s2 = sign_intent(&f, &f.merchant, 5_0000000, &h2, 7, deadline);
    let replay = client.try_pay_x402(&f.agent_pk, &f.merchant, &5_0000000, &h2, &7, &deadline, &s2);
    assert_eq!(replay, Err(Ok(GuardError::NonceAlreadyUsed)));

    // Revoke agent -> subsequent payment blocked
    client.revoke_agent(&f.agent_pk);
    let h3 = BytesN::from_array(&f.env, &[32u8; 32]);
    let s3 = sign_intent(&f, &f.merchant, 5_0000000, &h3, 8, deadline);
    let revoked = client.try_pay_x402(&f.agent_pk, &f.merchant, &5_0000000, &h3, &8, &deadline, &s3);
    assert_eq!(revoked, Err(Ok(GuardError::AgentRevoked)));
}

fn bls_keygen(env: &Env, scalar_u32: u32) -> (Bls12381Fr, BytesN<96>, BytesN<192>) {
    let bls = env.crypto().bls12_381();
    let sk = Bls12381Fr::from_u256(U256::from_u32(env, scalar_u32));
    let g1 = AgentGuardContract::g1_generator(env);
    let pk: Bls12381G1Affine = bls.g1_mul(&g1, &sk);
    let pk_bytes = pk.to_bytes();
    let dst_pop = Bytes::from_slice(env, DST_POP);
    let h_pop = bls.hash_to_g2(&Bytes::from_slice(env, &pk_bytes.to_array()), &dst_pop);
    let pop: Bls12381G2Affine = bls.g2_mul(&h_pop, &sk);
    (sk, pk_bytes, pop.to_bytes())
}

#[test]
fn test_bls12_381_watchtower_jury_quorum_slashing_and_hostile_checks() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);
    let token = TokenClient::new(&f.env, &f.token_id);

    // Mint 200 units to merchant so it can stake a 100-unit SLA bond
    StellarAssetClient::new(&f.env, &f.token_id).mint(&f.merchant, &200_0000000);
    let bond = client.stake_provider_bond(&f.merchant, &100_0000000);
    assert_eq!(bond.staked, 100_0000000);

    // Register 3 watchtower AI verifier agents with valid BLS12-381 PoP
    let wt0 = Address::generate(&f.env);
    let wt1 = Address::generate(&f.env);
    let wt2 = Address::generate(&f.env);
    let (sk0, pk0, pop0) = bls_keygen(&f.env, 101);
    let (sk1, pk1, pop1) = bls_keygen(&f.env, 202);
    let (_sk2, pk2, pop2) = bls_keygen(&f.env, 303);

    // Hostile PoP check: wrong PoP (pop1 paired with pk0) must revert with InvalidBlsPop
    let bad_pop = client.try_register_watchtower(&wt0, &pk0, &pop1);
    assert_eq!(bad_pop, Err(Ok(GuardError::InvalidBlsPop)));

    assert_eq!(client.register_watchtower(&wt0, &pk0, &pop0), 0);
    assert_eq!(client.register_watchtower(&wt1, &pk1, &pop1), 1);
    assert_eq!(client.register_watchtower(&wt2, &pk2, &pop2), 2);
    client.set_jury_quorum(&2);

    // Agent pays merchant 10 units via x402
    let allowed = vec![&f.env, f.merchant.clone()];
    client.register_agent(&f.agent_pk, &10_0000000, &50_0000000, &3600, &1_700_086_400, &allowed);
    let req_hash = BytesN::from_array(&f.env, &[99u8; 32]);
    let deadline = 1_700_000_600;
    let sig = sign_intent(&f, &f.merchant, 10_0000000, &req_hash, 1, deadline);
    client.pay_x402(&f.agent_pk, &f.merchant, &10_0000000, &req_hash, &1, &deadline, &sig);

    // Merchant breaches SLA -> watchtowers 0 and 1 sign breach digest with BLS12-381
    let reason_hash = BytesN::from_array(&f.env, &[77u8; 32]);
    let breach_msg = f.env.as_contract(&f.contract_id, || {
        AgentGuardContract::compute_slash_message(&f.env, &req_hash, &reason_hash)
    });
    let bls = f.env.crypto().bls12_381();
    let h_msg = bls.hash_to_g2(&breach_msg, &Bytes::from_slice(&f.env, DST_SIG));
    let sig0 = bls.g2_mul(&h_msg, &sk0);
    let sig1 = bls.g2_mul(&h_msg, &sk1);
    let agg_sig = bls.g2_add(&sig0, &sig1);

    // Hostile: 1-of-3 quorum must revert with InsufficientQuorum
    let low_q = client.try_slash_with_quorum(&req_hash, &reason_hash, &0b001, &sig0.to_bytes());
    assert_eq!(low_q, Err(Ok(GuardError::InsufficientQuorum)));

    // Valid 2-of-3 aggregate signature -> 1 pairing_check slashes 20 units (10 refund + 5/wt bounty)
    let res = client.slash_with_quorum(&req_hash, &reason_hash, &0b011, &agg_sig.to_bytes());
    assert_eq!(res.slashed_total, 20_0000000);
    assert_eq!(res.refunded_to_vault, 10_0000000);
    assert_eq!(res.watchtower_bounty_each, 5_0000000);
    assert_eq!(res.quorum_signers, 2);
    assert_eq!(token.balance(&wt0), 5_0000000);
    assert_eq!(token.balance(&wt1), 5_0000000);
    assert_eq!(token.balance(&wt2), 0);
    assert_eq!(client.get_provider_bond(&f.merchant).unwrap().staked, 80_0000000);

    // Hostile: double-slashing same receipt must revert with AlreadySlashed
    let replay = client.try_slash_with_quorum(&req_hash, &reason_hash, &0b011, &agg_sig.to_bytes());
    assert_eq!(replay, Err(Ok(GuardError::AlreadySlashed)));
}

#[test]
fn test_security_audit_regressions_bond_segregation_infinity_and_duplicates() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);

    // 1. Bond segregation: merchant stakes 100 units; vault has 1000 own + 100 bond = 1100 total.
    // Owner trying to withdraw 1050 (touching provider bond) MUST revert with InsufficientVaultFunds.
    StellarAssetClient::new(&f.env, &f.token_id).mint(&f.merchant, &100_0000000);
    client.stake_provider_bond(&f.merchant, &100_0000000);
    let drain = client.try_withdraw(&f.attacker, &1_050_0000000);
    assert_eq!(drain, Err(Ok(GuardError::InsufficientVaultFunds)));

    // 2. BLS12-381 point-at-infinity (0x40 flag) MUST be rejected before pairing check.
    let wt0 = Address::generate(&f.env);
    let mut inf_g1 = [0u8; 96];
    inf_g1[0] = 0x40;
    let mut inf_g2 = [0u8; 192];
    inf_g2[0] = 0x40;
    let inf_res = client.try_register_watchtower(
        &wt0,
        &BytesN::from_array(&f.env, &inf_g1),
        &BytesN::from_array(&f.env, &inf_g2),
    );
    assert_eq!(inf_res, Err(Ok(GuardError::InvalidBlsSubgroup)));

    // 3. Duplicate watchtower pk_g1 or addr MUST be rejected.
    let wt1 = Address::generate(&f.env);
    let (_sk0, pk0, pop0) = bls_keygen(&f.env, 505);
    assert_eq!(client.register_watchtower(&wt0, &pk0, &pop0), 0);
    let dup_pk = client.try_register_watchtower(&wt1, &pk0, &pop0);
    assert_eq!(dup_pk, Err(Ok(GuardError::DuplicateWatchtower)));
}

#[test]
fn test_check_auth_owner_bond_block_and_batched_agent_bond_segregation() {
    let f = setup();
    let client = AgentGuardContractClient::new(&f.env, &f.contract_id);

    // Merchant stakes 100 units; vault has 1000 unencumbered + 100 bond = 1100 total.
    StellarAssetClient::new(&f.env, &f.token_id).mint(&f.merchant, &100_0000000);
    client.stake_provider_bond(&f.merchant, &100_0000000);

    let owner_signing = SigningKey::from_bytes(&[7u8; 32]);
    let payload_hash = f.env.crypto().sha256(&Bytes::from_slice(&f.env, b"sag_check_auth_payload"));
    let payload_bytes = payload_hash.to_array();
    let owner_sig = BytesN::from_array(&f.env, &owner_signing.sign(&payload_bytes).to_bytes());
    let agent_sig = BytesN::from_array(&f.env, &f.agent_signing.sign(&payload_bytes).to_bytes());

    let make_transfer_ctx = |to: &Address, amount: i128| {
        Context::Contract(ContractContext {
            contract: f.token_id.clone(),
            fn_name: symbol_short!("transfer"),
            args: vec![
                &f.env,
                f.contract_id.clone().into_val(&f.env),
                to.clone().into_val(&f.env),
                amount.into_val(&f.env),
            ],
        })
    };

    // 1. Owner attempting direct SAC.transfer via __check_auth MUST be blocked (must use withdraw()).
    let owner_direct = f.env.as_contract(&f.contract_id, || {
        AgentGuardContract::__check_auth(
            f.env.clone(),
            payload_hash.clone(),
            AccountSignature::Owner(owner_sig.clone()),
            vec![&f.env, make_transfer_ctx(&f.attacker, 1_050_0000000)],
        )
    });
    assert_eq!(owner_direct, Err(GuardError::UnauthorizedContext));

    // 2. Empty auth_contexts MUST be rejected.
    let empty_res = f.env.as_contract(&f.contract_id, || {
        AgentGuardContract::__check_auth(
            f.env.clone(),
            payload_hash.clone(),
            AccountSignature::Agent(f.agent_pk.clone(), agent_sig.clone()),
            vec![&f.env],
        )
    });
    assert_eq!(empty_res, Err(GuardError::UnauthorizedContext));

    // 3. Batched agent transfers (600 + 500 = 1100 > 1000 unencumbered) MUST fail cumulative bond check.
    let allowed = vec![&f.env, f.merchant.clone()];
    client.register_agent(
        &f.agent_pk,
        &700_0000000,
        &1_500_0000000,
        &3600,
        &1_700_086_400,
        &allowed,
    );
    let batch_drain = f.env.as_contract(&f.contract_id, || {
        AgentGuardContract::__check_auth(
            f.env.clone(),
            payload_hash.clone(),
            AccountSignature::Agent(f.agent_pk.clone(), agent_sig.clone()),
            vec![
                &f.env,
                make_transfer_ctx(&f.merchant, 600_0000000),
                make_transfer_ctx(&f.merchant, 500_0000000),
            ],
        )
    });
    assert_eq!(batch_drain, Err(GuardError::InsufficientVaultFunds));
}
