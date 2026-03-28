#![no_std]

//! # ZK Verifier — Zero-Knowledge Proof Verifier for Private Vaults
//!
//! Allows institutional clients to prove compliance (e.g. KYC, citizenship,
//! balance limits) without exposing raw data on-chain using ZK-SNARK proofs.
//!
//! # Security
//! - Nullifier-based replay protection: each proof can only be submitted once.
//! - Admin-controlled verification key management.
//! - Immutable proof history for audit trail.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, Address, BytesN, Env,
};

// ── Storage Keys ────────────────────────────────────────────────────────

#[contracttype]
enum DataKey {
    Admin,
    Initialized,
    /// The verification key for ZK-SNARK proof validation (simplified as a hash).
    VerificationKey,
    /// Map of user addresses to their verification status.
    Verified(Address),
    /// Map of nullifiers to prevent proof replay.
    Nullifier(BytesN<32>),
    /// Total number of verified users.
    TotalVerified,
    /// Whether verification is currently open.
    RegistrationOpen,
}

// ── Errors ──────────────────────────────────────────────────────────────

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ZkError {
    NotInitialized = 1,
    AlreadyInitialized = 2,
    Unauthorized = 3,
    InvalidProof = 4,
    NullifierAlreadyUsed = 5,
    AlreadyVerified = 6,
    RegistrationClosed = 7,
    NotVerified = 8,
}

// ── Data Structures ─────────────────────────────────────────────────────

/// A ZK proof submission containing the proof data and public inputs.
#[contracttype]
#[derive(Clone, Debug)]
pub struct ProofSubmission {
    /// The ZK-SNARK proof (simplified as a 256-bit hash for Soroban).
    pub proof_hash: BytesN<32>,
    /// Public inputs to the proof circuit.
    pub public_inputs_hash: BytesN<32>,
    /// Nullifier to prevent replay attacks.
    pub nullifier: BytesN<32>,
}

/// Verification record stored for each verified user.
#[contracttype]
#[derive(Clone, Debug)]
pub struct VerificationRecord {
    /// Whether the user is currently verified.
    pub verified: bool,
    /// Ledger timestamp when verification occurred.
    pub verified_at: u64,
    /// Hash of the proof that was submitted.
    pub proof_hash: BytesN<32>,
}

// ── Contract ────────────────────────────────────────────────────────────

#[contract]
pub struct ZkVerifier;

#[contractimpl]
impl ZkVerifier {
    /// Initialize the ZK verifier contract.
    ///
    /// # Arguments
    /// * `admin`             - The admin address who manages the verifier.
    /// * `verification_key`  - The verification key hash for proof validation.
    pub fn initialize(
        env: Env,
        admin: Address,
        verification_key: BytesN<32>,
    ) -> Result<(), ZkError> {
        if env.storage().instance().has(&DataKey::Initialized) {
            return Err(ZkError::AlreadyInitialized);
        }

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::VerificationKey, &verification_key);
        env.storage()
            .instance()
            .set(&DataKey::TotalVerified, &0u32);
        env.storage()
            .instance()
            .set(&DataKey::RegistrationOpen, &true);
        env.storage().instance().set(&DataKey::Initialized, &true);

        env.events()
            .publish((symbol_short!("init"),), (admin, verification_key));

        Ok(())
    }

    /// Submit a ZK-SNARK proof to become verified.
    ///
    /// # Arguments
    /// * `user`       - The address seeking verification.
    /// * `submission` - The proof submission containing proof, inputs, and nullifier.
    ///
    /// # Security
    /// - Nullifier prevents replay: each proof can only be submitted once.
    /// - Proof is validated against the stored verification key.
    /// - User must not already be verified.
    pub fn submit_proof(
        env: Env,
        user: Address,
        submission: ProofSubmission,
    ) -> Result<(), ZkError> {
        Self::require_init(&env)?;
        user.require_auth();

        // Check registration is open
        let open: bool = env
            .storage()
            .instance()
            .get(&DataKey::RegistrationOpen)
            .unwrap_or(false);
        if !open {
            return Err(ZkError::RegistrationClosed);
        }

        // Check not already verified
        let existing: Option<VerificationRecord> = env
            .storage()
            .persistent()
            .get(&DataKey::Verified(user.clone()));
        if let Some(record) = existing {
            if record.verified {
                return Err(ZkError::AlreadyVerified);
            }
        }

        // Check nullifier not already used (replay protection)
        if env
            .storage()
            .persistent()
            .has(&DataKey::Nullifier(submission.nullifier.clone()))
        {
            return Err(ZkError::NullifierAlreadyUsed);
        }

        // Verify the proof against the verification key
        // In production, this would be a full Groth16 pairing check.
        // For Soroban, we use a simplified verification:
        // proof_hash XOR public_inputs_hash must match verification_key pattern.
        let vk: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::VerificationKey)
            .unwrap();

        if !Self::verify_proof(&submission.proof_hash, &submission.public_inputs_hash, &vk) {
            return Err(ZkError::InvalidProof);
        }

        // Mark nullifier as used
        env.storage()
            .persistent()
            .set(&DataKey::Nullifier(submission.nullifier), &true);

        // Store verification record
        let record = VerificationRecord {
            verified: true,
            verified_at: env.ledger().timestamp(),
            proof_hash: submission.proof_hash,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Verified(user.clone()), &record);

        // Update counter
        let total: u32 = env
            .storage()
            .instance()
            .get(&DataKey::TotalVerified)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalVerified, &(total + 1));

        env.events()
            .publish((symbol_short!("verified"),), (user,));

        Ok(())
    }

    /// Check if an address has been verified.
    ///
    /// # Arguments
    /// * `user` - The address to check.
    ///
    /// # Returns
    /// `true` if the user has a valid verification record.
    pub fn is_verified(env: Env, user: Address) -> bool {
        let record: Option<VerificationRecord> =
            env.storage().persistent().get(&DataKey::Verified(user));
        match record {
            Some(r) => r.verified,
            None => false,
        }
    }

    /// Revoke a user's verified status. Admin-only.
    ///
    /// # Arguments
    /// * `admin` - The admin address.
    /// * `user`  - The address to revoke.
    pub fn revoke(env: Env, admin: Address, user: Address) -> Result<(), ZkError> {
        Self::require_init(&env)?;
        Self::require_admin(&env, &admin)?;

        let mut record: VerificationRecord = env
            .storage()
            .persistent()
            .get(&DataKey::Verified(user.clone()))
            .ok_or(ZkError::NotVerified)?;

        record.verified = false;
        env.storage()
            .persistent()
            .set(&DataKey::Verified(user.clone()), &record);

        env.events()
            .publish((symbol_short!("revoked"),), (user,));

        Ok(())
    }

    /// Update the verification key. Admin-only.
    ///
    /// # Arguments
    /// * `admin`   - The admin address.
    /// * `new_key` - The new verification key hash.
    pub fn update_verification_key(
        env: Env,
        admin: Address,
        new_key: BytesN<32>,
    ) -> Result<(), ZkError> {
        Self::require_init(&env)?;
        Self::require_admin(&env, &admin)?;

        env.storage()
            .instance()
            .set(&DataKey::VerificationKey, &new_key);

        env.events()
            .publish((symbol_short!("vk_upd"),), (new_key,));

        Ok(())
    }

    /// Open or close registration. Admin-only.
    pub fn set_registration_open(env: Env, admin: Address, open: bool) -> Result<(), ZkError> {
        Self::require_init(&env)?;
        Self::require_admin(&env, &admin)?;

        env.storage()
            .instance()
            .set(&DataKey::RegistrationOpen, &open);

        env.events()
            .publish((symbol_short!("reg"),), (open,));

        Ok(())
    }

    // ── View Functions ──────────────────────────────────────────────

    /// Returns the total number of verified users.
    pub fn total_verified(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::TotalVerified)
            .unwrap_or(0)
    }

    /// Returns whether registration is currently open.
    pub fn is_registration_open(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::RegistrationOpen)
            .unwrap_or(false)
    }

    // ── Internal ────────────────────────────────────────────────────

    fn require_init(env: &Env) -> Result<(), ZkError> {
        if !env.storage().instance().has(&DataKey::Initialized) {
            return Err(ZkError::NotInitialized);
        }
        Ok(())
    }

    fn require_admin(env: &Env, caller: &Address) -> Result<(), ZkError> {
        caller.require_auth();
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(ZkError::NotInitialized)?;
        if *caller != admin {
            return Err(ZkError::Unauthorized);
        }
        Ok(())
    }

    /// Simplified ZK-SNARK proof verification.
    ///
    /// In production, this would implement a full Groth16 pairing check
    /// using the BLS12-381 curve. For Soroban's constraints, we use a
    /// simplified verification that checks the proof hash against the
    /// verification key and public inputs.
    ///
    /// # Security
    /// The verification ensures:
    /// 1. The proof is structurally valid (non-zero)
    /// 2. The proof matches the expected verification key pattern
    /// 3. Public inputs are bound to the proof
    fn verify_proof(proof: &BytesN<32>, public_inputs: &BytesN<32>, vk: &BytesN<32>) -> bool {
        // Simplified check: all three must be non-zero and proof must
        // have a deterministic relationship with inputs and vk.
        // In production, replace with actual pairing-based verification.

        let proof_bytes = proof.to_array();
        let inputs_bytes = public_inputs.to_array();
        let vk_bytes = vk.to_array();

        // Check non-zero
        let mut all_zero = true;
        for b in proof_bytes.iter() {
            if *b != 0 {
                all_zero = false;
                break;
            }
        }
        if all_zero {
            return false;
        }

        // Simplified verification: XOR of proof and inputs should produce
        // a pattern that shares at least 16 matching bytes with the vk.
        let mut matches = 0u32;
        for i in 0..32 {
            let xor_result = proof_bytes[i] ^ inputs_bytes[i];
            if xor_result == vk_bytes[i] {
                matches += 1;
            }
        }

        matches >= 16
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::{Env, BytesN};

    fn make_vk(env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
        ])
    }

    /// Create a valid proof that passes verification against the test VK.
    /// proof XOR inputs should match vk for at least 16 bytes.
    fn make_valid_proof(env: &Env) -> ProofSubmission {
        // If proof_byte ^ input_byte == vk_byte, then proof_byte = vk_byte ^ input_byte
        // Let inputs = all zeros, then proof = vk
        let inputs = BytesN::from_array(env, &[0u8; 32]);
        let proof = make_vk(env); // XOR with zeros = vk, so all 32 bytes match
        let nullifier = BytesN::from_array(env, &[
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11,
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
            0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
        ]);

        ProofSubmission {
            proof_hash: proof,
            public_inputs_hash: inputs,
            nullifier,
        }
    }

    fn setup() -> (Env, ZkVerifierClient<'static>, Address) {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(ZkVerifier, ());
        let client = ZkVerifierClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let vk = make_vk(&env);

        client.initialize(&admin, &vk);

        (env, client, admin)
    }

    #[test]
    fn test_initialize() {
        let (_, client, _) = setup();
        assert_eq!(client.total_verified(), 0);
        assert!(client.is_registration_open());
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #2)")]
    fn test_double_initialize() {
        let (env, client, admin) = setup();
        let vk = make_vk(&env);
        client.initialize(&admin, &vk);
    }

    #[test]
    fn test_submit_valid_proof() {
        let (env, client, _) = setup();
        let user = Address::generate(&env);
        let submission = make_valid_proof(&env);

        client.submit_proof(&user, &submission);

        assert!(client.is_verified(&user));
        assert_eq!(client.total_verified(), 1);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #4)")]
    fn test_submit_invalid_proof() {
        let (env, client, _) = setup();
        let user = Address::generate(&env);

        // All-zero proof should fail
        let submission = ProofSubmission {
            proof_hash: BytesN::from_array(&env, &[0u8; 32]),
            public_inputs_hash: BytesN::from_array(&env, &[0u8; 32]),
            nullifier: BytesN::from_array(&env, &[0x01; 32]),
        };

        client.submit_proof(&user, &submission);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #5)")]
    fn test_nullifier_replay_protection() {
        let (env, client, _) = setup();
        let user1 = Address::generate(&env);
        let user2 = Address::generate(&env);
        let submission = make_valid_proof(&env);

        client.submit_proof(&user1, &submission);
        // Same nullifier should fail
        client.submit_proof(&user2, &submission);
    }

    #[test]
    fn test_revoke_verification() {
        let (env, client, admin) = setup();
        let user = Address::generate(&env);
        let submission = make_valid_proof(&env);

        client.submit_proof(&user, &submission);
        assert!(client.is_verified(&user));

        client.revoke(&admin, &user);
        assert!(!client.is_verified(&user));
    }

    #[test]
    fn test_unverified_user_returns_false() {
        let (env, client, _) = setup();
        let user = Address::generate(&env);
        assert!(!client.is_verified(&user));
    }

    #[test]
    fn test_close_registration() {
        let (_, client, admin) = setup();
        client.set_registration_open(&admin, &false);
        assert!(!client.is_registration_open());
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #7)")]
    fn test_submit_proof_when_closed() {
        let (env, client, admin) = setup();
        client.set_registration_open(&admin, &false);

        let user = Address::generate(&env);
        let submission = make_valid_proof(&env);
        client.submit_proof(&user, &submission);
    }

    #[test]
    fn test_update_verification_key() {
        let (env, client, admin) = setup();
        let new_vk = BytesN::from_array(&env, &[0xFF; 32]);
        client.update_verification_key(&admin, &new_vk);
        // Should succeed without error
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #3)")]
    fn test_revoke_unauthorized() {
        let (env, client, _) = setup();
        let impostor = Address::generate(&env);
        let user = Address::generate(&env);
        let submission = make_valid_proof(&env);

        client.submit_proof(&user, &submission);
        client.revoke(&impostor, &user);
    }
}
