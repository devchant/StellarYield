#![no_std]

//! # Auto-Compounder Strategy — Multi-Hop Yield Aggregator
//!
//! A fully automated smart contract strategy that:
//! 1. Claims rewards from a secondary Stellar protocol
//! 2. Swaps rewards for the base asset via a DEX router
//! 3. Re-deposits into the primary vault and updates the share price
//!
//! Includes intra-transaction slippage checks to prevent front-running.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, token, vec, Address, Env,
    IntoVal, Symbol, Val,
};

// ── Storage Keys ────────────────────────────────────────────────────────

#[contracttype]
enum DataKey {
    Admin,
    Initialized,
    /// The primary yield vault address to compound into.
    Vault,
    /// The external protocol from which we claim rewards.
    RewardProtocol,
    /// The reward token address (e.g. protocol governance token).
    RewardToken,
    /// The base token address that the vault accepts (e.g. USDC).
    BaseToken,
    /// The DEX router contract address for swaps.
    DexRouter,
    /// Total amount harvested (cumulative).
    TotalHarvested,
    /// Maximum slippage tolerance in basis points (default: 100 = 1%).
    MaxSlippageBps,
    /// Harvest deadline window in seconds.
    DeadlineWindow,
    /// Whether the strategy is paused.
    Paused,
}

// ── Errors ──────────────────────────────────────────────────────────────

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum StrategyError {
    NotInitialized = 1,
    AlreadyInitialized = 2,
    Unauthorized = 3,
    ZeroAmount = 4,
    SlippageExceeded = 5,
    Paused = 6,
    DeadlineExpired = 7,
    NoRewards = 8,
}

// ── Contract ────────────────────────────────────────────────────────────

#[contract]
pub struct AutoCompounder;

#[contractimpl]
impl AutoCompounder {
    /// Initialize the auto-compounder strategy.
    ///
    /// # Arguments
    /// * `admin`           - Strategy admin address.
    /// * `vault`           - Primary yield vault to compound into.
    /// * `reward_protocol` - External protocol that generates rewards.
    /// * `reward_token`    - Token received as rewards.
    /// * `base_token`      - Base token accepted by the vault (e.g. USDC).
    /// * `dex_router`      - DEX router for swap execution.
    pub fn initialize(
        env: Env,
        admin: Address,
        vault: Address,
        reward_protocol: Address,
        reward_token: Address,
        base_token: Address,
        dex_router: Address,
    ) -> Result<(), StrategyError> {
        if env.storage().instance().has(&DataKey::Initialized) {
            return Err(StrategyError::AlreadyInitialized);
        }

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Vault, &vault);
        env.storage()
            .instance()
            .set(&DataKey::RewardProtocol, &reward_protocol);
        env.storage()
            .instance()
            .set(&DataKey::RewardToken, &reward_token);
        env.storage()
            .instance()
            .set(&DataKey::BaseToken, &base_token);
        env.storage()
            .instance()
            .set(&DataKey::DexRouter, &dex_router);
        env.storage()
            .instance()
            .set(&DataKey::TotalHarvested, &0i128);
        env.storage()
            .instance()
            .set(&DataKey::MaxSlippageBps, &100u32); // 1% default
        env.storage()
            .instance()
            .set(&DataKey::DeadlineWindow, &300u64); // 5 min default
        env.storage().instance().set(&DataKey::Initialized, &true);

        env.events()
            .publish((symbol_short!("init"),), (admin, vault, dex_router));

        Ok(())
    }

    /// Harvest rewards, swap for base asset, and re-deposit into vault.
    ///
    /// This is the core auto-compound function that executes atomically:
    /// 1. Claim rewards from the external protocol
    /// 2. Swap rewards for the base asset via DEX
    /// 3. Re-deposit into the primary vault
    ///
    /// # Arguments
    /// * `caller`         - Must be admin (front-running protection).
    /// * `min_amount_out` - Minimum base tokens expected from swap (slippage protection).
    /// * `deadline`       - Unix timestamp after which the transaction expires.
    ///
    /// # Returns
    /// Net amount compounded into the vault.
    ///
    /// # Security
    /// - Slippage check: `swap_output >= min_amount_out`
    /// - Deadline check: `block_timestamp <= deadline`
    /// - Admin-only: prevents MEV/front-running by restricting callers
    pub fn harvest(
        env: Env,
        caller: Address,
        min_amount_out: i128,
        deadline: u64,
    ) -> Result<i128, StrategyError> {
        Self::require_init(&env)?;
        Self::require_not_paused(&env)?;
        Self::require_admin(&env, &caller)?;

        // Check deadline
        if env.ledger().timestamp() > deadline {
            return Err(StrategyError::DeadlineExpired);
        }

        let reward_protocol: Address = env
            .storage()
            .instance()
            .get(&DataKey::RewardProtocol)
            .unwrap();
        let reward_token: Address =
            env.storage().instance().get(&DataKey::RewardToken).unwrap();
        let base_token: Address = env.storage().instance().get(&DataKey::BaseToken).unwrap();
        let dex_router: Address = env.storage().instance().get(&DataKey::DexRouter).unwrap();
        let vault: Address = env.storage().instance().get(&DataKey::Vault).unwrap();

        let contract_addr = env.current_contract_address();

        // Step 1: Claim rewards from underlying protocol
        let claim_args: soroban_sdk::Vec<Val> =
            vec![&env, contract_addr.clone().into_val(&env)];
        env.invoke_contract::<()>(
            &reward_protocol,
            &Symbol::new(&env, "claim_rewards"),
            claim_args,
        );

        // Step 2: Check reward balance
        let reward_client = token::Client::new(&env, &reward_token);
        let reward_balance = reward_client.balance(&contract_addr);
        if reward_balance <= 0 {
            return Err(StrategyError::NoRewards);
        }

        // Step 3: Swap rewards for base asset via DEX router
        let swap_args: soroban_sdk::Vec<Val> = vec![
            &env,
            reward_token.into_val(&env),
            base_token.clone().into_val(&env),
            reward_balance.into_val(&env),
            min_amount_out.into_val(&env),
        ];
        let amount_out: i128 =
            env.invoke_contract(&dex_router, &Symbol::new(&env, "swap"), swap_args);

        // Step 4: Verify slippage protection
        if amount_out < min_amount_out {
            return Err(StrategyError::SlippageExceeded);
        }

        // Step 5: Validate against max slippage tolerance
        let max_slippage_bps: u32 = env
            .storage()
            .instance()
            .get(&DataKey::MaxSlippageBps)
            .unwrap_or(100);
        let min_acceptable =
            (reward_balance * (10000 - max_slippage_bps as i128)) / 10000;
        if amount_out < min_acceptable {
            return Err(StrategyError::SlippageExceeded);
        }

        // Step 6: Deposit into vault
        let deposit_args: soroban_sdk::Vec<Val> = vec![
            &env,
            contract_addr.clone().into_val(&env),
            amount_out.into_val(&env),
        ];
        env.invoke_contract::<i128>(&vault, &Symbol::new(&env, "deposit"), deposit_args);

        // Step 7: Update accounting
        let total_harvested: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalHarvested)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalHarvested, &(total_harvested + amount_out));

        env.events().publish(
            (symbol_short!("harvest"),),
            (caller, reward_balance, amount_out),
        );

        Ok(amount_out)
    }

    /// Update strategy parameters. Admin-only.
    ///
    /// # Arguments
    /// * `admin`          - Admin address.
    /// * `max_slippage`   - Maximum slippage in basis points.
    /// * `deadline_window` - Transaction deadline window in seconds.
    pub fn set_params(
        env: Env,
        admin: Address,
        max_slippage: u32,
        deadline_window: u64,
    ) -> Result<(), StrategyError> {
        Self::require_init(&env)?;
        Self::require_admin(&env, &admin)?;

        if max_slippage == 0 || max_slippage > 1000 {
            return Err(StrategyError::ZeroAmount);
        }

        env.storage()
            .instance()
            .set(&DataKey::MaxSlippageBps, &max_slippage);
        env.storage()
            .instance()
            .set(&DataKey::DeadlineWindow, &deadline_window);

        env.events()
            .publish((symbol_short!("params"),), (max_slippage, deadline_window));

        Ok(())
    }

    /// Pause or unpause the strategy. Admin-only.
    pub fn set_paused(env: Env, admin: Address, paused: bool) -> Result<(), StrategyError> {
        Self::require_init(&env)?;
        Self::require_admin(&env, &admin)?;

        env.storage().instance().set(&DataKey::Paused, &paused);

        env.events()
            .publish((symbol_short!("paused"),), (paused,));

        Ok(())
    }

    // ── View Functions ──────────────────────────────────────────────

    /// Returns the total amount harvested by this strategy.
    pub fn total_harvested(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::TotalHarvested)
            .unwrap_or(0)
    }

    /// Returns the current max slippage tolerance in basis points.
    pub fn max_slippage_bps(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::MaxSlippageBps)
            .unwrap_or(100)
    }

    /// Returns whether the strategy is paused.
    pub fn is_paused(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false)
    }

    // ── Internal ────────────────────────────────────────────────────

    fn require_init(env: &Env) -> Result<(), StrategyError> {
        if !env.storage().instance().has(&DataKey::Initialized) {
            return Err(StrategyError::NotInitialized);
        }
        Ok(())
    }

    fn require_admin(env: &Env, caller: &Address) -> Result<(), StrategyError> {
        caller.require_auth();
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(StrategyError::NotInitialized)?;
        if *caller != admin {
            return Err(StrategyError::Unauthorized);
        }
        Ok(())
    }

    fn require_not_paused(env: &Env) -> Result<(), StrategyError> {
        let paused: bool = env
            .storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false);
        if paused {
            return Err(StrategyError::Paused);
        }
        Ok(())
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::Env;

    fn setup() -> (Env, AutoCompounderClient<'static>, Address) {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(AutoCompounder, ());
        let client = AutoCompounderClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let vault = Address::generate(&env);
        let reward_protocol = Address::generate(&env);
        let reward_token = Address::generate(&env);
        let base_token = Address::generate(&env);
        let dex_router = Address::generate(&env);

        client.initialize(
            &admin,
            &vault,
            &reward_protocol,
            &reward_token,
            &base_token,
            &dex_router,
        );

        (env, client, admin)
    }

    #[test]
    fn test_initialize() {
        let (_, client, _) = setup();
        assert_eq!(client.total_harvested(), 0);
        assert_eq!(client.max_slippage_bps(), 100);
        assert!(!client.is_paused());
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #2)")]
    fn test_double_initialize_panics() {
        let (env, client, admin) = setup();
        let vault = Address::generate(&env);
        let rp = Address::generate(&env);
        let rt = Address::generate(&env);
        let bt = Address::generate(&env);
        let dr = Address::generate(&env);
        client.initialize(&admin, &vault, &rp, &rt, &bt, &dr);
    }

    #[test]
    fn test_set_params() {
        let (_, client, admin) = setup();
        client.set_params(&admin, &200, &600);
        assert_eq!(client.max_slippage_bps(), 200);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #4)")]
    fn test_set_params_zero_slippage_panics() {
        let (_, client, admin) = setup();
        client.set_params(&admin, &0, &600);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #4)")]
    fn test_set_params_excessive_slippage_panics() {
        let (_, client, admin) = setup();
        client.set_params(&admin, &1001, &600);
    }

    #[test]
    fn test_pause_unpause() {
        let (_, client, admin) = setup();
        client.set_paused(&admin, &true);
        assert!(client.is_paused());
        client.set_paused(&admin, &false);
        assert!(!client.is_paused());
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #3)")]
    fn test_set_params_unauthorized() {
        let (env, client, _) = setup();
        let impostor = Address::generate(&env);
        client.set_params(&impostor, &200, &600);
    }
}
