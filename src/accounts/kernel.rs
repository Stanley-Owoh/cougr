use soroban_sdk::{Address, Env};

use super::device_storage::DeviceStorage;
use super::error::AccountError;
use super::intent::{AuthMethod, AuthResult, IntentSigner, SignedIntent};
use super::policy::{
    ActiveDevicePolicy, DeviceContext, IntentContext, IntentExpiryPolicy, Policy, SessionContext,
    SessionPolicy,
};
use super::replay::ReplayProtection;
use super::secp256r1_auth::{passkey_device_key_id, Secp256r1Storage};
use super::signer::{AccountSigner, DirectAuthSigner, Secp256r1PasskeySigner, SessionAuthSigner};
use super::storage::SessionStorage;

/// Account kernel that separates signer verification, policy evaluation and replay protection.
pub struct AccountKernel {
    owner: Address,
}

impl AccountKernel {
    pub fn new(owner: Address) -> Self {
        Self { owner }
    }

    pub fn owner(&self) -> &Address {
        &self.owner
    }

    pub fn authorize_direct(
        &self,
        env: &Env,
        intent: &SignedIntent,
    ) -> Result<AuthResult, AccountError> {
        self.ensure_target(intent)?;
        self.ensure_hash(env, intent)?;

        let signer = DirectAuthSigner;
        signer.verify(env, &self.owner, intent)?;

        let policy = IntentExpiryPolicy;
        policy.evaluate(
            env,
            &IntentContext {
                account: &self.owner,
                intent,
            },
        )?;

        let consumed =
            ReplayProtection::verify_and_consume_account_nonce(env, &self.owner, intent.nonce)?;

        Ok(AuthResult {
            method: AuthMethod::Direct,
            nonce_consumed: consumed,
            session_key_id: zero_key(env),
            remaining_operations: 0,
        })
    }

    pub fn authorize_session(
        &self,
        env: &Env,
        intent: &SignedIntent,
    ) -> Result<AuthResult, AccountError> {
        self.ensure_target(intent)?;
        self.ensure_hash(env, intent)?;

        let signer = SessionAuthSigner;
        signer.verify(env, &self.owner, intent)?;

        let intent_policy = IntentExpiryPolicy;
        intent_policy.evaluate(
            env,
            &IntentContext {
                account: &self.owner,
                intent,
            },
        )?;

        let policy = SessionPolicy;
        policy.evaluate(
            env,
            &SessionContext {
                account: &self.owner,
                intent,
            },
        )?;

        let updated = SessionStorage::consume_authorized_session(
            env,
            &self.owner,
            &intent.signer.session_key_id,
        )?;

        Ok(AuthResult {
            method: AuthMethod::Session,
            nonce_consumed: updated.next_nonce - 1,
            session_key_id: updated.key_id,
            remaining_operations: updated.scope.max_operations - updated.operations_used,
        })
    }

    pub fn authorize_passkey(
        &self,
        env: &Env,
        intent: &SignedIntent,
    ) -> Result<AuthResult, AccountError> {
        self.ensure_target(intent)?;
        self.ensure_hash(env, intent)?;

        // Accounts without any registered devices have no binding to enforce.
        let bound_device_key = if !DeviceStorage::load_devices(env, &self.owner).is_empty() {
            let passkey = Secp256r1Storage::find_by_label(env, &self.owner, &intent.signer.label)
                .ok_or(AccountError::SignerNotRegistered)?;
            let key_id = passkey_device_key_id(env, &passkey.public_key);
            let device_policy = ActiveDevicePolicy;
            device_policy.evaluate(
                env,
                &DeviceContext {
                    account: &self.owner,
                    key_id: &key_id,
                },
            )?;
            Some(key_id)
        } else {
            None
        };

        let signer = Secp256r1PasskeySigner;
        signer.verify(env, &self.owner, intent)?;

        let policy = IntentExpiryPolicy;
        policy.evaluate(
            env,
            &IntentContext {
                account: &self.owner,
                intent,
            },
        )?;

        let consumed =
            ReplayProtection::verify_and_consume_account_nonce(env, &self.owner, intent.nonce)?;

        if let Some(key_id) = bound_device_key {
            DeviceStorage::update_device(env, &self.owner, &key_id, |d| {
                d.last_used = env.ledger().timestamp();
            })?;
        }

        Ok(AuthResult {
            method: AuthMethod::Passkey,
            nonce_consumed: consumed,
            session_key_id: zero_key(env),
            remaining_operations: 0,
        })
    }

    pub fn authorize(&self, env: &Env, intent: &SignedIntent) -> Result<AuthResult, AccountError> {
        match intent.signer.kind {
            IntentSigner::Direct => self.authorize_direct(env, intent),
            IntentSigner::Session => self.authorize_session(env, intent),
            IntentSigner::Passkey => self.authorize_passkey(env, intent),
        }
    }

    fn ensure_target(&self, intent: &SignedIntent) -> Result<(), AccountError> {
        if intent.account != self.owner {
            return Err(AccountError::Unauthorized);
        }
        Ok(())
    }

    fn ensure_hash(&self, env: &Env, intent: &SignedIntent) -> Result<(), AccountError> {
        if intent.recompute_hash(env) != intent.action_hash {
            return Err(AccountError::InvalidIntent);
        }
        Ok(())
    }
}

fn zero_key(env: &Env) -> soroban_sdk::BytesN<32> {
    soroban_sdk::BytesN::from_array(env, &[0u8; 32])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::intent::SignedIntent;
    use crate::accounts::multi_device::{DeviceManager, DevicePolicy, MultiDeviceProvider};
    use crate::accounts::policy::{
        ActiveDevicePolicy, DeviceContext, GuardianPolicy, RecoveryContext,
    };
    use crate::accounts::recovery::{RecoverableAccount, RecoveryConfig, RecoveryProvider};
    use crate::accounts::secp256r1_auth::Secp256r1Key;
    use crate::accounts::storage::SessionStorage;
    use crate::accounts::types::{GameAction, SessionKey, SessionScope};
    use soroban_sdk::{
        contract, contractimpl, symbol_short, testutils::Address as _, testutils::Ledger as _, vec,
        Address, Bytes, BytesN, Env,
    };

    #[contract]
    pub struct TestContract;

    #[contractimpl]
    impl TestContract {}

    const OWNER_ADDRESS: &str = "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H";
    const CONTRACT_ADDRESS: &str = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";

    const PASSKEY_PUBLIC_KEY: [u8; 65] = [
        0x04, 0x1e, 0x18, 0x53, 0x2f, 0xd4, 0x75, 0x4c, 0x02, 0xf3, 0x04, 0x1d, 0x9c, 0x75, 0xce,
        0xb3, 0x3b, 0x83, 0xff, 0xd8, 0x1a, 0xc7, 0xce, 0x4f, 0xe8, 0x82, 0xcc, 0xb1, 0xc9, 0x8b,
        0xc5, 0x89, 0x6e, 0xa4, 0x6c, 0x31, 0x1c, 0x4e, 0x2f, 0xf4, 0x0d, 0xd9, 0x6a, 0x36, 0x53,
        0xe6, 0xe4, 0x54, 0x45, 0xd3, 0x2d, 0xfe, 0x48, 0x6e, 0xce, 0xd7, 0x5c, 0x7a, 0x90, 0xc6,
        0xa1, 0x88, 0x81, 0xc0, 0xa3,
    ];
    const OTHER_PASSKEY_PUBLIC_KEY: [u8; 65] = [
        0x04, 0x62, 0x3c, 0xb2, 0x7b, 0x2a, 0x45, 0xb9, 0xa6, 0x13, 0xc0, 0x0d, 0x16, 0x5e, 0xdb,
        0xe0, 0x82, 0x93, 0x1f, 0x0d, 0xc4, 0x46, 0x29, 0x8f, 0xe2, 0x7f, 0xed, 0x4b, 0x31, 0x12,
        0x12, 0xa3, 0x75, 0x42, 0x9e, 0x5b, 0xfc, 0x65, 0x6e, 0x3b, 0x07, 0x55, 0x96, 0x63, 0xf2,
        0x0a, 0xca, 0xb7, 0x16, 0x16, 0x3e, 0xa6, 0xdd, 0xbf, 0x25, 0x75, 0x7b, 0x9c, 0x24, 0x62,
        0x57, 0xb2, 0x5a, 0x9f, 0xf2,
    ];
    const PASSKEY_ACTION_HASH: [u8; 32] = [
        0xe3, 0x6e, 0x6d, 0x0f, 0x10, 0xb6, 0x67, 0x45, 0x66, 0xbd, 0xed, 0x8d, 0x49, 0x13, 0xa4,
        0xcd, 0x42, 0x00, 0x0d, 0x70, 0xd3, 0xef, 0xd9, 0xbe, 0x22, 0x42, 0x3c, 0x2a, 0x17, 0xa6,
        0xc3, 0x9c,
    ];
    const PASSKEY_SIGNATURE: [u8; 64] = [
        0xdf, 0x62, 0xb8, 0x39, 0xac, 0x11, 0x3d, 0x76, 0x9a, 0xb5, 0x01, 0x5d, 0xac, 0x95, 0xae,
        0x04, 0x58, 0xed, 0x49, 0x86, 0xd7, 0xf0, 0x4d, 0x4f, 0xdb, 0xf7, 0xc0, 0x09, 0x0b, 0xe8,
        0xe7, 0x42, 0x3c, 0x30, 0x78, 0xca, 0x4d, 0xc5, 0x9d, 0xa0, 0xf9, 0x51, 0x68, 0x9a, 0x3c,
        0xf8, 0xe4, 0x18, 0x74, 0xd8, 0x88, 0x01, 0x7c, 0xe7, 0xb7, 0x23, 0x7e, 0x36, 0x16, 0x94,
        0xb2, 0x42, 0x1c, 0xae,
    ];

    fn fixed_context() -> (Env, Address, Address) {
        let env = Env::default();
        let owner = Address::from_str(&env, OWNER_ADDRESS);
        let contract = Address::from_str(&env, CONTRACT_ADDRESS);
        env.register_at(&contract, TestContract, ());
        (env, owner, contract)
    }

    fn make_action(env: &Env, name: &str) -> GameAction {
        GameAction {
            system_name: soroban_sdk::Symbol::new(env, name),
            data: Bytes::new(env),
        }
    }

    #[test]
    fn test_direct_intent_consumes_account_nonce() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);

        env.as_contract(&contract_id, || {
            let kernel = AccountKernel::new(owner.clone());
            let action = make_action(&env, "move");
            let intent = SignedIntent::direct(&env, owner, action, 0, 99999);

            let result = kernel.authorize(&env, &intent).unwrap();
            assert_eq!(result.method, AuthMethod::Direct);
            assert_eq!(
                ReplayProtection::next_account_nonce(&env, kernel.owner()),
                1
            );
        });
    }

    #[test]
    fn test_session_intent_enforces_scope_budget_and_nonce() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let key_id = BytesN::from_array(&env, &[7u8; 32]);

        env.as_contract(&contract_id, || {
            let kernel = AccountKernel::new(owner.clone());
            let session = SessionKey {
                key_id: key_id.clone(),
                scope: SessionScope {
                    allowed_actions: vec![&env, symbol_short!("move")],
                    max_operations: 2,
                    expires_at: 99999,
                },
                created_at: 0,
                operations_used: 0,
                next_nonce: 0,
            };
            SessionStorage::store(&env, &owner, &session);

            let move_1 = SignedIntent::session(
                &env,
                owner.clone(),
                &key_id,
                make_action(&env, "move"),
                0,
                99999,
            );
            let result_1 = kernel.authorize(&env, &move_1).unwrap();
            assert_eq!(result_1.remaining_operations, 1);

            let move_2 = SignedIntent::session(
                &env,
                owner.clone(),
                &key_id,
                make_action(&env, "move"),
                1,
                99999,
            );
            let result_2 = kernel.authorize(&env, &move_2).unwrap();
            assert_eq!(result_2.remaining_operations, 0);

            let replay = SignedIntent::session(
                &env,
                owner.clone(),
                &key_id,
                make_action(&env, "move"),
                1,
                99999,
            );
            assert_eq!(
                kernel.authorize(&env, &replay),
                Err(AccountError::SessionBudgetExceeded)
            );
        });
    }

    #[test]
    fn test_session_intent_rejects_wrong_nonce_before_budget_consumption() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let key_id = BytesN::from_array(&env, &[8u8; 32]);

        env.as_contract(&contract_id, || {
            let kernel = AccountKernel::new(owner.clone());
            let session = SessionKey {
                key_id: key_id.clone(),
                scope: SessionScope {
                    allowed_actions: vec![&env, symbol_short!("move")],
                    max_operations: 3,
                    expires_at: 99999,
                },
                created_at: 0,
                operations_used: 0,
                next_nonce: 2,
            };
            SessionStorage::store(&env, &owner, &session);

            let wrong_nonce =
                SignedIntent::session(&env, owner, &key_id, make_action(&env, "move"), 1, 99999);
            assert_eq!(
                kernel.authorize(&env, &wrong_nonce),
                Err(AccountError::NonceMismatch)
            );
        });
    }

    #[test]
    fn test_session_intent_rejects_expired_intent() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let key_id = BytesN::from_array(&env, &[8u8; 32]);

        env.as_contract(&contract_id, || {
            let kernel = AccountKernel::new(owner.clone());
            let session = SessionKey {
                key_id: key_id.clone(),
                scope: SessionScope {
                    allowed_actions: vec![&env, symbol_short!("move")],
                    max_operations: 3,
                    expires_at: 99999,
                },
                created_at: 0,
                operations_used: 0,
                next_nonce: 0,
            };
            SessionStorage::store(&env, &owner, &session);

            let expired_intent =
                SignedIntent::session(&env, owner, &key_id, make_action(&env, "move"), 0, 0);
            assert_eq!(
                kernel.authorize(&env, &expired_intent),
                Err(AccountError::IntentExpired)
            );
        });
    }

    fn make_passkey(env: &Env, label: &str, public_key: [u8; 65]) -> Secp256r1Key {
        Secp256r1Key {
            public_key: BytesN::from_array(env, &public_key),
            label: soroban_sdk::Symbol::new(env, label),
            registered_at: 0,
        }
    }

    fn passkey_intent(env: &Env, owner: &Address) -> SignedIntent {
        let intent = SignedIntent::passkey(
            env,
            owner.clone(),
            symbol_short!("pk1"),
            make_action(env, "move"),
            0,
            99999,
            BytesN::from_array(env, &PASSKEY_SIGNATURE),
        );
        assert_eq!(intent.action_hash.to_array(), PASSKEY_ACTION_HASH);
        intent
    }

    #[test]
    fn test_passkey_intent_rejected_when_device_revoked() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);

            let mut devices = DeviceManager::new(
                owner.clone(),
                DevicePolicy {
                    max_devices: 2,
                    auto_revoke_after: 0,
                },
                &env,
            );
            let device = devices
                .register_passkey_device(&env, &key.public_key, symbol_short!("phone"))
                .unwrap();
            devices.revoke_device(&env, &device.key_id).unwrap();

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner);
            assert_eq!(
                kernel.authorize(&env, &intent),
                Err(AccountError::DeviceNotFound)
            );
        });
    }

    #[test]
    fn test_passkey_intent_allowed_after_device_reregister() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);

            let mut devices = DeviceManager::new(
                owner.clone(),
                DevicePolicy {
                    max_devices: 2,
                    auto_revoke_after: 0,
                },
                &env,
            );
            let device = devices
                .register_passkey_device(&env, &key.public_key, symbol_short!("phone"))
                .unwrap();
            devices.revoke_device(&env, &device.key_id).unwrap();
            env.ledger().with_mut(|li| {
                li.timestamp = 100;
            });
            devices
                .register_passkey_device(&env, &key.public_key, symbol_short!("phone"))
                .unwrap();
            env.ledger().with_mut(|li| {
                li.timestamp = 200;
            });

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner);
            assert_eq!(
                kernel.authorize(&env, &intent).unwrap().method,
                AuthMethod::Passkey
            );

            let stored = DeviceManager::load(owner.clone()).list_devices(&env);
            let mut last_used = 0;
            for i in 0..stored.len() {
                if let Some(d) = stored.get(i) {
                    if d.key_id == device.key_id {
                        last_used = d.last_used;
                    }
                }
            }
            assert_eq!(last_used, 200);
        });
    }

    #[test]
    fn test_passkey_intent_rejected_when_device_auto_revoked_by_inactivity() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);

            let mut devices = DeviceManager::new(
                owner.clone(),
                DevicePolicy {
                    max_devices: 2,
                    auto_revoke_after: 100,
                },
                &env,
            );
            devices
                .register_passkey_device(&env, &key.public_key, symbol_short!("phone"))
                .unwrap();

            env.ledger().with_mut(|li| {
                li.timestamp = 1000;
            });

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner);
            assert_eq!(
                kernel.authorize(&env, &intent),
                Err(AccountError::DeviceNotFound)
            );
        });
    }

    #[test]
    fn test_passkey_intent_without_device_registry_still_works() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner);
            assert_eq!(
                kernel.authorize(&env, &intent).unwrap().method,
                AuthMethod::Passkey
            );
        });
    }

    #[test]
    fn test_passkey_intent_with_empty_device_registry_still_works() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);
            DeviceManager::new(
                owner.clone(),
                DevicePolicy {
                    max_devices: 2,
                    auto_revoke_after: 100,
                },
                &env,
            );

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner);
            assert_eq!(
                kernel.authorize(&env, &intent).unwrap().method,
                AuthMethod::Passkey
            );
        });
    }

    #[test]
    fn test_unbound_passkey_intent_rejected_when_devices_registered() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);

            let mut devices = DeviceManager::new(
                owner.clone(),
                DevicePolicy {
                    max_devices: 2,
                    auto_revoke_after: 0,
                },
                &env,
            );
            let other = make_passkey(&env, "other", OTHER_PASSKEY_PUBLIC_KEY);
            devices
                .register_passkey_device(&env, &other.public_key, symbol_short!("laptop"))
                .unwrap();

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner);
            assert_eq!(
                kernel.authorize(&env, &intent),
                Err(AccountError::DeviceNotFound)
            );
        });
    }

    #[test]
    #[should_panic]
    fn test_passkey_intent_rejects_invalid_signature() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);

            let mut signature = PASSKEY_SIGNATURE;
            signature[0] ^= 0x01;
            let mut intent = passkey_intent(&env, &owner);
            intent.proof.signature = BytesN::from_array(&env, &signature);

            let kernel = AccountKernel::new(owner.clone());
            let _ = kernel.authorize(&env, &intent);
        });
    }

    #[test]
    fn test_passkey_intent_rejects_modified_challenge() {
        let (env, owner, contract_id) = fixed_context();

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", PASSKEY_PUBLIC_KEY);
            Secp256r1Storage::store(&env, &owner, &key);

            let mut intent = passkey_intent(&env, &owner);
            intent.nonce = 1;

            let kernel = AccountKernel::new(owner.clone());
            assert_eq!(
                kernel.authorize(&env, &intent),
                Err(AccountError::InvalidIntent)
            );
        });
    }

    #[test]
    fn test_device_and_guardian_policies_share_same_policy_model() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);

        env.as_contract(&contract_id, || {
            let mut devices = DeviceManager::new(
                owner.clone(),
                DevicePolicy {
                    max_devices: 2,
                    auto_revoke_after: 0,
                },
                &env,
            );
            let device_key = BytesN::from_array(&env, &[5u8; 32]);
            devices
                .register_device(&env, device_key.clone(), symbol_short!("phone"))
                .unwrap();

            let mut recovery = RecoverableAccount::new(
                owner.clone(),
                RecoveryConfig {
                    threshold: 1,
                    timelock_period: 0,
                    max_guardians: 2,
                },
                &env,
            )
            .unwrap();
            let guardian = Address::generate(&env);
            recovery.add_guardian(&env, guardian.clone()).unwrap();

            let device_policy = ActiveDevicePolicy;
            device_policy
                .evaluate(
                    &env,
                    &DeviceContext {
                        account: &owner,
                        key_id: &device_key,
                    },
                )
                .unwrap();

            let guardian_policy = GuardianPolicy;
            guardian_policy
                .evaluate(
                    &env,
                    &RecoveryContext {
                        account: &owner,
                        guardian: &guardian,
                    },
                )
                .unwrap();
        });
    }
}
