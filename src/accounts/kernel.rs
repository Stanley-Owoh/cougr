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
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::SigningKey;
    use soroban_sdk::{
        contract, contractimpl, symbol_short, testutils::Address as _, testutils::Ledger as _, vec,
        Address, Bytes, BytesN, Env,
    };

    #[contract]
    pub struct TestContract;

    #[contractimpl]
    impl TestContract {}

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

    fn make_passkey(env: &Env, label: &str, secret: [u8; 32]) -> Secp256r1Key {
        let signing_key = SigningKey::from_slice(&secret).unwrap();
        let encoded = signing_key.verifying_key().to_encoded_point(false);
        let mut public_key = [0u8; 65];
        public_key.copy_from_slice(encoded.as_bytes());
        Secp256r1Key {
            public_key: BytesN::from_array(env, &public_key),
            label: soroban_sdk::Symbol::new(env, label),
            registered_at: 0,
        }
    }

    fn passkey_intent(env: &Env, owner: &Address, label: &str, secret: [u8; 32]) -> SignedIntent {
        let label = soroban_sdk::Symbol::new(env, label);
        let unsigned = SignedIntent::passkey(
            env,
            owner.clone(),
            label.clone(),
            make_action(env, "move"),
            0,
            99999,
            BytesN::from_array(env, &[0u8; 64]),
        );
        let digest = env.crypto().sha256(&unsigned.action_hash.to_bytes());
        let signing_key = SigningKey::from_slice(&secret).unwrap();
        let signature: p256::ecdsa::Signature =
            signing_key.sign_prehash(&digest.to_array()).unwrap();
        let normalized = signature.normalize_s().unwrap_or(signature);
        let signature_bytes: [u8; 64] = normalized.to_bytes().into();
        SignedIntent::passkey(
            env,
            owner.clone(),
            label,
            unsigned.action,
            unsigned.nonce,
            unsigned.expires_at,
            BytesN::from_array(env, &signature_bytes),
        )
    }

    #[test]
    fn test_passkey_intent_rejected_when_device_revoked() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let secret = [7u8; 32];

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", secret);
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
            let intent = passkey_intent(&env, &owner, "pk1", secret);
            assert_eq!(
                kernel.authorize(&env, &intent),
                Err(AccountError::DeviceNotFound)
            );
        });
    }

    #[test]
    fn test_passkey_intent_allowed_after_device_reregister() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let secret = [7u8; 32];

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", secret);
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
            let intent = passkey_intent(&env, &owner, "pk1", secret);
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
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let secret = [9u8; 32];

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", secret);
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
            let intent = passkey_intent(&env, &owner, "pk1", secret);
            assert_eq!(
                kernel.authorize(&env, &intent),
                Err(AccountError::DeviceNotFound)
            );
        });
    }

    #[test]
    fn test_passkey_intent_without_device_registry_still_works() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let secret = [11u8; 32];

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", secret);
            Secp256r1Storage::store(&env, &owner, &key);

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner, "pk1", secret);
            assert_eq!(
                kernel.authorize(&env, &intent).unwrap().method,
                AuthMethod::Passkey
            );
        });
    }

    #[test]
    fn test_passkey_intent_with_empty_device_registry_still_works() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let secret = [13u8; 32];

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", secret);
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
            let intent = passkey_intent(&env, &owner, "pk1", secret);
            assert_eq!(
                kernel.authorize(&env, &intent).unwrap().method,
                AuthMethod::Passkey
            );
        });
    }

    #[test]
    fn test_unbound_passkey_intent_rejected_when_devices_registered() {
        let env = Env::default();
        let contract_id = env.register(TestContract, ());
        let owner = Address::generate(&env);
        let secret = [17u8; 32];

        env.as_contract(&contract_id, || {
            let key = make_passkey(&env, "pk1", secret);
            Secp256r1Storage::store(&env, &owner, &key);

            let mut devices = DeviceManager::new(
                owner.clone(),
                DevicePolicy {
                    max_devices: 2,
                    auto_revoke_after: 0,
                },
                &env,
            );
            let other = make_passkey(&env, "other", [19u8; 32]);
            devices
                .register_passkey_device(&env, &other.public_key, symbol_short!("laptop"))
                .unwrap();

            let kernel = AccountKernel::new(owner.clone());
            let intent = passkey_intent(&env, &owner, "pk1", secret);
            assert_eq!(
                kernel.authorize(&env, &intent),
                Err(AccountError::DeviceNotFound)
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
