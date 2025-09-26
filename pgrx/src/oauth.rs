//LICENSE Portions Copyright 2019-2021 ZomboDB, LLC.
//LICENSE
//LICENSE Portions Copyright 2021-2023 Technology Concepts & Design, Inc.
//LICENSE
//LICENSE Portions Copyright 2023-2023 PgCentral Foundation, Inc. <contact@pgcentral.org>
//LICENSE
//LICENSE All rights reserved.
//LICENSE
//LICENSE Use of this source code is governed by the MIT license that can be found in the LICENSE file.

//! Support for PostgreSQL OAuth Validator Callbacks


use crate::pg_sys;
use std::ffi::CStr;
use std::os::raw::c_void;

/// A wrapper for the result of an OAuth validation.
#[derive(Debug, Default)]
pub struct ValidatorResult {
    pub authorized: bool,
    pub authn_id: Option<String>,
}

/// A trait for OAuth validators.
///
/// Extensions that want to implement an OAuth validator should implement this trait.
pub trait OAuthValidator {
    /// The type of the state for this validator.
    /// It must be `Default`, `Send`, and `Sync`.
    type State: Default + Send + Sync;

    /// Called when the validator is loaded.
    fn startup(state: &mut Self::State);

    /// Called to validate a token.
    fn validate(state: &Self::State, token: &str, role: &str) -> ValidatorResult;

    /// Called when the validator is shut down.
    fn shutdown(state: &mut Self::State);
}

#[doc(hidden)]
pub struct OauthValidatorWrapper<T: OAuthValidator> {
    _validator: std::marker::PhantomData<T>,
}

impl<T: OAuthValidator> OauthValidatorWrapper<T> {
    pub const fn new() -> Self {
        Self { _validator: std::marker::PhantomData }
    }

    pub unsafe extern "C-unwind" fn startup_cb(state: *mut pg_sys::ValidatorModuleState) {
        let mut validator_state = Box::<T::State>::default();
        T::startup(&mut validator_state);
        (*state).private_data = Box::into_raw(validator_state) as *mut c_void;
    }

    pub unsafe extern "C-unwind" fn validate_cb(
        state: *const pg_sys::ValidatorModuleState,
        token: *const std::os::raw::c_char,
        role: *const std::os::raw::c_char,
        result: *mut pg_sys::ValidatorModuleResult,
    ) -> bool {
        let validator_state = (*state).private_data.cast::<T::State>().as_ref().unwrap();
        let token_cstr = CStr::from_ptr(token);
        let role_cstr = CStr::from_ptr(role);
        let token_str = token_cstr.to_str().unwrap();
        let role_str = role_cstr.to_str().unwrap();
        let validation_result = T::validate(validator_state, token_str, role_str);

        (*result).authorized = validation_result.authorized;
        if let Some(authn_id) = validation_result.authn_id {
            (*result).authn_id = crate::pgrx_strdup(&authn_id);
        } else {
            (*result).authn_id = std::ptr::null_mut();
        }
        true
    }

    pub unsafe extern "C-unwind" fn shutdown_cb(state: *mut pg_sys::ValidatorModuleState) {
        if !(*state).private_data.is_null() {
            let mut validator_state = Box::from_raw((*state).private_data.cast::<T::State>());
            T::shutdown(&mut validator_state);
        }
    }
}

#[macro_export]
macro_rules! pg_oauth_validator {
    ($validator:ty) => {
        #[no_mangle]
        #[allow(non_snake_case)]
        pub extern "C" fn _PG_oauth_validator_module_init() -> *const $crate::pg_sys::OAuthValidatorCallbacks {
            static CALLBACKS: $crate::pg_sys::OAuthValidatorCallbacks = $crate::pg_sys::OAuthValidatorCallbacks {
                magic: $crate::pg_sys::PG_OAUTH_VALIDATOR_MAGIC,
                startup_cb: Some(<$crate::oauth::OauthValidatorWrapper<$validator>>::startup_cb),
                validate_cb: Some(<$crate::oauth::OauthValidatorWrapper<$validator>>::validate_cb),
                shutdown_cb: Some(<$crate::oauth::OauthValidatorWrapper<$validator>>::shutdown_cb),
            };

            &CALLBACKS
        }
    };
}
