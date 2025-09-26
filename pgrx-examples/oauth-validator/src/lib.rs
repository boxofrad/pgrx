use pgrx::oauth::{OAuthValidator, ValidatorResult};
use pgrx::prelude::*;

pgrx::pg_module_magic!();

struct MyOAuthValidator;

#[derive(Default)]
struct MyState {
    startup_count: i32,
}

impl OAuthValidator for MyOAuthValidator {
    type State = MyState;

    fn startup(state: &mut Self::State) {
        state.startup_count += 1;
        info!("MyOAuthValidator: startup (count: {})", state.startup_count);
    }

    fn validate(_state: &Self::State, token: &str, role: &str) -> ValidatorResult {
        info!("MyOAuthValidator: validate (token: {:?}, role: {:?})", token, role);

        if token == "hunter2" {
            ValidatorResult { authorized: true, authn_id: Some("pgrx_user".to_string()) }
        } else {
            ValidatorResult { authorized: false, authn_id: None }
        }
    }

    fn shutdown(state: &mut Self::State) {
        info!("MyOAuthValidator: shutdown (count: {})", state.startup_count);
    }
}

pgrx::pg_oauth_validator!(MyOAuthValidator);
