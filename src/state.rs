use std::sync::Arc;

use crate::{auth::AuthStore, config::AppConfig, db::Db};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: Db,
    pub auth: AuthStore,
}
