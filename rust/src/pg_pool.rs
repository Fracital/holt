//! Shared bounded Postgres pool trait mirroring `hw_pg_pool` / `hw_pg_pool_ops` in
//! `include/holt/holt.h` and `src/c/pg_pool.c`.

#[derive(Clone, Debug)]
pub struct PgError(pub String);

#[derive(Clone, Debug, Default)]
pub struct PgRow {
    pub cols: Vec<Option<String>>,
}

#[derive(Clone, Debug, Default)]
pub struct PgResult {
    pub rows: Vec<PgRow>,
    pub col_count: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PgPoolStats {
    pub active: usize,
    pub idle: usize,
    pub max: usize,
}

pub trait PgPool: Send + Sync {
    fn exec_params(&self, sql: &str, params: &[&str]) -> Result<PgResult, PgError>;

    fn stats(&self) -> PgPoolStats {
        PgPoolStats::default()
    }
}
