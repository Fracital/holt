//! Shared Redis client trait mirroring `hw_redis_client` / `hw_redis_ops` in `include/holt/holt.h`
//! and `src/c/redis_client.c`.

use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct RedisError(pub String);

pub type RedisPubSubCb = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

pub trait RedisClient: Send + Sync {
    fn hmget(&self, key: &str, fields: &[&str]) -> Result<Vec<Option<String>>, RedisError>;
    fn get(&self, key: &str) -> Result<Option<String>, RedisError>;
    fn set(&self, key: &str, val: &[u8], ttl_ms: u64) -> Result<(), RedisError>;
    fn del(&self, key: &str) -> Result<usize, RedisError>;
    fn publish(&self, channel: &str, msg: &[u8]) -> Result<usize, RedisError>;

    fn subscribe(&self, _channel: &str, _cb: RedisPubSubCb) -> Result<u64, RedisError> {
        Ok(0)
    }

    fn unsubscribe(&self, _sub_id: u64) {}
}
