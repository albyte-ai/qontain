//! Redis as the [`LeaseBackend`]: one Lua script per operation, so every
//! update is atomic. Times come from the server's clock (`TIME`), so
//! brokers' clocks need not agree.
//!
//! Keys, for agent `a` in group `g`: `qontain/g/a` (a hash: run, limits,
//! committed usage), `qontain/g/a/leases` (a hash: broker id -> "tokens
//! cost calls expiry_ms") and `qontain/g` (the group's breaker and
//! committed spend). The group's cost ceiling is the budget of agent
//! `__fleet__`. Leased totals are summed from the live leases on each
//! update, so a broker that dies leaves nothing to drift.

use super::memory::show_ceiling;
use super::{Amounts, Fleet, LeaseBackend, LeaseState, Limits, Registration, Report, budget_key};
use anyhow::{Context, Result};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{IntoConnectionInfo, Script};
use std::time::Duration;

const REGISTER: &str = r"
local run = redis.call('HGET', KEYS[1], 'run')
if run ~= ARGV[4] then
  redis.call('DEL', KEYS[1], KEYS[2])
  redis.call('HSET', KEYS[1], 'run', ARGV[4], 'limit_t', ARGV[1], 'limit_c', ARGV[2],
    'limit_n', ARGV[3], 'committed_t', '0', 'committed_c', '0', 'committed_n', '0')
  if run then return {'reset'} end
  return {'created'}
end
local limits = redis.call('HMGET', KEYS[1], 'limit_t', 'limit_c', 'limit_n')
if limits[1] ~= ARGV[1] or limits[2] ~= ARGV[2] or limits[3] ~= ARGV[3] then
  return {'mismatch', limits[1] or '', limits[2] or '', limits[3] or ''}
end
return {'joined'}
";

/// Each store call is bounded well inside a lease's lifetime: a store that
/// does not answer counts as lost rather than stalling admission.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);
const RECONNECT_RETRIES: usize = 1;
const RECONNECT_MAX_DELAY: Duration = Duration::from_millis(200);

/// The same computation as `MemoryBackend::report`; see `lease_after`.
const REPORT: &str = r"
local budget, leases, fleet = KEYS[1], KEYS[2], KEYS[3]
if redis.call('HGET', budget, 'run') ~= ARGV[2] then return {'run_changed'} end
local function num(v) return tonumber(v) or 0 end
local function fmt(v) return string.format('%.17g', v) end
local time = redis.call('TIME')
local now = num(time[1]) * 1000 + math.floor(num(time[2]) / 1000)
local used = {num(ARGV[5]), num(ARGV[6]), num(ARGV[7])}
local want = {num(ARGV[8]), num(ARGV[9]), num(ARGV[10])}
local release = ARGV[11] == '1'
local mine, others, brokers = {0, 0, 0}, {0, 0, 0}, 1
local held = redis.call('HGETALL', leases)
for i = 1, #held, 2 do
  local v = {}
  for x in string.gmatch(held[i + 1], '%S+') do v[#v + 1] = num(x) end
  if (v[4] or 0) <= now then
    redis.call('HDEL', leases, held[i])
  elseif held[i] == ARGV[1] then
    mine = v
  else
    brokers = brokers + 1
    for k = 1, 3 do others[k] = others[k] + v[k] end
  end
end
local names = {'t', 'c', 'n'}
local slice = num(ARGV[4])
local lease, committed = {0, 0, 0}, {}
for k = 1, 3 do
  committed[k] = num(redis.call('HGET', budget, 'committed_' .. names[k])) + used[k]
  redis.call('HSET', budget, 'committed_' .. names[k], fmt(committed[k]))
  local limit = tonumber(redis.call('HGET', budget, 'limit_' .. names[k]))
  if limit and not release then
    local pool = math.max(0, limit - committed[k] - others[k])
    local target = math.min(limit * slice, pool / (2 * brokers))
    if target < want[k] then target = math.min(want[k], pool) end
    if k ~= 2 then target = math.floor(target) end
    lease[k] = math.max(math.min(math.max(0, mine[k] - used[k]), pool), target)
  end
end
if release then
  redis.call('HDEL', leases, ARGV[1])
else
  redis.call('HSET', leases, ARGV[1],
    fmt(lease[1]) .. ' ' .. fmt(lease[2]) .. ' ' .. fmt(lease[3]) .. ' ' .. fmt(now + num(ARGV[3])))
end
local spent = num(redis.call('HGET', fleet, 'committed_cost'))
if ARGV[13] == '1' then
  spent = spent + used[2]
  redis.call('HSET', fleet, 'committed_cost', fmt(spent))
end
local ceiling = tonumber(ARGV[12])
if ceiling and spent >= ceiling and redis.call('HGET', fleet, 'tripped') ~= '1' then
  redis.call('HSET', fleet, 'tripped', '1')
  redis.call('HINCRBY', fleet, 'gen', 1)
end
local live = redis.call('HLEN', leases)
if live < 1 then live = 1 end
return {'ok', fmt(lease[1]), fmt(lease[2]), fmt(lease[3]), fmt(committed[1]), fmt(committed[2]),
  fmt(committed[3]), tostring(live), redis.call('HGET', fleet, 'tripped') or '0',
  redis.call('HGET', fleet, 'gen') or '0', fmt(spent)}
";

const REGISTER_FLEET: &str = r"
if redis.call('HGET', KEYS[1], 'run') ~= ARGV[2] then
  redis.call('HSET', KEYS[1], 'run', ARGV[2], 'ceiling', ARGV[1], 'committed_cost', '0',
    'tripped', '0')
  redis.call('HINCRBY', KEYS[1], 'gen', 1)
elseif redis.call('HGET', KEYS[1], 'ceiling') ~= ARGV[1] then
  return {'mismatch', redis.call('HGET', KEYS[1], 'ceiling') or ''}
end
return {'ok', redis.call('HGET', KEYS[1], 'tripped') or '0', redis.call('HGET', KEYS[1], 'gen') or '0',
  redis.call('HGET', KEYS[1], 'committed_cost') or '0'}
";

const FLEET: &str = r"
if ARGV[1] ~= '' then
  redis.call('HSET', KEYS[1], 'tripped', ARGV[1])
  redis.call('HINCRBY', KEYS[1], 'gen', 1)
end
return {'ok', redis.call('HGET', KEYS[1], 'tripped') or '0', redis.call('HGET', KEYS[1], 'gen') or '0',
  redis.call('HGET', KEYS[1], 'committed_cost') or '0'}
";

/// Redis as the [`LeaseBackend`], shared by brokers on many hosts.
pub struct RedisBackend {
    conn: ConnectionManager,
    register: Script,
    report: Script,
    register_fleet: Script,
    fleet: Script,
}

impl RedisBackend {
    /// A backend for `url` (`redis://` or `rediss://` for TLS), with an
    /// optional password and CA bundle for TLS. Connects lazily: the first
    /// call reports an unreachable store.
    pub fn new(url: &str, password: Option<&str>, ca_pem: Option<Vec<u8>>) -> Result<Self> {
        let mut info = url
            .into_connection_info()
            .context("budget_store.url is not a redis:// or rediss:// URL")?;
        if let Some(password) = password {
            let settings = info.redis_settings().clone().set_password(password);
            info = info.set_redis_settings(settings);
        }
        let client = match ca_pem {
            Some(root_cert) => redis::Client::build_with_tls(
                info,
                redis::TlsCertificates {
                    client_tls: None,
                    root_cert: Some(root_cert),
                },
            ),
            None => redis::Client::open(info),
        }
        .context("budget store client")?;
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(CONNECT_TIMEOUT))
            .set_response_timeout(Some(RESPONSE_TIMEOUT))
            .set_number_of_retries(RECONNECT_RETRIES)
            .set_max_delay(RECONNECT_MAX_DELAY);
        let conn = ConnectionManager::new_lazy_with_config(client, config)
            .context("budget store connection")?;
        Ok(Self {
            conn,
            register: Script::new(REGISTER),
            report: Script::new(REPORT),
            register_fleet: Script::new(REGISTER_FLEET),
            fleet: Script::new(FLEET),
        })
    }
}

fn fleet_key(group: &str) -> String {
    format!("qontain/{group}")
}

/// The number at `reply[i]`. Lua writes a sum that overflowed as `inf`; it
/// reads as the largest finite value, so an exhausted budget stays
/// exhausted, as `MemoryBackend` keeps it.
fn number(reply: &[String], i: usize) -> f64 {
    match reply.get(i).and_then(|v| v.parse::<f64>().ok()) {
        Some(v) if v == f64::INFINITY => f64::MAX,
        Some(v) if v.is_finite() => v,
        _ => 0.0,
    }
}

fn fleet_from(reply: &[String], at: usize) -> Fleet {
    Fleet {
        tripped: reply.get(at).is_some_and(|v| v == "1"),
        generation: number(reply, at + 1) as u64,
        committed_cost: number(reply, at + 2),
    }
}

fn amounts(reply: &[String], at: usize) -> Amounts {
    Amounts {
        tokens: number(reply, at) as u64,
        cost: number(reply, at + 1),
        tool_calls: number(reply, at + 2) as u64,
    }
}

#[async_trait::async_trait]
impl LeaseBackend for RedisBackend {
    async fn register(
        &self,
        group: &str,
        agent: &str,
        limits: &Limits,
        run: &str,
    ) -> Result<Registration> {
        let key = budget_key(group, agent);
        let [t, c, n] = limits.encode();
        let reply: Vec<String> = self
            .register
            .key(&key)
            .key(format!("{key}/leases"))
            .arg(t)
            .arg(c)
            .arg(n)
            .arg(run)
            .invoke_async(&mut self.conn.clone())
            .await?;
        Ok(match reply.first().map(String::as_str) {
            Some("created") => Registration::Created,
            Some("reset") => Registration::Reset,
            Some("joined") => Registration::Joined,
            Some("mismatch") if reply.len() == 4 => Registration::Mismatch(Limits::decode(&[
                reply[1].clone(),
                reply[2].clone(),
                reply[3].clone(),
            ])),
            _ => anyhow::bail!("budget store: unexpected reply to register"),
        })
    }

    async fn report(
        &self,
        group: &str,
        agent: &str,
        report: &Report<'_>,
    ) -> Result<Option<LeaseState>> {
        let key = budget_key(group, agent);
        let f = |v: f64| format!("{v:?}");
        let reply: Vec<String> = self
            .report
            .key(&key)
            .key(format!("{key}/leases"))
            .key(fleet_key(group))
            .arg(report.broker)
            .arg(report.run)
            .arg(report.ttl.as_millis() as u64)
            .arg(f(report.slice))
            .arg(report.used.tokens)
            .arg(f(report.used.cost))
            .arg(report.used.tool_calls)
            .arg(report.want.tokens)
            .arg(f(report.want.cost))
            .arg(report.want.tool_calls)
            .arg(if report.release { "1" } else { "0" })
            .arg(report.fleet_ceiling.map(f).unwrap_or_default())
            .arg(if report.fleet_spend { "1" } else { "0" })
            .invoke_async(&mut self.conn.clone())
            .await?;
        match reply.first().map(String::as_str) {
            Some("run_changed") => Ok(None),
            Some("ok") if reply.len() == 11 => Ok(Some(LeaseState {
                lease: amounts(&reply, 1),
                committed: amounts(&reply, 4),
                brokers: number(&reply, 7) as u32,
                fleet: fleet_from(&reply, 8),
            })),
            _ => anyhow::bail!("budget store: unexpected reply to report"),
        }
    }

    async fn register_fleet(&self, group: &str, ceiling: Option<f64>, run: &str) -> Result<Fleet> {
        let reply: Vec<String> = self
            .register_fleet
            .key(fleet_key(group))
            .arg(ceiling.map(|c| c.to_string()).unwrap_or_default())
            .arg(run)
            .invoke_async(&mut self.conn.clone())
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") if reply.len() == 4 => Ok(fleet_from(&reply, 1)),
            Some("mismatch") => anyhow::bail!(
                "max_total_cost_usd: group {group} has {}, this broker {}",
                reply
                    .get(1)
                    .filter(|c| !c.is_empty())
                    .map_or("none", String::as_str),
                show_ceiling(ceiling)
            ),
            _ => anyhow::bail!("budget store: unexpected reply to register_fleet"),
        }
    }

    async fn fleet(&self, group: &str, set: Option<bool>) -> Result<Fleet> {
        let reply: Vec<String> = self
            .fleet
            .key(fleet_key(group))
            .arg(match set {
                Some(true) => "1",
                Some(false) => "0",
                None => "",
            })
            .invoke_async(&mut self.conn.clone())
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") if reply.len() == 4 => Ok(fleet_from(&reply, 1)),
            _ => anyhow::bail!("budget store: unexpected reply to fleet"),
        }
    }
}

#[cfg(test)]
mod tests;
