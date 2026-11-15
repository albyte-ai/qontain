//! The command line libkrun passes to the guest helper.

/// The agent's uid and gid unless `--user` says otherwise.
const DEFAULT_AGENT_ID: u32 = 1000;
/// `(uid_t)-1`, which `setresuid`/`setresgid` read as "leave unchanged":
/// as the agent's id it would keep the helper's root id.
const UNCHANGED_ID: u32 = u32::MAX;
/// The flag after which everything is the agent's command line.
const EXEC_FLAG: &str = "--exec";

/// A virtio-fs device the guest mounts as a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub tag: String,
    pub path: String,
    pub read_only: bool,
}

/// A host vsock port relayed to a TCP port on the guest's loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    pub vsock_port: u32,
    pub tcp_port: u16,
}

/// The unprivileged identity the agent runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentIds {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    /// Host vsock port of the broker, relayed to 127.0.0.1 in the guest.
    pub broker: Option<u32>,
    pub publish: Vec<Published>,
    pub volumes: Vec<Volume>,
    pub user: AgentIds,
    pub command: Vec<String>,
}

type Setter = fn(&mut Config, &str) -> Result<(), String>;

/// Each option that takes a value: its flag, what the value is, and where
/// it goes.
const OPTIONS: [(&str, &str, Setter); 4] = [
    ("--broker", "a vsock port", Config::set_broker),
    ("--publish", "VSOCK_PORT:TCP_PORT", Config::add_published),
    ("--mount", "TAG:PATH[:ro]", Config::add_volume),
    ("--user", "UID:GID", Config::set_user),
];

impl Config {
    /// `[--broker PORT] [--publish VSOCK:TCP]... [--mount TAG:PATH[:ro]]...
    /// [--user UID:GID] --exec CMD [ARGS...]`
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut config = Config {
            broker: None,
            publish: Vec::new(),
            volumes: Vec::new(),
            user: AgentIds {
                uid: DEFAULT_AGENT_ID,
                gid: DEFAULT_AGENT_ID,
            },
            command: Vec::new(),
        };
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            if flag == EXEC_FLAG {
                config.command = args.cloned().collect();
                break;
            }
            let Some(&(_, what, set)) = OPTIONS.iter().find(|(name, _, _)| name == flag) else {
                return Err(format!("unexpected argument {flag:?}"));
            };
            let value = args.next().ok_or_else(|| format!("{flag} needs {what}"))?;
            set(&mut config, value)?;
        }
        if config.command.is_empty() {
            return Err(format!("missing `{EXEC_FLAG} CMD`"));
        }
        Ok(config)
    }

    fn set_broker(&mut self, value: &str) -> Result<(), String> {
        self.broker = Some(vsock_port(value)?);
        Ok(())
    }

    fn add_published(&mut self, value: &str) -> Result<(), String> {
        let (vsock, tcp) = value
            .split_once(':')
            .ok_or_else(|| format!("bad --publish {value:?}"))?;
        self.publish.push(Published {
            vsock_port: vsock_port(vsock)?,
            tcp_port: tcp.parse().map_err(|_| format!("bad tcp port {tcp:?}"))?,
        });
        Ok(())
    }

    fn add_volume(&mut self, value: &str) -> Result<(), String> {
        let mut parts = value.splitn(3, ':');
        let (Some(tag), Some(path)) = (parts.next(), parts.next()) else {
            return Err(format!("bad --mount {value:?}"));
        };
        let read_only = match parts.next() {
            None => false,
            Some("ro") => true,
            Some(other) => return Err(format!("bad mount mode {other:?}")),
        };
        self.volumes.push(Volume {
            tag: tag.to_string(),
            path: path.to_string(),
            read_only,
        });
        Ok(())
    }

    fn set_user(&mut self, value: &str) -> Result<(), String> {
        let bad = || format!("bad --user {value:?}");
        let (uid, gid) = value.split_once(':').ok_or_else(bad)?;
        let (uid, gid) = (
            uid.parse::<u32>().map_err(|_| bad())?,
            gid.parse::<u32>().map_err(|_| bad())?,
        );
        if uid == 0 || gid == 0 {
            return Err("the agent cannot run as root".into());
        }
        if uid == UNCHANGED_ID || gid == UNCHANGED_ID {
            return Err(format!("{UNCHANGED_ID} is not a usable uid or gid"));
        }
        self.user = AgentIds { uid, gid };
        Ok(())
    }
}

fn vsock_port(value: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|_| format!("bad vsock port {value:?}"))
}

#[cfg(test)]
mod tests;
