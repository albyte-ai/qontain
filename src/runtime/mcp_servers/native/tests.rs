use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn plan() -> ServerPlan {
    ServerPlan {
        agent: "researcher".into(),
        server: "files".into(),
        principal: "researcher.mcp.files".into(),
        command: "/usr/bin/files-mcp".into(),
        args: vec!["--root".into(), "/data".into()],
        env: vec!["MODE=ro".into()],
        image: "node:22-slim".into(),
    }
}

#[test]
fn a_servers_sandbox_reaches_only_the_broker_and_shares_nothing_with_the_host() {
    let config = sandbox_config(&plan(), "/images/node".into(), vec!["A=b".into()], 4711);
    assert_eq!(config.name, "researcher.mcp.files");
    assert_eq!(config.root_path, "/images/node");
    assert_eq!(config.entrypoint, "/usr/bin/files-mcp");
    assert_eq!(config.args, ["--root", "/data"]);
    assert_eq!(config.env, ["A=b"]);
    assert_eq!(config.workdir, DEFAULT_WORKDIR);
    assert_eq!(config.broker_port, Some(4711));
    assert!(config.ports.is_empty() && config.volumes.is_empty());
    assert!(config.allowed_outbound.is_empty());
    assert!(config.vmm.is_none());
    assert_eq!(
        (config.memory_bytes, config.cpu_millicores, config.pids_max),
        (SERVER_MEMORY_BYTES, SERVER_CPU_MILLICORES, SERVER_PIDS_MAX)
    );
}

#[tokio::test]
async fn the_sandboxs_ends_of_the_pipes_carry_what_qontains_ends_send_and_close_with_it() {
    let pipes = Pipes::new().unwrap();
    let ends = pipes.sandbox_ends();
    // What the sandbox's process would hold, kept open past the handover.
    let dup = |fd: i32| -> OwnedFd {
        // SAFETY: dup returns a fresh descriptor nothing else owns, or -1.
        let new = unsafe { libc::dup(fd) };
        assert!(new >= 0);
        // SAFETY: `new` is a valid descriptor this test owns.
        unsafe { std::os::fd::FromRawFd::from_raw_fd(new) }
    };
    let (server_stdin, server_stdout, server_stderr) =
        (dup(ends.stdin), dup(ends.stdout), dup(ends.stderr));

    let (mut stdin, mut stdout, mut stderr) = pipes.into_qontain_ends().unwrap();

    stdin.write_all(b"request\n").await.unwrap();
    drop(stdin);
    let mut read = String::new();
    std::io::Read::read_to_string(&mut std::fs::File::from(server_stdin), &mut read).unwrap();
    assert_eq!(read, "request\n");

    std::io::Write::write_all(&mut std::fs::File::from(server_stdout), b"answer\n").unwrap();
    let mut answer = String::new();
    stdout.read_to_string(&mut answer).await.unwrap();
    assert_eq!(
        answer, "answer\n",
        "stdout ends once the sandbox's end is closed"
    );

    drop(server_stderr);
    let mut errors = Vec::new();
    stderr.read_to_end(&mut errors).await.unwrap();
    assert!(errors.is_empty());
}
