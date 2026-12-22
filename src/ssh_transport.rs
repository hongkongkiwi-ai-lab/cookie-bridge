//! Zero-new-dependency SSH pipe transport (`ssh://[user@]host[:port]`).
//!
//! Invokes the system `ssh` binary directly (never via a shell) and exchanges
//! framed JSON-lines messages with a remote `cookie-bridge _pipe-export` or
//! `cookie-bridge _pipe-import` process over stdin/stdout.

use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::io::BufReader;
use tokio::process::Command;

use crate::remote_proto::{CookieBundle, Frame, SyncAck, read_frame, write_frame};

/// Prefix identifying an SSH remote endpoint in `--from` or `--to`.
pub const SSH_SCHEME: &str = "ssh://";

/// Parsed and validated SSH target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshEndpoint {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl SshEndpoint {
    /// True if `value` starts with `ssh://`.
    pub fn is_ssh(value: &str) -> bool {
        value.trim().starts_with(SSH_SCHEME)
    }

    /// Parse `ssh://[user@]host[:port]` with strict character validation so
    /// arguments passed to `ssh` can never be interpreted as flags or shell syntax.
    pub fn parse(input: &str) -> Result<Self> {
        let raw = input.trim();
        let rest = raw
            .strip_prefix(SSH_SCHEME)
            .with_context(|| format!("expected ssh:// endpoint, got {raw:?}"))?;
        if rest.is_empty() || rest.contains('/') || rest.contains(' ') || rest.contains('\\') {
            bail!("invalid ssh endpoint {raw:?}: expected ssh://[user@]host[:port]");
        }
        let (user, host_port) = match rest.rsplit_once('@') {
            Some((u, hp)) => {
                validate_token(u, "SSH username")?;
                (Some(u.to_string()), hp)
            }
            None => (None, rest),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => {
                let port: u16 = p
                    .parse()
                    .with_context(|| format!("invalid SSH port {p:?}"))?;
                if port == 0 {
                    bail!("SSH port must be nonzero");
                }
                (h, Some(port))
            }
            None => (host_port, None),
        };
        validate_token(host, "SSH host")?;
        Ok(Self {
            user,
            host: host.to_string(),
            port,
        })
    }

    /// Destination string passed to `ssh` (e.g. `andy@devbox`).
    pub fn destination(&self) -> String {
        match &self.user {
            Some(user) => format!("{user}@{}", self.host),
            None => self.host.clone(),
        }
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new("ssh");
        cmd.arg("-o").arg("BatchMode=yes");
        cmd.arg("-o").arg("ConnectTimeout=15");
        if let Some(port) = self.port {
            cmd.arg("-p").arg(port.to_string());
        }
        cmd.arg(self.destination());
        cmd
    }
}

fn validate_token(token: &str, label: &str) -> Result<()> {
    if token.is_empty() || token.starts_with('-') {
        bail!("invalid {label}: {token:?}");
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid characters in {label}: {token:?}");
    }
    Ok(())
}

/// Pull a cookie bundle from a remote host via `cookie-bridge _pipe-export`.
pub async fn pull_bundle(endpoint: &SshEndpoint, domains: &[String]) -> Result<CookieBundle> {
    let mut cmd = endpoint.base_command();
    cmd.arg("cookie-bridge").arg("_pipe-export");
    for domain in domains {
        cmd.arg("--domains").arg(domain);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning ssh to {}", endpoint.destination()))?;
    let stdout = child.stdout.take().context("missing ssh stdout pipe")?;
    let mut reader = BufReader::new(stdout);
    let frame = read_frame(&mut reader).await;
    let output = child
        .wait_with_output()
        .await
        .context("waiting for remote ssh _pipe-export")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "remote export on {} failed ({}): {}",
            endpoint.destination(),
            output.status,
            stderr.trim()
        );
    }
    match frame? {
        Frame::Bundle(bundle) => Ok(bundle),
        Frame::Ack(ack) => bail!(
            "unexpected ack from remote export: {}",
            ack.message.unwrap_or_default()
        ),
    }
}

/// Push a cookie bundle to a remote host via `cookie-bridge _pipe-import`.
pub async fn push_bundle(
    endpoint: &SshEndpoint,
    domains: &[String],
    bundle: &CookieBundle,
    write_profile: bool,
    dry_run: bool,
) -> Result<SyncAck> {
    let mut cmd = endpoint.base_command();
    cmd.arg("cookie-bridge").arg("_pipe-import");
    for domain in domains {
        cmd.arg("--domains").arg(domain);
    }
    if write_profile {
        cmd.arg("--write-profile");
    }
    if dry_run {
        cmd.arg("--dry-run");
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning ssh to {}", endpoint.destination()))?;
    let mut stdin = child.stdin.take().context("missing ssh stdin pipe")?;
    let stdout = child.stdout.take().context("missing ssh stdout pipe")?;

    write_frame(&mut stdin, &Frame::Bundle(bundle.clone())).await?;
    drop(stdin);

    let mut reader = BufReader::new(stdout);
    let frame = read_frame(&mut reader).await;
    let output = child
        .wait_with_output()
        .await
        .context("waiting for remote ssh _pipe-import")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "remote import on {} failed ({}): {}",
            endpoint.destination(),
            output.status,
            stderr.trim()
        );
    }
    match frame? {
        Frame::Ack(ack) => Ok(ack),
        Frame::Bundle(_) => bail!("unexpected bundle response from remote import"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ssh_endpoints() {
        let a = SshEndpoint::parse("ssh://macbook").unwrap();
        assert_eq!(a.destination(), "macbook");
        assert_eq!(a.port, None);

        let b = SshEndpoint::parse("ssh://andy@devbox.local:2222").unwrap();
        assert_eq!(b.user.as_deref(), Some("andy"));
        assert_eq!(b.host, "devbox.local");
        assert_eq!(b.port, Some(2222));
    }

    #[test]
    fn rejects_shell_or_flag_injection() {
        for bad in [
            "ssh://-oProxyCommand=evil",
            "ssh://host;whoami",
            "ssh://host/path",
            "ssh://host:0",
            "ssh://user@host name",
            "ssh://",
        ] {
            assert!(SshEndpoint::parse(bad).is_err(), "should reject {bad}");
        }
    }
}
