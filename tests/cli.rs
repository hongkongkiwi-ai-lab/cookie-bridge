use std::path::PathBuf;
use std::time::Duration;

use assert_cmd::Command;
use predicates::prelude::*;
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command as TokioCommand;

fn fake_profile() -> (TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("Default");
    std::fs::create_dir_all(&profile).unwrap();
    let conn = Connection::open(profile.join("Cookies")).unwrap();
    conn.execute_batch(
        "CREATE TABLE cookies (host_key TEXT, name TEXT);\
         INSERT INTO cookies VALUES ('.example.com', 'a');\
         INSERT INTO cookies VALUES ('example.com', 'b');\
         INSERT INTO cookies VALUES ('.1password.com', 'c');",
    )
    .unwrap();
    std::fs::write(temp.path().join("Local State"), b"{}").unwrap();
    let chromium = temp.path().join("chromium");
    std::fs::write(&chromium, b"#!/bin/sh\n").unwrap();
    (temp, profile, chromium)
}

fn bin() -> Command {
    Command::cargo_bin("cookie-bridge").unwrap()
}

fn bin_path() -> PathBuf {
    assert_cmd::cargo::cargo_bin("cookie-bridge")
}

#[test]
fn help_mentions_tool_and_commands() {
    bin()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("cookie-bridge"))
        .stdout(predicate::str::contains("sync"))
        .stdout(predicate::str::contains("mcp"));
}

#[test]
fn config_init_writes_sample() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("config.toml");
    bin()
        .args(["--config", config.to_str().unwrap(), "config", "--init"])
        .assert()
        .success()
        .stdout(predicate::str::contains("wrote"));
    assert!(config.is_file());
    let text = std::fs::read_to_string(config).unwrap();
    assert!(text.contains("diting_url"));
}

#[test]
fn list_reads_cookie_domains_without_decrypting() {
    let (temp, profile, chromium) = fake_profile();
    let config = temp.path().join("none.toml");
    let output = bin()
        .args([
            "--config",
            config.to_str().unwrap(),
            "list",
            "--json",
            "--from",
            profile.to_str().unwrap(),
            "--source-binary",
            chromium.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let domains: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert!(domains.iter().any(|d| d["domain"] == "example.com"));
    assert!(!domains.iter().any(|d| d["domain"] == "1password.com"));
}

#[tokio::test]
async fn mcp_lists_tools_over_stdio() {
    check_mcp(&[]).await;
}

#[tokio::test]
async fn mcp_accepts_repeated_launch_options() {
    check_mcp(&[
        "--domain",
        "example.com",
        "--domain",
        "second.test",
        "--from",
        "chrome",
        "--from",
        "firefox",
        "--to",
        "diting",
        "--to",
        "edge",
    ])
    .await;
}

async fn check_mcp(scope: &[&str]) {
    let (temp, profile, chromium) = fake_profile();
    let config = temp.path().join("none.toml");
    let mut child = TokioCommand::new(bin_path())
        .env("HOME", temp.path())
        .args(["--config", config.to_str().unwrap(), "mcp"])
        .args(if scope.is_empty() {
            vec![
                "--profile",
                profile.to_str().unwrap(),
                "--chromium",
                chromium.to_str().unwrap(),
            ]
        } else {
            scope.to_vec()
        })
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "integration-test", "version": "0.0.0"}
        }
    });
    stdin
        .write_all(format!("{initialize}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut line))
        .await
        .expect("initialize response timed out")
        .unwrap();
    assert!(line.contains("\"id\":1"), "{line}");
    let init: serde_json::Value = serde_json::from_str(&line).unwrap();
    if !scope.is_empty() {
        let instructions = init["result"]["instructions"].as_str().unwrap();
        assert!(instructions.contains("example.com, second.test"));
    }
    let server = &init["result"]["serverInfo"];
    assert_eq!(server["name"], env!("CARGO_PKG_NAME"));
    assert_eq!(server["version"], env!("CARGO_PKG_VERSION"));

    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    line.clear();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut line))
        .await
        .expect("tools/list response timed out")
        .unwrap();
    assert!(line.contains("sync_cookies"), "{line}");
    assert!(line.contains("check_status"), "{line}");
    assert!(line.contains("list_browsers"), "{line}");
    assert!(line.contains("list_targets"), "{line}");
    assert!(line.contains("list_cookie_domains"), "{line}");

    let request = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "list_targets", "arguments": {"app": "t3"}}
    });
    stdin
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    line.clear();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut line))
        .await
        .expect("list_targets timed out")
        .unwrap();
    let response: serde_json::Value = serde_json::from_str(&line).unwrap();
    let targets: Vec<serde_json::Value> =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0]["id"], "t3code");

    child.kill().await.ok();
}

#[test]
fn t3_inventory_is_scoped_and_separate_from_live_pages() {
    let home = tempfile::tempdir().unwrap();
    let output = bin()
        .env("HOME", home.path())
        .args(["targets", "--app", "t3", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let targets: Vec<serde_json::Value> = serde_json::from_slice(&output).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0]["id"], "t3code");
    bin()
        .args(["targets", "--app", "t3", "--cdp-url", "http://127.0.0.1:1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn mcp_rejects_partial_or_unsafe_launch_scope() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        vec!["--from", "chrome"],
        vec!["--to", "diting"],
        vec!["--domain", "example.com"],
        vec![
            "--domain",
            "*.example.com",
            "--from",
            "chrome",
            "--to",
            "diting",
        ],
        vec![
            "--domain",
            "my.1password.com",
            "--from",
            "chrome",
            "--to",
            "diting",
        ],
        vec!["--domain", "example.com", "--from", "cdp", "--to", "diting"],
        vec!["--domain", "example.com", "--from", "chrome", "--to", " "],
    ] {
        bin()
            .env("HOME", home.path())
            .arg("mcp")
            .args(args)
            .assert()
            .failure();
    }
}

#[test]
fn rejects_ambiguous_live_writes_before_opening_a_source() {
    let home = tempfile::tempdir().unwrap();
    bin()
        .env("HOME", home.path())
        .args([
            "sync",
            "--from",
            "missing-browser",
            "--to",
            "cdp",
            "--target-cdp",
            "http://127.0.0.1:9222",
            "example.com",
            "other.test",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("exactly one domain"));
}

#[test]
fn configured_profile_works_without_autodetection() {
    let (temp, profile, chromium) = fake_profile();
    bin()
        .env("HOME", temp.path())
        .env("CHROMIUM_PROFILE", profile)
        .env("CHROMIUM_BIN", chromium)
        .args(["list", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("example.com"));
}

#[test]
fn non_tty_and_no_banner_flag_suppress_ascii_art() {
    bin()
        .args(["--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Loopback browser session sync").not())
        .stdout(predicate::str::contains("--no-banner"));

    let home = tempfile::tempdir().unwrap();
    bin()
        .env("HOME", home.path())
        .args(["--no-banner", "browsers", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("COOKIE").not());
}
