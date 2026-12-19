//! Installed-browser discovery and profile selection.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Chromium,
    Firefox,
    Safari,
}

#[derive(Debug, Clone, Serialize)]
pub struct Browser {
    pub id: String,
    pub name: String,
    pub family: Family,
    pub binary: Option<PathBuf>,
    pub profile: Option<PathBuf>,
}

impl Browser {
    #[must_use]
    pub fn can_source(&self) -> bool {
        self.profile
            .as_deref()
            .is_some_and(|profile| match self.family {
                Family::Chromium => self.binary.is_some() && paths::cookie_db(profile).is_some(),
                Family::Firefox => firefox_db(profile).is_some(),
                Family::Safari => profile.is_file() && std::fs::File::open(profile).is_ok(),
            })
    }

    #[must_use]
    pub fn can_target(&self) -> bool {
        self.family != Family::Safari && self.can_source()
    }

    #[must_use]
    pub fn cookie_db(&self) -> Option<PathBuf> {
        self.profile
            .as_deref()
            .and_then(|profile| match self.family {
                Family::Chromium => paths::cookie_db(profile),
                Family::Firefox => firefox_db(profile),
                Family::Safari => Some(profile.to_path_buf()),
            })
    }

    /// Chromium keeps a `SingletonLock` next to the profile; Firefox keeps a
    /// `lock` inside it. Refuse to touch a live profile.
    #[must_use]
    pub fn is_running(&self) -> bool {
        let Some(profile) = &self.profile else {
            return false;
        };
        match self.family {
            Family::Chromium => profile
                .parent()
                .is_some_and(|parent| lock_present(&parent.join("SingletonLock"))),
            Family::Firefox => {
                lock_present(&profile.join("lock")) || lock_present(&profile.join("parent.lock"))
            }
            Family::Safari => false,
        }
    }
}

fn lock_present(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind()==std::io::ErrorKind::NotFound)
}

pub fn firefox_db(profile: &Path) -> Option<PathBuf> {
    let db = profile.join("cookies.sqlite");
    db.is_file().then_some(db)
}

struct Spec {
    id: &'static str,
    name: &'static str,
    family: Family,
    binaries: Vec<PathBuf>,
    profiles: Vec<PathBuf>,
}

#[must_use]
pub fn detect_all() -> Vec<Browser> {
    let mut out = Vec::new();
    for spec in specs() {
        let binary = spec.binaries.iter().find_map(|path| binary_candidate(path));
        let profiles = spec
            .profiles
            .into_iter()
            .filter(|path| has_cookie_db(spec.family, path))
            .collect::<Vec<_>>();
        if profiles.is_empty() {
            if binary.is_some() {
                out.push(Browser {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    family: spec.family,
                    binary,
                    profile: None,
                });
            }
            continue;
        }
        for profile in profiles {
            let folder = profile.file_name().map_or_else(
                || "profile".to_string(),
                |name| name.to_string_lossy().to_string(),
            );
            let (id, name) = if spec.family == Family::Safari {
                ("safari".to_string(), "Safari".to_string())
            } else if folder.eq_ignore_ascii_case("Default") {
                (spec.id.to_string(), spec.name.to_string())
            } else {
                (
                    format!("{}-{}", spec.id, slug(&folder)),
                    format!("{} ({folder})", spec.name),
                )
            };
            out.push(Browser {
                id,
                name,
                family: spec.family,
                binary: binary.clone(),
                profile: Some(profile),
            });
        }
    }
    out
}

fn has_cookie_db(family: Family, profile: &Path) -> bool {
    match family {
        Family::Chromium => paths::cookie_db(profile).is_some(),
        Family::Firefox => firefox_db(profile).is_some(),
        Family::Safari => profile.is_file(),
    }
}

fn slug(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// Resolve `--from`/`--to`: a known browser id/name, a profile path, or auto.
pub fn resolve(
    selector: Option<&str>,
    profile_override: Option<&Path>,
    binary_override: Option<&Path>,
) -> Result<Browser> {
    let mut available = detect_all();
    let selector = selector.map(str::trim).filter(|value| !value.is_empty());

    if let Some(selector) = selector {
        let path = PathBuf::from(selector);
        if selector.contains('/') || selector.contains('\\') || path.is_dir() {
            let profile = paths::expand_tilde(&path);
            let family = if profile
                .file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with(".binarycookies"))
            {
                Family::Safari
            } else if firefox_db(&profile).is_some() {
                Family::Firefox
            } else {
                Family::Chromium
            };
            if profile_override.is_some() {
                bail!(
                    "pass either a profile path as --from/--to or --source-profile/--target-profile, not both"
                );
            }
            let binary = binary_override
                .map(paths::expand_tilde)
                .or_else(|| default_binary(family));
            return Ok(Browser {
                id: profile.file_name().map_or_else(
                    || "custom".to_string(),
                    |name| name.to_string_lossy().into_owned(),
                ),
                name: "custom profile".to_string(),
                family,
                binary,
                profile: Some(profile),
            });
        }

        let base = format!("{}-", selector.to_ascii_lowercase());
        if let Some(index) = available
            .iter()
            .position(|browser| {
                browser.id.eq_ignore_ascii_case(selector)
                    || browser.name.eq_ignore_ascii_case(selector)
            })
            .or_else(|| {
                available.iter().position(|browser| {
                    browser.id.to_ascii_lowercase().starts_with(&base)
                        || browser.name.eq_ignore_ascii_case(selector)
                })
            })
        {
            let mut browser = available.remove(index);
            if let Some(profile) = profile_override {
                browser.profile = Some(paths::expand_tilde(profile));
            }
            if let Some(binary) = binary_override {
                browser.binary = Some(paths::expand_tilde(binary));
            }
            return Ok(browser);
        }

        // Known id that is not installed still gets a useful error later.
        if let Some(spec) = specs()
            .into_iter()
            .find(|spec| spec.id.eq_ignore_ascii_case(selector))
        {
            return Ok(Browser {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                family: spec.family,
                binary: binary_override
                    .map(paths::expand_tilde)
                    .or_else(|| spec.binaries.iter().find_map(|path| binary_candidate(path))),
                profile: profile_override.map(paths::expand_tilde).or_else(|| {
                    spec.profiles
                        .into_iter()
                        .find(|path| has_cookie_db(spec.family, path))
                }),
            });
        }
        bail!("unknown browser {selector:?}; run `cookie-bridge browsers` or pass a profile path");
    }

    if let Some(profile) = profile_override {
        return resolve(
            Some(profile.to_str().context("invalid profile path")?),
            None,
            binary_override,
        );
    }
    let mut browser = available
        .iter()
        .find(|browser| browser.can_source())
        .cloned()
        .context("no installed browser profiles detected; pass --from or --source-profile")?;
    if let Some(binary) = binary_override {
        browser.binary = Some(paths::expand_tilde(binary));
    }
    Ok(browser)
}

fn default_binary(family: Family) -> Option<PathBuf> {
    match family {
        Family::Chromium => paths::find_binary(None).ok(),
        Family::Firefox | Family::Safari => None,
    }
}

#[cfg(target_os = "macos")]
fn safari_cookie_files(home: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for path in [
        home.join("Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"),
        home.join("Library/Cookies/Cookies.binarycookies"),
        home.join("Library/Containers/com.apple.SafariTechnologyPreview/Data/Library/Cookies/Cookies.binarycookies"),
    ] {
        if path.is_file() && !files.contains(&path) {
            files.push(path);
        }
    }
    files
}

fn scan_profiles(root: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    if paths::cookie_db(root).is_some() {
        profiles.push(root.to_path_buf());
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().to_string());
            if path.is_dir()
                && paths::cookie_db(&path).is_some()
                && !matches!(name.as_deref(), Some("Guest Profile" | "System Profile"))
            {
                profiles.push(path);
            }
        }
    }
    profiles.sort_by(|a, b| {
        let a_default = a.file_name().is_some_and(|name| name == "Default");
        let b_default = b.file_name().is_some_and(|name| name == "Default");
        b_default
            .cmp(&a_default)
            .then_with(|| a.file_name().cmp(&b.file_name()))
    });
    profiles.dedup();
    profiles
}

#[allow(clippy::too_many_lines)]
fn specs() -> Vec<Spec> {
    let mut specs = Vec::new();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let Some(home) = dirs::home_dir() else {
        return specs;
    };

    #[cfg(target_os = "macos")]
    {
        let support = home.join("Library").join("Application Support");
        let mut push = |id: &'static str, name: &'static str, binary: &str, root: PathBuf| {
            specs.push(Spec {
                id,
                name,
                family: Family::Chromium,
                binaries: vec![PathBuf::from(binary)],
                profiles: scan_profiles(&root),
            });
        };
        push(
            "chromium",
            "Chromium",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            support.join("Chromium"),
        );
        push(
            "chrome",
            "Google Chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            support.join("Google/Chrome"),
        );
        push(
            "chrome-beta",
            "Google Chrome Beta",
            "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
            support.join("Google/Chrome Beta"),
        );
        push(
            "chrome-dev",
            "Google Chrome Dev",
            "/Applications/Google Chrome Dev.app/Contents/MacOS/Google Chrome Dev",
            support.join("Google/Chrome Dev"),
        );
        push(
            "chrome-canary",
            "Google Chrome Canary",
            "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
            support.join("Google/Chrome Canary"),
        );
        push(
            "edge",
            "Microsoft Edge",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            support.join("Microsoft Edge"),
        );
        push(
            "edge-beta",
            "Microsoft Edge Beta",
            "/Applications/Microsoft Edge Beta.app/Contents/MacOS/Microsoft Edge Beta",
            support.join("Microsoft Edge Beta"),
        );
        push(
            "edge-dev",
            "Microsoft Edge Dev",
            "/Applications/Microsoft Edge Dev.app/Contents/MacOS/Microsoft Edge Dev",
            support.join("Microsoft Edge Dev"),
        );
        push(
            "edge-canary",
            "Microsoft Edge Canary",
            "/Applications/Microsoft Edge Canary.app/Contents/MacOS/Microsoft Edge Canary",
            support.join("Microsoft Edge Canary"),
        );
        push(
            "brave",
            "Brave",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            support.join("BraveSoftware/Brave-Browser"),
        );
        push(
            "brave-beta",
            "Brave Beta",
            "/Applications/Brave Browser Beta.app/Contents/MacOS/Brave Browser Beta",
            support.join("BraveSoftware/Brave-Browser-Beta"),
        );
        push(
            "brave-nightly",
            "Brave Nightly",
            "/Applications/Brave Browser Nightly.app/Contents/MacOS/Brave Browser Nightly",
            support.join("BraveSoftware/Brave-Browser-Nightly"),
        );
        push(
            "vivaldi",
            "Vivaldi",
            "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
            support.join("Vivaldi"),
        );
        push(
            "vivaldi-snapshot",
            "Vivaldi Snapshot",
            "/Applications/Vivaldi Snapshot.app/Contents/MacOS/Vivaldi Snapshot",
            support.join("Vivaldi Snapshot"),
        );
        push(
            "opera",
            "Opera",
            "/Applications/Opera.app/Contents/MacOS/Opera",
            support.join("com.operasoftware.Opera"),
        );
        push(
            "opera-gx",
            "Opera GX",
            "/Applications/Opera GX.app/Contents/MacOS/Opera GX",
            support.join("com.operasoftware.OperaGX"),
        );
        push(
            "opera-beta",
            "Opera Beta",
            "/Applications/Opera Beta.app/Contents/MacOS/Opera",
            support.join("com.operasoftware.OperaNext"),
        );
        push(
            "opera-developer",
            "Opera Developer",
            "/Applications/Opera Developer.app/Contents/MacOS/Opera",
            support.join("com.operasoftware.OperaDeveloper"),
        );

        for (id, name, binary, roots) in [
            (
                "arc",
                "Arc",
                "/Applications/Arc.app/Contents/MacOS/Arc",
                vec![support.join("Arc/User Data"), support.join("Arc")],
            ),
            (
                "atlas",
                "ChatGPT Atlas",
                "/Applications/ChatGPT Atlas.app/Contents/MacOS/ChatGPT Atlas",
                vec![
                    support.join("ChatGPT Atlas"),
                    support.join("com.openai.atlas"),
                    support.join("OpenAI/ChatGPT Atlas"),
                ],
            ),
            (
                "comet",
                "Perplexity Comet",
                "/Applications/Comet.app/Contents/MacOS/Comet",
                vec![support.join("Comet"), support.join("Perplexity/Comet")],
            ),
            (
                "dia",
                "Dia",
                "/Applications/Dia.app/Contents/MacOS/Dia",
                vec![support.join("Dia"), support.join("TheBrowserCompany/Dia")],
            ),
        ] {
            specs.push(Spec {
                id,
                name,
                family: Family::Chromium,
                binaries: vec![PathBuf::from(binary)],
                profiles: roots
                    .into_iter()
                    .flat_map(|root| scan_profiles(&root))
                    .collect(),
            });
        }

        let firefox = support.join("Firefox");
        specs.push(Spec {
            id: "firefox",
            name: "Firefox",
            family: Family::Firefox,
            binaries: vec![PathBuf::from(
                "/Applications/Firefox.app/Contents/MacOS/firefox",
            )],
            profiles: firefox_profiles(&firefox),
        });
        let safari_files = safari_cookie_files(&home);
        if !safari_files.is_empty() {
            specs.push(Spec {
                id: "safari",
                name: "Safari",
                family: Family::Safari,
                binaries: vec![PathBuf::from(
                    "/Applications/Safari.app/Contents/MacOS/Safari",
                )],
                profiles: safari_files,
            });
        }
        for (id, name, dir, binary) in [
            (
                "zen",
                "Zen",
                "zen",
                "/Applications/Zen.app/Contents/MacOS/zen",
            ),
            (
                "librewolf",
                "LibreWolf",
                "LibreWolf",
                "/Applications/LibreWolf.app/Contents/MacOS/librewolf",
            ),
            (
                "waterfox",
                "Waterfox",
                "Waterfox",
                "/Applications/Waterfox.app/Contents/MacOS/waterfox",
            ),
            (
                "mullvad",
                "Mullvad Browser",
                "Mullvad Browser",
                "/Applications/Mullvad Browser.app/Contents/MacOS/mullvad-browser",
            ),
        ] {
            specs.push(Spec {
                id,
                name,
                family: Family::Firefox,
                binaries: vec![PathBuf::from(binary)],
                profiles: firefox_profiles(&support.join(dir)),
            });
        }
    }

    #[cfg(target_os = "linux")]
    {
        let config = home.join(".config");
        let mut push = |id, name, binary: &str, root: PathBuf| {
            specs.push(Spec {
                id,
                name,
                family: Family::Chromium,
                binaries: vec![PathBuf::from(binary)],
                profiles: scan_profiles(&root),
            });
        };
        push("chromium", "Chromium", "chromium", config.join("chromium"));
        push(
            "chrome",
            "Google Chrome",
            "google-chrome",
            config.join("google-chrome"),
        );
        push(
            "edge",
            "Microsoft Edge",
            "microsoft-edge",
            config.join("microsoft-edge"),
        );
        push(
            "brave",
            "Brave",
            "brave-browser",
            config.join("BraveSoftware/Brave-Browser"),
        );
        push("vivaldi", "Vivaldi", "vivaldi", config.join("vivaldi"));
        push("opera", "Opera", "opera", config.join("opera"));

        let firefox = home.join(".mozilla/firefox");
        specs.push(Spec {
            id: "firefox",
            name: "Firefox",
            family: Family::Firefox,
            binaries: vec![PathBuf::from("firefox")],
            profiles: firefox_profiles(&firefox),
        });
        let zen = home.join(".zen");
        specs.push(Spec {
            id: "zen",
            name: "Zen",
            family: Family::Firefox,
            binaries: vec![PathBuf::from("zen-browser")],
            profiles: firefox_profiles(&zen),
        });
    }

    #[cfg(target_os = "windows")]
    {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_default();
        let program = std::env::var_os("PROGRAMFILES")
            .map(PathBuf::from)
            .unwrap_or_default();
        let mut push = |id, name, binary: PathBuf, root: PathBuf| {
            specs.push(Spec {
                id,
                name,
                family: Family::Chromium,
                binaries: vec![binary],
                profiles: scan_profiles(&root),
            });
        };
        push(
            "chromium",
            "Chromium",
            program.join("Chromium/Application/chrome.exe"),
            local.join("Chromium/User Data"),
        );
        push(
            "chrome",
            "Google Chrome",
            program.join("Google/Chrome/Application/chrome.exe"),
            local.join("Google/Chrome/User Data"),
        );
        push(
            "edge",
            "Microsoft Edge",
            program.join("Microsoft/Edge/Application/msedge.exe"),
            local.join("Microsoft/Edge/User Data"),
        );
        push(
            "brave",
            "Brave",
            program.join("BraveSoftware/Brave-Browser/Application/brave.exe"),
            local.join("BraveSoftware/Brave-Browser/User Data"),
        );
        let firefox = std::env::var_os("APPDATA")
            .map_or_else(PathBuf::new, |v| PathBuf::from(v).join("Mozilla/Firefox"));
        specs.push(Spec {
            id: "firefox",
            name: "Firefox",
            family: Family::Firefox,
            binaries: vec![program.join("Mozilla Firefox/firefox.exe")],
            profiles: firefox_profiles(&firefox),
        });
    }

    specs
}

fn binary_candidate(path: &Path) -> Option<PathBuf> {
    if path.is_absolute() {
        return path.is_file().then(|| path.to_path_buf());
    }
    let name = path.to_str()?;
    std::env::var_os("PATH").and_then(|value| {
        std::env::split_paths(&value)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

fn firefox_profiles(data_dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let ini = data_dir.join("profiles.ini");
    if let Ok(text) = fs::read_to_string(&ini) {
        let mut section_path: Option<String> = None;
        let mut relative = true;
        for line in text.lines().chain(std::iter::once("[")) {
            let line = line.trim();
            if line.starts_with('[') {
                if let Some(path) = section_path.take() {
                    let path = if relative {
                        data_dir.join(path)
                    } else {
                        PathBuf::from(path)
                    };
                    if !paths.contains(&path) {
                        paths.push(path);
                    }
                }
                relative = true;
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                match key.trim() {
                    "Path" => section_path = Some(value.trim().to_string()),
                    "IsRelative" => relative = value.trim() != "0",
                    _ => {}
                }
            }
        }
    }
    if paths.is_empty()
        && let Ok(entries) = fs::read_dir(data_dir.join("Profiles"))
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if firefox_db(&path).is_some() {
                paths.push(path);
            }
        }
    }
    paths
}

#[cfg(unix)]
#[test]
fn dangling_lock_still_protects_profile() {
    let root = tempfile::tempdir().unwrap();
    let browser = Browser {
        id: "test".into(),
        name: "test".into(),
        family: Family::Chromium,
        binary: None,
        profile: Some(root.path().join("Default")),
    };
    std::os::unix::fs::symlink("host-123", root.path().join("SingletonLock")).unwrap();
    assert!(browser.is_running());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firefox_ini_resolves_relative_profiles() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join("Profiles/abc.default")).unwrap();
        fs::write(
            temp.path().join("profiles.ini"),
            "[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/abc.default\nDefault=1\n",
        )
        .unwrap();
        let profiles = firefox_profiles(temp.path());
        assert_eq!(profiles, vec![temp.path().join("Profiles/abc.default")]);
    }

    #[test]
    fn running_lock_is_detected() {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path().join("Default");
        fs::create_dir_all(&profile).unwrap();
        let browser = Browser {
            id: "test".into(),
            name: "Test".into(),
            family: Family::Chromium,
            binary: None,
            profile: Some(profile.clone()),
        };
        assert!(!browser.is_running());
        fs::write(temp.path().join("SingletonLock"), b"lock").unwrap();
        assert!(browser.is_running());
    }
}
