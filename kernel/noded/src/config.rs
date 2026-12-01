//! `noded`'s configuration file (JSON).
//!
//! ```json
//! {
//!   "node": "node-1",
//!   "listen": "127.0.0.1:7071",
//!   "token_file": "/etc/hellovm/node.token",
//!   "hellovm": "/usr/local/bin/hellovm",
//!   "state_dir": "/run/hellovm-noded",
//!   "egress": "/run/hellovm/egress.sock",
//!   "max_sandboxes": 64,
//!   "max_memory_mb": 16384,
//!   "max_tenant_templates": 32,
//!   "template_idle_timeout": 600,
//!   "templates": [
//!     {"name": "python", "root": "/", "python": "/usr/bin/python3",
//!      "preload": ["json", "decimal"], "memory_limit_mb": 1024,
//!      "fs_limit_mb": 512}
//!   ]
//! }
//! ```

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// This node's name, reported to the API.
    pub node: String,
    /// `HOST:PORT` of the node API (the API service calls it).
    pub listen: String,
    /// The bearer token the API presents, or a file holding it.
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// The `hellovm` binary.
    pub hellovm: PathBuf,
    /// A directory only noded uses: the templates' sockets and a lock.
    pub state_dir: PathBuf,
    /// The egress proxy's socket (`hellovm --egress`); none: no network.
    #[serde(default)]
    pub egress: Option<PathBuf>,
    #[serde(default = "default_max_sandboxes")]
    pub max_sandboxes: usize,
    /// The private memory all sandboxes and template processes (their
    /// snapshots included) may hold together: no sandbox is created while
    /// what they hold is at or over it. None: the host's memory
    /// (`MemTotal`).
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    /// The most template processes that belong to tenants (see `pool`).
    /// Besides them, each template has one that belongs to nobody, or the
    /// only one.
    #[serde(default = "default_max_tenant_templates")]
    pub max_tenant_templates: usize,
    /// How many seconds a tenant's template process may be without
    /// sandboxes before it ends.
    #[serde(default = "default_template_idle_timeout")]
    pub template_idle_timeout: u64,
    /// Refuse new sandboxes from the start, as after `POST /v1/node/drain`
    /// (undone by `{"draining": false}`), so that a drained node that is
    /// restarted stays drained.
    #[serde(default)]
    pub start_drained: bool,
    /// The egress proxy's stats socket (`hellovm-egress --stats`), from
    /// which the bytes of each sandbox's outbound flows are read; none:
    /// they are not counted.
    #[serde(default)]
    pub egress_stats: Option<EgressStats>,
    pub templates: Vec<TemplateConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressStats {
    pub socket: PathBuf,
    /// The proxy's `--stats-token-file` token, or a file holding it.
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
}

fn default_max_sandboxes() -> usize {
    64
}

fn default_max_tenant_templates() -> usize {
    32
}

fn default_template_idle_timeout() -> u64 {
    600
}

/// How strictly a template's kernel process is hardened (`hellovm
/// --sandbox`).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    Require,
    BestEffort,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateConfig {
    pub name: String,
    /// The image directory.
    pub root: PathBuf,
    /// The interpreter inside the image that runs the agent.
    #[serde(default = "default_python")]
    pub python: String,
    /// Modules imported before the clone point.
    #[serde(default)]
    pub preload: Vec<String>,
    /// Extra environment of the sandbox (`hellovm --env`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// A sandbox whose processes hold more private memory than this is
    /// removed.
    #[serde(default = "default_memory_limit")]
    pub memory_limit_mb: u64,
    /// The writable layer's limit (`hellovm --fs-limit`): writes past it
    /// fail with `ENOSPC`.
    #[serde(default = "default_fs_limit")]
    pub fs_limit_mb: u64,
    /// Most processes and threads a sandbox may have (each is a host
    /// process, the sandbox's kernel process is one more); one over is
    /// removed.
    #[serde(default = "default_max_processes")]
    pub max_processes: usize,
    /// The one tenant this template is for. Without one, every tenant may
    /// use it, each with a process of its own (see `pool`), and it runs
    /// with `--sandbox require`, which needs Landlock.
    #[serde(default)]
    pub tenant: Option<String>,
    /// For a template without a `tenant`: one process serves all tenants.
    /// Landlock fences its clones from each other, but they share the
    /// pages of its snapshot, so one tenant can time another's accesses to
    /// them (Flush+Reload). Only for tenants that trust each other.
    #[serde(default)]
    pub share_between_tenants: bool,
    /// Map image files from the host's page cache instead of copying them
    /// into every process. That saves memory, but whoever maps the same
    /// file shares its pages. So it is only for a template with a `tenant`
    /// or with `share_between_tenants`, and no template for others that
    /// maps files may have an image directory in common with it
    /// ([`Config::check_images`]).
    #[serde(default)]
    pub map_image_files: bool,
    /// For a template of one tenant: `best-effort` allows a host without
    /// Landlock.
    #[serde(default)]
    pub sandbox: Option<SandboxMode>,
}

fn default_python() -> String {
    "/usr/bin/python3".into()
}

fn default_memory_limit() -> u64 {
    1024
}

/// Most host processes (guest processes and threads, plus the kernel
/// process) a sandbox's limit may be.
pub const MAX_PROCESSES: usize = 4096;

fn default_max_processes() -> usize {
    MAX_PROCESSES
}

fn default_fs_limit() -> u64 {
    1024
}

/// A name of a template or tenant: what can safely be a file name and a
/// log field.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_module(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

impl TemplateConfig {
    /// Whether each tenant has a process of this template of its own.
    pub fn per_tenant(&self) -> bool {
        self.tenant.is_none() && !self.share_between_tenants
    }

    pub fn sandbox_mode(&self) -> SandboxMode {
        match (&self.tenant, self.sandbox) {
            (Some(_), Some(mode)) => mode,
            _ => SandboxMode::Require,
        }
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let config: Config = serde_json::from_str(text).map_err(|e| e.to_string())?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), String> {
        if !valid_name(&self.node) {
            return Err(format!(
                "node name {:?}: use 1-64 letters, digits, - and _",
                self.node
            ));
        }
        if self.max_sandboxes == 0 || self.max_sandboxes > 4096 {
            return Err("max_sandboxes must be 1 to 4096".into());
        }
        if self.max_memory_mb.is_some_and(|mb| mb == 0 || mb > 1 << 30) {
            return Err("max_memory_mb must be 1 to 2^30".into());
        }
        if self.max_tenant_templates == 0 || self.max_tenant_templates > 4096 {
            return Err("max_tenant_templates must be 1 to 4096".into());
        }
        if self.template_idle_timeout == 0 || self.template_idle_timeout > 30 * 86400 {
            return Err("template_idle_timeout must be 1 to 2592000 seconds".into());
        }
        if self.templates.is_empty() {
            return Err("no templates".into());
        }
        let mut names = std::collections::BTreeSet::new();
        for t in &self.templates {
            if !valid_name(&t.name) {
                return Err(format!(
                    "template name {:?}: use 1-64 letters, digits, - and _",
                    t.name
                ));
            }
            if !names.insert(&t.name) {
                return Err(format!("template {} is defined twice", t.name));
            }
            if let Some(m) = t.preload.iter().find(|m| !valid_module(m)) {
                return Err(format!("template {}: {m:?} is not a module name", t.name));
            }
            if !t.python.starts_with('/') {
                return Err(format!(
                    "template {}: python must be an absolute path",
                    t.name
                ));
            }
            if let Some(tenant) = &t.tenant {
                if !valid_name(tenant) {
                    return Err(format!(
                        "template {}: tenant {tenant:?} is not a valid name",
                        t.name
                    ));
                }
                if t.share_between_tenants {
                    return Err(format!(
                        "template {}: it has a tenant, so share_between_tenants makes no sense",
                        t.name
                    ));
                }
            } else if t.sandbox.is_some_and(|m| m != SandboxMode::Require) {
                return Err(format!(
                    "template {}: a template without a tenant must run with --sandbox require",
                    t.name
                ));
            }
            if t.map_image_files && t.per_tenant() {
                return Err(format!(
                    "template {}: with map_image_files, tenants would share the pages of its \
                     image files: give it a tenant, or share_between_tenants if they trust \
                     each other",
                    t.name
                ));
            }
            if t.max_processes < 8 || t.max_processes > MAX_PROCESSES {
                return Err(format!(
                    "template {}: max_processes must be 8 to {}",
                    t.name, MAX_PROCESSES
                ));
            }
            if t.memory_limit_mb == 0 || t.fs_limit_mb == 0 {
                return Err(format!("template {}: limits must be positive", t.name));
            }
            for (k, v) in &t.env {
                if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
                    return Err(format!(
                        "template {}: malformed environment variable {k:?}",
                        t.name
                    ));
                }
            }
        }
        Ok(())
    }

    /// Checks that no two templates for different tenants map files from
    /// the same image directory, or from one below the other, whatever
    /// paths they are given by (a bind mount of the same directory, too).
    /// It cannot see other ways to share a file: hard links, other bind
    /// mounts, overlay layers, or something outside noded that uses it.
    pub fn check_images(&self) -> Result<(), String> {
        let mut seen: Vec<(&TemplateConfig, PathBuf, (u64, u64))> = Vec::new();
        for t in self.templates.iter().filter(|t| t.map_image_files) {
            let fail = |e| format!("template {}: root {}: {e}", t.name, t.root.display());
            let root = t.root.canonicalize().map_err(fail)?;
            // A bind mount of a directory is the same one by another path.
            let meta = root.metadata().map_err(fail)?;
            let id = (meta.dev(), meta.ino());
            for (other, path, other_id) in &seen {
                // (Two that are shared between tenants are for the same.)
                let common = root.starts_with(path) || path.starts_with(&root) || id == *other_id;
                if other.tenant != t.tenant && common {
                    return Err(format!(
                        "templates {} and {}: both have map_image_files, for different \
                         tenants, and their images have files in common, so these tenants \
                         would share their pages: use separate copies of the image",
                        other.name, t.name
                    ));
                }
            }
            seen.push((t, root, id));
        }
        Ok(())
    }

    /// The token, from `token` or `token_file`.
    pub fn token(&self) -> Result<String, String> {
        load_token(&self.token, &self.token_file)
    }

    /// The egress stats socket and its token, if configured.
    pub fn egress_stats(&self) -> Result<Option<(PathBuf, String)>, String> {
        match &self.egress_stats {
            None => Ok(None),
            Some(stats) => Ok(Some((
                stats.socket.clone(),
                load_token(&stats.token, &stats.token_file)
                    .map_err(|e| format!("egress_stats: {e}"))?,
            ))),
        }
    }
}

fn load_token(token: &Option<String>, token_file: &Option<PathBuf>) -> Result<String, String> {
    let token = match (token, token_file) {
        (Some(t), None) => t.clone(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|e| format!("token_file {}: {e}", path.display()))?
            .trim()
            .to_string(),
        _ => return Err("give exactly one of token and token_file".into()),
    };
    if token.len() < hellovm_control::ids::MIN_TOKEN_LEN
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(format!(
            "the token must be at least {} printable characters",
            hellovm_control::ids::MIN_TOKEN_LEN
        ));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"{"node":"n1","listen":"127.0.0.1:0","token":"0123456789abcdef0123456789",
        "hellovm":"/bin/hellovm","state_dir":"/tmp/x","templates":[TEMPLATES]}"#;

    fn with(templates: &str) -> Result<Config, String> {
        Config::parse(&BASE.replace("TEMPLATES", templates))
    }

    #[test]
    fn configs_are_checked() {
        let ok = with(r#"{"name":"python","root":"/","preload":["json","xml.etree.ElementTree"]}"#)
            .unwrap();
        assert_eq!(ok.templates[0].sandbox_mode(), SandboxMode::Require);
        assert_eq!(ok.token().unwrap().len(), 26);
        for bad in [
            r#"{"name":"../x","root":"/"}"#,
            r#"{"name":"p","root":"/","preload":["os; import x"]}"#,
            r#"{"name":"p","root":"/","sandbox":"best-effort"}"#,
            r#"{"name":"p","root":"/","python":"python3"}"#,
            r#"{"name":"p","root":"/","bogus":1}"#,
            r#"{"name":"p","root":"/"},{"name":"p","root":"/"}"#,
            r#"{"name":"p","root":"/","tenant":"acme","share_between_tenants":true}"#,
            r#"{"name":"p","root":"/","share_between_tenants":true,"sandbox":"best-effort"}"#,
            // Every tenant would map the same files.
            r#"{"name":"p","root":"/","map_image_files":true}"#,
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
        let memory = |mb: &str| {
            Config::parse(
                &BASE
                    .replace("TEMPLATES", r#"{"name":"p","root":"/"}"#)
                    .replace(
                        "\"templates\"",
                        &format!("\"max_memory_mb\":{mb},\"templates\""),
                    ),
            )
        };
        assert_eq!(memory("2048").unwrap().max_memory_mb, Some(2048));
        assert!(memory("0").is_err());
        assert!(memory("-1").is_err());
        let one =
            with(r#"{"name":"p","root":"/","tenant":"acme","sandbox":"best-effort"}"#).unwrap();
        assert_eq!(one.templates[0].sandbox_mode(), SandboxMode::BestEffort);

        // Tenants share no template process unless the configuration says so.
        assert!(ok.templates[0].per_tenant());
        assert!(!one.templates[0].per_tenant());
        let shared = with(r#"{"name":"p","root":"/","share_between_tenants":true}"#).unwrap();
        assert!(!shared.templates[0].per_tenant());
        assert_eq!(shared.templates[0].sandbox_mode(), SandboxMode::Require);
        assert_eq!(
            (ok.max_tenant_templates, ok.template_idle_timeout),
            (32, 600)
        );
        // Mapping image files is off, and only where it says whose they are
        // can it be turned on.
        assert!(!ok.templates[0].map_image_files && !one.templates[0].map_image_files);
        for who in ["\"tenant\":\"acme\"", "\"share_between_tenants\":true"] {
            let t = format!(r#"{{"name":"p","root":"/","map_image_files":true,{who}}}"#);
            assert!(with(&t).unwrap().templates[0].map_image_files);
        }
        let with_field = |field: &str| {
            let base = BASE.replace("TEMPLATES", r#"{"name":"p","root":"/"}"#);
            Config::parse(&base.replace("\"templates\"", &format!("{field},\"templates\"")))
        };
        for bad in [
            "\"max_tenant_templates\":0",
            "\"max_tenant_templates\":4097",
            "\"template_idle_timeout\":0",
            "\"template_idle_timeout\":2592001",
        ] {
            assert!(with_field(bad).is_err(), "{bad}");
        }
    }

    /// However the directories are named, tenants do not map the same
    /// image.
    #[test]
    fn tenants_do_not_map_files_of_the_same_image() {
        let dir = std::env::temp_dir().join(format!(
            "noded-images-{}-{}",
            std::process::id(),
            hellovm_control::unix_ms()
        ));
        for sub in ["a/below", "ab"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::os::unix::fs::symlink(dir.join("a"), dir.join("link")).unwrap();
        let acme = r#""tenant":"acme","map_image_files":true"#;
        let beta = r#""tenant":"beta","map_image_files":true"#;
        let all = r#""share_between_tenants":true,"map_image_files":true"#;
        let check = |first: (&str, &str), second: (&str, &str)| {
            let template = |name, (root, rest): (&str, &str)| {
                let root = dir.join(root);
                format!(r#"{{"name":"{name}","root":"{}",{rest}}}"#, root.display())
            };
            let both = format!("{},{}", template("one", first), template("two", second));
            with(&both).unwrap().check_images()
        };
        for root in ["a", "link", "a/../a/.", "a/below", "link/below", "."] {
            for (first, second) in [(acme, beta), (acme, all), (all, beta)] {
                let err = check(("a", first), (root, second)).unwrap_err();
                assert!(err.contains("one and two"), "{root}: {err}");
                assert!(check((root, first), ("a", second)).is_err(), "{root}");
            }
            // For the same tenants, or if only one maps files, it is fine.
            check(("a", acme), (root, acme)).unwrap();
            check(("a", all), (root, all)).unwrap();
            for copied in [r#""tenant":"beta""#, r#""preload":[]"#] {
                check(("a", acme), (root, copied)).unwrap();
            }
        }
        // Not below, although the path starts with the same letters.
        check(("a", acme), ("ab", beta)).unwrap();
        // A directory that cannot be looked at cannot be checked.
        let err = check(("ab", acme), ("missing", beta)).unwrap_err();
        assert!(err.contains("template two"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
