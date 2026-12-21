//! `MuIsolation` `KernelSandbox` startup confinement for `MuSentinel`.

use crate::config::normalize_host_arch;
use crate::error::SentinelError;
use mu_ci_isolation::{
    apply_daemon_self_sandbox, detect_host_mac_posture, DaemonSandboxReport, DaemonSandboxSpec,
    EffectiveSandboxPolicy, IsolationBackend, KernelSandbox, LandlockRuleBuilder,
    NetworkEgressMode, SandboxBackendKind, SandboxExecutionPlan,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Canonical configuration directory allowlisted for read-only access by `mu-observable-sentinel`.
pub const DEFAULT_SENTINEL_CONFIG_DIR: &str = "/etc/mu-observable-sentinel";

/// Legacy `muobserve-sentinel` configuration directory retained for on-disk fallback.
pub const LEGACY_SENTINEL_MUOBSERVE_CONFIG_DIR: &str = "/etc/muobserve-sentinel";

/// Legacy `musentinel` configuration directory retained for on-disk fallback.
pub const LEGACY_SENTINEL_MUSENTINEL_CONFIG_DIR: &str = "/etc/musentinel";

/// Startup confinement configuration for `MuSentinel` backed by `MuIsolation` [`KernelSandbox`].
#[derive(Debug, Clone)]
pub struct SentinelSandboxConfig {
    pub node_id: String,
    pub arch: String,
    pub config_dir: PathBuf,
    pub kmsg_checkpoint_path: Option<PathBuf>,
    pub tls_dir: Option<PathBuf>,
    pub memlock_limit_kb: u64,
    pub max_pids: u32,
    pub max_memory_mb: u64,
    pub max_cpu_cores: u32,
    pub enforce_landlock_on_linux: bool,
}

impl Default for SentinelSandboxConfig {
    fn default() -> Self {
        let arch = normalize_host_arch(std::env::consts::ARCH);
        Self {
            node_id: "worker-node".to_string(),
            arch,
            config_dir: PathBuf::from(DEFAULT_SENTINEL_CONFIG_DIR),
            kmsg_checkpoint_path: None,
            tls_dir: None,
            memlock_limit_kb: 65_536, // 64 MiB bounded memlock ceiling
            max_pids: 32,
            max_memory_mb: 128,
            max_cpu_cores: 1,
            enforce_landlock_on_linux: true,
        }
    }
}

fn normalize_absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        PathBuf::from("/").join(path)
    }
}

fn push_unique_path(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.iter().any(|existing| existing == &path) {
        list.push(path);
    }
}

fn is_path_traversable(path: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
    )
}

/// Builds the [`EffectiveSandboxPolicy`] for `mu-observable-sentinel` allowlisting
/// `/proc`, `/sys`, `/dev`, resolver/TLS/journal paths, `/etc/mu-observable-sentinel`,
/// `/tmp`, and `kmsg_checkpoint_path` parent.
#[must_use]
pub fn build_sentinel_sandbox_policy(cfg: &SentinelSandboxConfig) -> EffectiveSandboxPolicy {
    let mut read_paths = vec![normalize_absolute_path(&cfg.config_dir)];
    for candidate in [
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/ssl",
        "/etc/musentinel",
        "/etc/mu-observable-sentinel",
        "/etc/muobserve-collector/tls",
        "/lib",
        "/lib64",
        "/usr",
        "/dev",
        "/proc",
        "/sys",
        "/run/systemd/journal",
        "/var/log/journal",
    ] {
        let p = Path::new(candidate);
        if is_path_traversable(p) {
            push_unique_path(&mut read_paths, p.to_path_buf());
        }
    }
    if let Some(ref tls_dir) = cfg.tls_dir {
        let abs_tls = normalize_absolute_path(tls_dir);
        if is_path_traversable(&abs_tls) {
            push_unique_path(&mut read_paths, abs_tls);
        }
    }

    let mut write_paths = vec![PathBuf::from("/tmp")];
    if let Some(ckpt_path) = &cfg.kmsg_checkpoint_path {
        let abs_ckpt = normalize_absolute_path(ckpt_path);
        if let Some(parent) = abs_ckpt.parent().filter(|p| !p.as_os_str().is_empty()) {
            push_unique_path(&mut write_paths, parent.to_path_buf());
        } else {
            push_unique_path(&mut write_paths, abs_ckpt);
        }
    }
    EffectiveSandboxPolicy {
        node_id: cfg.node_id.clone(),
        arch: cfg.arch.clone(),
        backend: SandboxBackendKind::Kernel,
        read_paths,
        write_paths,
        exec_paths: vec![PathBuf::from("/usr/local/bin"), PathBuf::from("/usr/bin")],
        network_mode: NetworkEgressMode::RestrictedCidrs(vec!["127.0.0.1/32".to_string()]),
        memlock_limit_kb: cfg.memlock_limit_kb,
        max_pids: cfg.max_pids,
        max_memory_mb: cfg.max_memory_mb,
        max_cpu_cores: cfg.max_cpu_cores,
        cpu_affinity_mask: Some(0x00FF),
        require_set_ai_thread: false,
        bind_tcp_ports: Vec::new(),
        connect_tcp_ports: Vec::new(),
        selinux_exec_context: None,
        strict_write_paths: false,
    }
}

/// Validates and lowers the `MuIsolation` [`KernelSandbox`] startup confinement plan.
pub fn apply_sentinel_startup_sandbox(
    cfg: &SentinelSandboxConfig,
) -> Result<SandboxExecutionPlan, SentinelError> {
    let (plan, _) = apply_sentinel_startup_sandbox_report(cfg)?;
    Ok(plan)
}

/// Validates and applies startup self-confinement (`RLIMIT_MEMLOCK`, host MAC posture check,
/// `PR_SET_NO_NEW_PRIVS`, and Landlock), returning both [`SandboxExecutionPlan`] and
/// [`DaemonSandboxReport`].
pub fn apply_sentinel_startup_sandbox_report(
    cfg: &SentinelSandboxConfig,
) -> Result<(SandboxExecutionPlan, DaemonSandboxReport), SentinelError> {
    let policy = build_sentinel_sandbox_policy(cfg);
    let sandbox = KernelSandbox::new();
    let argv = vec![OsString::from("/usr/local/bin/mu-observable-sentinel")];
    let plan = sandbox.build_execution_plan(&policy, &argv)?;

    let report = if cfg.enforce_landlock_on_linux {
        let spec = DaemonSandboxSpec {
            service_name: "mu-observable-sentinel".to_string(),
            memlock_limit_kb: cfg.memlock_limit_kb,
            enforce_landlock: true,
            set_no_new_privs: true,
            require_selinux: false,
            require_apparmor: false,
            read_paths: policy.read_paths.clone(),
            write_paths: policy.write_paths.clone(),
            exec_paths: policy.exec_paths.clone(),
            bind_tcp_ports: Vec::new(),
            connect_tcp_ports: Vec::new(),
            scope_abstract_unix: false,
            scope_signal: false,
        };
        apply_daemon_self_sandbox(&spec)?
    } else {
        #[cfg(not(target_os = "linux"))]
        LandlockRuleBuilder::apply_rules(&plan.landlock_rules)?;
        let _ = LandlockRuleBuilder::build_rules_from_paths(
            &policy.read_paths,
            &policy.write_paths,
            &policy.exec_paths,
        )?;
        DaemonSandboxReport {
            service_name: "mu-observable-sentinel".to_string(),
            memlock_bytes: cfg.memlock_limit_kb.saturating_mul(1024),
            no_new_privs: false,
            landlock: None,
            mac_posture: detect_host_mac_posture(),
        }
    };

    Ok((plan, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mu_ci_isolation::{READ_ACCESS, WRITE_ACCESS};
    use std::path::Path;

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sentinel_sandbox_plan_is_read_only() {
        let default_cfg = SentinelSandboxConfig::default();
        assert!(
            default_cfg.enforce_landlock_on_linux,
            "SentinelSandboxConfig::default() must enable Landlock by default on Linux"
        );
        assert_eq!(
            default_cfg.config_dir,
            Path::new("/etc/mu-observable-sentinel")
        );

        let cfg = SentinelSandboxConfig {
            kmsg_checkpoint_path: Some(PathBuf::from("/var/lib/mu-observable-sentinel/kmsg.ckpt")),
            enforce_landlock_on_linux: false,
            ..default_cfg
        };
        let policy = build_sentinel_sandbox_policy(&cfg);
        assert_eq!(policy.arch, cfg.arch);
        assert_eq!(
            policy.write_paths,
            vec![
                PathBuf::from("/tmp"),
                PathBuf::from("/var/lib/mu-observable-sentinel")
            ]
        );
        assert_eq!(policy.memlock_limit_kb, 65_536);
        for expected_ro in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/ssl",
            "/etc/musentinel",
            "/etc/mu-observable-sentinel",
            "/etc/muobserve-collector/tls",
            "/lib",
            "/lib64",
            "/usr",
            "/dev",
            "/proc",
            "/sys",
            "/run/systemd/journal",
            "/var/log/journal",
        ] {
            if is_path_traversable(Path::new(expected_ro)) {
                assert!(
                    policy.read_paths.contains(&PathBuf::from(expected_ro)),
                    "missing read_path {expected_ro}"
                );
            }
        }

        let (plan, report) =
            apply_sentinel_startup_sandbox_report(&cfg).expect("valid sandbox plan");
        assert!(!plan.landlock_rules.is_empty());
        assert_eq!(report.service_name, "mu-observable-sentinel");
        assert!(report.landlock.is_none());

        let cfg_rule = plan
            .landlock_rules
            .iter()
            .find(|r| r.path == Path::new("/etc/mu-observable-sentinel"))
            .expect("/etc/mu-observable-sentinel Landlock rule");
        assert_eq!(cfg_rule.access_mask, READ_ACCESS);

        let ckpt_rule = plan
            .landlock_rules
            .iter()
            .find(|r| r.path == Path::new("/var/lib/mu-observable-sentinel"))
            .expect("kmsg checkpoint parent Landlock rule");
        assert_eq!(ckpt_rule.access_mask, WRITE_ACCESS);
    }

    #[test]
    fn test_sandbox_host_arch_normalization_and_default() {
        for (raw, expected) in [
            ("x86_64", "x86_64"),
            ("aarch64", "aarch64"),
            ("arm64", "aarch64"),
            ("riscv64", "riscv64gc"),
            ("riscv64gc", "riscv64gc"),
        ] {
            let normalized = normalize_host_arch(raw);
            assert_eq!(normalized, expected);
            let cfg = SentinelSandboxConfig {
                arch: normalized,
                ..SentinelSandboxConfig::default()
            };
            assert_eq!(cfg.arch, expected);
        }

        assert_eq!(normalize_host_arch("  loongarch64  "), "loongarch64");
        assert_eq!(normalize_host_arch(""), "riscv64gc");
        assert_eq!(normalize_host_arch("   "), "riscv64gc");

        let default_cfg = SentinelSandboxConfig::default();
        assert_eq!(
            default_cfg.arch,
            normalize_host_arch(std::env::consts::ARCH)
        );
    }
}
