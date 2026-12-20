//! Bounded sliding-window log-key sequence anomaly scorer (`logbert_anomaly`) over
//! normalized `/dev/kmsg`, PSI, and Landlock/seccomp sandbox denial telemetry (`#30`).

use std::collections::{HashMap, VecDeque};

use mu_observable_ipc::{LogbertAnomalyEvent, OtelLogEntry, LOGBERT_ANOMALY_SUBSYSTEM};

/// Default sliding window length for sequence anomaly scoring.
pub const DEFAULT_LOGBERT_WINDOW_SIZE: usize = 16;

/// Hard upper bound on sliding window length to keep memory strictly bounded.
pub const MAX_LOGBERT_WINDOW_SIZE: usize = 64;

/// Hard upper bound on tracked distinct log-key vocabulary entries.
pub const MAX_LOGBERT_VOCAB_SIZE: usize = 256;

/// Default normalized anomaly score threshold (`[0.0, 1.0]`).
pub const DEFAULT_LOGBERT_THRESHOLD: f64 = 0.70;

/// Default number of consecutive anomalous observations required before paging.
pub const DEFAULT_LOGBERT_PERSISTENCE_SAMPLES: u32 = 3;

/// Default cooldown window between emitted anomaly alerts in milliseconds (`300s`).
pub const DEFAULT_LOGBERT_COOLDOWN_MS: u64 = 300_000;

/// Configuration for [`LogbertSequenceScorer`].
#[derive(Debug, Clone)]
pub struct LogbertConfig {
    pub window_size: usize,
    pub threshold: f64,
    pub persistence_samples: u32,
    pub cooldown_ms: u64,
    pub max_vocab: usize,
}

impl Default for LogbertConfig {
    fn default() -> Self {
        Self {
            window_size: DEFAULT_LOGBERT_WINDOW_SIZE,
            threshold: DEFAULT_LOGBERT_THRESHOLD,
            persistence_samples: DEFAULT_LOGBERT_PERSISTENCE_SAMPLES,
            cooldown_ms: DEFAULT_LOGBERT_COOLDOWN_MS,
            max_vocab: MAX_LOGBERT_VOCAB_SIZE,
        }
    }
}

/// Source stream tag for events fed into [`LogbertSequenceScorer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogbertSourceStream {
    Kmsg,
    Psi,
    SandboxDenial,
    Composite,
}

impl LogbertSourceStream {
    /// Returns the canonical wire label for this stream.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kmsg => "kmsg",
            Self::Psi => "psi",
            Self::SandboxDenial => "sandbox_denial",
            Self::Composite => "composite",
        }
    }
}

/// Normalizes a `/dev/kmsg` or sandbox denial message into a bounded log-key template.
#[must_use]
pub fn normalize_kmsg_log_key(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("landlock") && (lower.contains("denied") || lower.contains("eperm")) {
        return "sandbox.landlock_denied".to_string();
    }
    if lower.contains("seccomp")
        && (lower.contains("denied") || lower.contains("kill") || lower.contains("sigsys"))
    {
        return "sandbox.seccomp_denied".to_string();
    }
    if lower.contains("apparmor=\"denied\"") || lower.contains("avc:  denied") {
        return "sandbox.lsm_denied".to_string();
    }
    if lower.contains("out of memory") || lower.contains("oom-kill") || lower.contains("oom_reaper")
    {
        return "kmsg.oom_kill".to_string();
    }
    if lower.contains("btrfs error")
        || lower.contains("btrfs warning")
        || lower.contains("csum failed")
    {
        return "kmsg.btrfs_fault".to_string();
    }
    if lower.contains("critical target error")
        || lower.contains("i/o error")
        || lower.contains("sense key")
        || lower.contains("failed command:")
    {
        return "kmsg.io_fault".to_string();
    }
    if lower.contains("segfault")
        || lower.contains("sigill")
        || lower.contains("unhandled signal")
        || lower.contains("oops")
        || lower.contains("kernel panic")
    {
        return "kmsg.signal_trap".to_string();
    }
    if lower.contains("watchdog") || lower.contains("soft lockup") || lower.contains("hung_task") {
        return "kmsg.watchdog_stall".to_string();
    }
    if lower.contains("link is up")
        || lower.contains("registered")
        || lower.contains("initialized")
        || lower.contains("started ")
    {
        return "kmsg.info_lifecycle".to_string();
    }
    "kmsg.generic".to_string()
}

/// Returns `true` when a normalized log key represents a high-risk fault or sandbox denial.
#[must_use]
pub fn is_fault_log_key(key: &str) -> bool {
    matches!(
        key,
        "sandbox.landlock_denied"
            | "sandbox.seccomp_denied"
            | "sandbox.lsm_denied"
            | "kmsg.oom_kill"
            | "kmsg.btrfs_fault"
            | "kmsg.io_fault"
            | "kmsg.signal_trap"
            | "kmsg.watchdog_stall"
            | "psi.io_high"
            | "psi.memory_high"
            | "psi.cpu_high"
    )
}

/// Returns `true` when the raw message indicates a Landlock, seccomp, or LSM denial.
#[must_use]
pub fn is_sandbox_denial_message(msg: &str) -> bool {
    let key = normalize_kmsg_log_key(msg);
    key.starts_with("sandbox.")
}

/// Bounded sliding-window sequence anomaly detector with multi-sample persistence and cooldown.
#[derive(Debug, Clone)]
pub struct LogbertSequenceScorer {
    cfg: LogbertConfig,
    window: VecDeque<String>,
    key_counts: HashMap<String, u64>,
    transition_counts: HashMap<(String, String), u64>,
    total_events: u64,
    consecutive_hits: u32,
    last_alert_ms: Option<u64>,
}

impl LogbertSequenceScorer {
    /// Creates a new [`LogbertSequenceScorer`] clamping window and vocabulary bounds safely.
    #[must_use]
    pub fn new(mut cfg: LogbertConfig) -> Self {
        cfg.window_size = cfg.window_size.clamp(2, MAX_LOGBERT_WINDOW_SIZE);
        cfg.max_vocab = cfg.max_vocab.clamp(16, MAX_LOGBERT_VOCAB_SIZE);
        cfg.threshold = cfg.threshold.clamp(0.1, 1.0);
        cfg.persistence_samples = cfg.persistence_samples.max(1);
        Self {
            cfg,
            window: VecDeque::new(),
            key_counts: HashMap::new(),
            transition_counts: HashMap::new(),
            total_events: 0,
            consecutive_hits: 0,
            last_alert_ms: None,
        }
    }

    /// Computes the current normalized anomaly score (`[0.0, 1.0]`) across the sliding window.
    #[must_use]
    pub fn current_score(&self) -> f64 {
        if self.window.is_empty() {
            return 0.0;
        }
        let win_len = self.window.len() as f64;
        let mut fault_count = 0usize;
        let mut rare_count = 0usize;
        let mut saw_kmsg_fault = false;
        let mut saw_psi_fault = false;
        let mut saw_sandbox_denial = false;

        for key in &self.window {
            if is_fault_log_key(key) {
                fault_count += 1;
                if key.starts_with("kmsg.") {
                    saw_kmsg_fault = true;
                } else if key.starts_with("psi.") {
                    saw_psi_fault = true;
                } else if key.starts_with("sandbox.") {
                    saw_sandbox_denial = true;
                }
            }
            let freq = self.key_counts.get(key).copied().unwrap_or(0);
            if self.total_events >= 4 && (freq as f64) / (self.total_events as f64) < 0.15 {
                rare_count += 1;
            }
        }

        // Transition surprise across adjacent key pairs in the window.
        let mut novel_transitions = 0usize;
        let mut pair_count = 0usize;
        let mut iter = self.window.iter();
        if let Some(mut prev) = iter.next() {
            for next in iter {
                pair_count += 1;
                let count = self
                    .transition_counts
                    .get(&(prev.clone(), next.clone()))
                    .copied()
                    .unwrap_or(0);
                if count <= 2 && (is_fault_log_key(prev) || is_fault_log_key(next)) {
                    novel_transitions += 1;
                }
                prev = next;
            }
        }

        let fault_ratio = (fault_count as f64) / win_len;
        let rare_ratio = (rare_count as f64) / win_len;
        let transition_ratio = if pair_count > 0 {
            (novel_transitions as f64) / (pair_count as f64)
        } else {
            0.0
        };
        let stream_diversity = usize::from(saw_kmsg_fault)
            + usize::from(saw_psi_fault)
            + usize::from(saw_sandbox_denial);
        let correlation_boost = match stream_diversity {
            0 | 1 => 0.0,
            2 => 0.22,
            _ => 0.35,
        };

        (fault_ratio * 0.55 + transition_ratio * 0.25 + rare_ratio * 0.15 + correlation_boost)
            .clamp(0.0, 1.0)
    }

    /// Observes a single normalized log key and returns a [`LogbertAnomalyEvent`] only when
    /// the anomaly score meets threshold for `persistence_samples` consecutive observations
    /// and the alert cooldown has elapsed.
    pub fn observe(
        &mut self,
        log_key: &str,
        source_stream: LogbertSourceStream,
        node_id: &str,
        elapsed_total_ms: u64,
        now_unix_nano: i64,
    ) -> Option<LogbertAnomalyEvent> {
        let key = sanitize_key(log_key);
        if let Some(prev) = self.window.back().cloned() {
            if self.transition_counts.len() < self.cfg.max_vocab * 4
                || self
                    .transition_counts
                    .contains_key(&(prev.clone(), key.clone()))
            {
                *self
                    .transition_counts
                    .entry((prev, key.clone()))
                    .or_insert(0) += 1;
            }
        }
        if self.key_counts.len() < self.cfg.max_vocab || self.key_counts.contains_key(&key) {
            *self.key_counts.entry(key.clone()).or_insert(0) += 1;
        }
        self.total_events = self.total_events.saturating_add(1);

        if self.window.len() >= self.cfg.window_size {
            self.window.pop_front();
        }
        self.window.push_back(key);

        let score = self.current_score();
        if score >= self.cfg.threshold {
            self.consecutive_hits = self.consecutive_hits.saturating_add(1);
        } else {
            self.consecutive_hits = 0;
            return None;
        }

        if self.consecutive_hits < self.cfg.persistence_samples {
            return None;
        }

        if let Some(last_ms) = self.last_alert_ms {
            if elapsed_total_ms.saturating_sub(last_ms) < self.cfg.cooldown_ms {
                return None;
            }
        }

        self.last_alert_ms = Some(elapsed_total_ms);
        let keys: Vec<String> = self.window.iter().cloned().collect();
        let stream_label = self.classify_window_stream(source_stream);
        let summary = format!(
            "logbert_anomaly: stream={stream_label} score={score:.3} threshold={:.3} hits={} window={}",
            self.cfg.threshold,
            self.consecutive_hits,
            keys.len()
        );

        Some(LogbertAnomalyEvent {
            timestamp_unix_nano: now_unix_nano,
            node_id: node_id.to_string(),
            subsystem: LOGBERT_ANOMALY_SUBSYSTEM.to_string(),
            source_stream: stream_label.to_string(),
            window_size: u32::try_from(self.cfg.window_size).unwrap_or(u32::MAX),
            sequence_len: u32::try_from(keys.len()).unwrap_or(u32::MAX),
            anomaly_score: score,
            threshold: self.cfg.threshold,
            consecutive_hits: self.consecutive_hits,
            log_keys: keys,
            summary,
            trace_id: None,
            span_id: None,
        })
    }

    /// Convenience helper converting an emitted [`LogbertAnomalyEvent`] into a structured
    /// [`OtelLogEntry`] with `subsystem = "logbert_anomaly"`.
    #[must_use]
    pub fn event_to_log(event: &LogbertAnomalyEvent) -> OtelLogEntry {
        event.to_otel_log_entry()
    }

    fn classify_window_stream(&self, latest: LogbertSourceStream) -> &'static str {
        let mut has_kmsg = false;
        let mut has_psi = false;
        let mut has_sandbox = false;
        for k in &self.window {
            if k.starts_with("kmsg.") && is_fault_log_key(k) {
                has_kmsg = true;
            } else if k.starts_with("psi.") {
                has_psi = true;
            } else if k.starts_with("sandbox.") {
                has_sandbox = true;
            }
        }
        let kinds = usize::from(has_kmsg) + usize::from(has_psi) + usize::from(has_sandbox);
        if kinds >= 2 {
            LogbertSourceStream::Composite.as_str()
        } else {
            latest.as_str()
        }
    }
}

fn sanitize_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "kmsg.empty".to_string();
    }
    let capped: String = trimmed.chars().take(64).collect();
    capped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_benign_sequence_produces_no_false_positive_storm() {
        let mut scorer = LogbertSequenceScorer::new(LogbertConfig::default());
        for i in 0..50u64 {
            let alert = scorer.observe(
                "kmsg.info_lifecycle",
                LogbertSourceStream::Kmsg,
                "node-a",
                i * 1_000,
                1_700_000_000_000_000_000 + (i as i64) * 1_000_000_000,
            );
            assert!(alert.is_none(), "benign event {i} must not trigger alert");
        }
        assert!(scorer.current_score() < 0.25);
    }

    #[test]
    fn test_synthetic_fault_sequence_triggers_with_persistence_and_cooldown() {
        let cfg = LogbertConfig {
            window_size: 6,
            threshold: 0.65,
            persistence_samples: 3,
            cooldown_ms: 60_000,
            max_vocab: 64,
        };
        let mut scorer = LogbertSequenceScorer::new(cfg);

        // Seed benign baseline
        for i in 0..6u64 {
            assert!(scorer
                .observe(
                    "kmsg.info_lifecycle",
                    LogbertSourceStream::Kmsg,
                    "node-a",
                    i * 1_000,
                    1_700_000_000_000_000_000,
                )
                .is_none());
        }

        // Inject synthetic kernel fault + PSI + sandbox denial burst
        let burst = [
            ("kmsg.oom_kill", LogbertSourceStream::Kmsg),
            ("psi.memory_high", LogbertSourceStream::Psi),
            ("sandbox.seccomp_denied", LogbertSourceStream::SandboxDenial),
            ("kmsg.io_fault", LogbertSourceStream::Kmsg),
            (
                "sandbox.landlock_denied",
                LogbertSourceStream::SandboxDenial,
            ),
            ("kmsg.btrfs_fault", LogbertSourceStream::Kmsg),
            ("kmsg.signal_trap", LogbertSourceStream::Kmsg),
        ];
        let mut alerts = Vec::new();
        for (idx, (key, src)) in burst.iter().enumerate() {
            if let Some(ev) = scorer.observe(
                key,
                *src,
                "node-a",
                10_000 + (idx as u64) * 1_000,
                1_700_000_010_000_000_000 + (idx as i64) * 1_000_000_000,
            ) {
                alerts.push(ev);
            }
        }
        assert_eq!(alerts.len(), 1, "cooldown must suppress alert storms");
        assert_eq!(alerts[0].subsystem, LOGBERT_ANOMALY_SUBSYSTEM);
        assert_eq!(alerts[0].source_stream, "composite");
        assert!(alerts[0].anomaly_score >= 0.65);
        assert!(alerts[0].consecutive_hits >= 3);

        // After cooldown elapses, a continuing fault emits one more alert
        let after_cooldown = scorer.observe(
            "kmsg.oom_kill",
            LogbertSourceStream::Kmsg,
            "node-a",
            80_000,
            1_700_000_080_000_000_000,
        );
        assert!(after_cooldown.is_some());
    }
}
