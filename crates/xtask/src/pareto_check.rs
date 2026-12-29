//! Multi-dimensional Pareto 'Better' & Non-Degradation Verifier.
//!
//! Pure-Rust port of `verify_pareto_claim.py` enforcing the five required
//! engineering dimensions (`throughput`, `latency_distribution`,
//! `reliability_link`, `footprint_layout`, `correctness`) and environmental
//! A/B/A confound guards (RSSI <= 2 dB, payload <= 15%, BSSID/channel lock,
//! `paired_aba`, and `stat_method="min"` loadavg guard).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::json_lite::{parse_json, to_json_pretty, JsonValue};

/// The five mandatory Pareto dimensions.
pub const REQUIRED_DIMENSIONS: [&str; 5] = [
    "throughput",
    "latency_distribution",
    "reliability_link",
    "footprint_layout",
    "correctness",
];

const MAX_CLI_ARGS: usize = 64;
const MAX_METRICS: usize = 4096;

/// Machine-checked Pareto evaluation verdict and matching process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParetoVerdict {
    /// Strictly better on `target_runtime` with 0 regressions and 0 confounds.
    ParetoBetterVerified,
    /// Target-runtime parity with 0 regressions and 0 gains above tolerance.
    NoMeaningfulGain,
    /// Blocked by a hard-floor regression or regression without any gain.
    RegressionBlocked,
    /// Host-side proxy run only; target-runtime impact is unverified.
    HostProxyCandidateOnly,
    /// Environmental or workload confounds prevent a parity/gain claim.
    ConfoundedInconclusive,
    /// Missing required dimensions or unpaired metrics.
    IncompleteDimensions,
    /// Mixed trade-off with both soft-metric regressions and improvements.
    MixedTradeoff,
}

impl ParetoVerdict {
    /// Returns the canonical uppercase verdict string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParetoBetterVerified => "PARETO_BETTER_VERIFIED",
            Self::NoMeaningfulGain => "NO_MEANINGFUL_GAIN",
            Self::RegressionBlocked => "REGRESSION_BLOCKED",
            Self::HostProxyCandidateOnly => "HOST_PROXY_CANDIDATE_ONLY",
            Self::ConfoundedInconclusive => "CONFOUNDED_INCONCLUSIVE",
            Self::IncompleteDimensions => "INCOMPLETE_DIMENSIONS",
            Self::MixedTradeoff => "MIXED_TRADEOFF",
        }
    }

    /// Returns the exit code matching `verify_pareto_claim.py`.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::ParetoBetterVerified | Self::NoMeaningfulGain => 0,
            Self::RegressionBlocked => 2,
            Self::HostProxyCandidateOnly => 3,
            Self::ConfoundedInconclusive => 4,
            Self::IncompleteDimensions => 5,
            Self::MixedTradeoff => 6,
        }
    }

    /// Returns `true` when claiming zero degradation is permitted.
    #[must_use]
    pub const fn zero_degradation_allowed(self) -> bool {
        matches!(self, Self::ParetoBetterVerified | Self::NoMeaningfulGain)
    }
}

/// Evaluation direction for a single metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricDirection {
    /// Larger candidate values improve; smaller values regress.
    HigherIsBetter,
    /// Smaller candidate values improve; larger values regress.
    LowerIsBetter,
    /// Non-zero candidate regresses; non-zero baseline -> zero candidate wins.
    ZeroOnly,
    /// Deviation beyond `tolerance_abs` regresses; otherwise parity.
    Exact,
}

impl MetricDirection {
    fn parse(raw: &str) -> Result<Self, String> {
        ensure(!raw.is_empty(), "Metric direction is empty")?;
        match raw {
            "higher_is_better" => Ok(Self::HigherIsBetter),
            "lower_is_better" => Ok(Self::LowerIsBetter),
            "zero_only" => Ok(Self::ZeroOnly),
            "exact" => Ok(Self::Exact),
            _ => Err(format!(
                "Invalid direction '{raw}'; expected exact, higher_is_better, \
                 lower_is_better, or zero_only"
            )),
        }
    }

    /// Returns the canonical wire string for this direction.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HigherIsBetter => "higher_is_better",
            Self::LowerIsBetter => "lower_is_better",
            Self::ZeroOnly => "zero_only",
            Self::Exact => "exact",
        }
    }
}

/// Evaluation status for one metric comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricStatus {
    /// Strictly improved outside tolerance band.
    Improved,
    /// Within tolerance band.
    Parity,
    /// Regressed outside tolerance band.
    Regressed,
}

impl MetricStatus {
    /// Returns the lowercase JSON status name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Improved => "improved",
            Self::Parity => "parity",
            Self::Regressed => "regressed",
        }
    }
}

/// Single evaluated metric entry.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricEvaluation {
    /// Parent Pareto dimension name.
    pub dimension: String,
    /// Metric key name.
    pub metric: String,
    /// Evaluation direction.
    pub direction: MetricDirection,
    /// Baseline numeric value.
    pub baseline: f64,
    /// Candidate numeric value.
    pub candidate: f64,
    /// Rounded absolute difference (`candidate - baseline`).
    pub delta_abs: f64,
    /// Rounded percentage difference.
    pub delta_pct: f64,
    /// Percentage tolerance band.
    pub tolerance_pct: f64,
    /// Absolute tolerance band.
    pub tolerance_abs: f64,
    /// Whether any regression forces `REGRESSION_BLOCKED`.
    pub hard_floor: bool,
    /// Metric comparison outcome.
    pub status: MetricStatus,
}

/// Confound guard and threshold options.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParetoOptions {
    /// Maximum allowed absolute RSSI drift in dB (default `2.0`).
    pub max_rssi_delta_db: f64,
    /// Maximum allowed mean payload size drift in percent (default `15.0`).
    pub max_payload_delta_pct: f64,
    /// Maximum host loadavg permitted with `stat_method == "min"` (`2.0`).
    pub max_loadavg_for_min: f64,
    /// Maximum host loadavg permitted across all `stat_method`s including `median` (`4.0`).
    pub max_host_loadavg: f64,
    /// Require `candidate.paired_aba == true`.
    pub require_paired_aba: bool,
}

impl Default for ParetoOptions {
    fn default() -> Self {
        Self {
            max_rssi_delta_db: 2.0,
            max_payload_delta_pct: 15.0,
            max_loadavg_for_min: 2.0,
            max_host_loadavg: 4.0,
            require_paired_aba: false,
        }
    }
}

/// 3-way ambient RF/floor drift vs candidate firmware regression classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreeWayVerdict {
    /// Canonical classification (`FIRMWARE_REGRESSION`, `AMBIENT_FLOOR_DRIFT_ONLY`, `PARETO_BETTER_VERIFIED`, etc.).
    pub classification: String,
    /// Process exit code (`0`, `2`, `4`, `6`, etc.).
    pub exit_code: i32,
    /// Human-readable classification rationale.
    pub rationale: String,
    /// Paired `A` vs `B` verdict.
    pub gate_8a_verdict: ParetoVerdict,
    /// Locked `floor` vs paired live `A` verdict.
    pub gate_ambient_verdict: ParetoVerdict,
    /// Locked `floor` vs candidate `B` verdict.
    pub gate_floor_verdict: ParetoVerdict,
}

/// Full Pareto evaluation output structure.
#[derive(Debug, Clone, PartialEq)]
pub struct ParetoReport {
    /// Machine-checked verdict.
    pub verdict: ParetoVerdict,
    /// Candidate measurement domain (`target_runtime` or `host_proxy`).
    pub domain: String,
    /// Human-readable one-line summary.
    pub summary: String,
    /// Detected environmental/workload confounds.
    pub confounds: Vec<String>,
    /// Required dimensions missing or empty in candidate.
    pub missing_dimensions: Vec<String>,
    /// Metrics present in only one side.
    pub unpaired_metrics: Vec<String>,
    /// All evaluated metrics.
    pub metrics: Vec<MetricEvaluation>,
}

fn ensure(condition: bool, err: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(err.to_string())
    }
}

fn round_decimals(value: f64, factor: f64) -> f64 {
    let rounded = (value * factor).round() / factor;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

fn is_hard_floor_dimension(dim: &str) -> bool {
    dim == "reliability_link" || dim == "correctness"
}

fn is_valid_domain(domain: &str) -> bool {
    domain == "target_runtime" || domain == "host_proxy"
}

fn require_finite_f64(val: Option<&JsonValue>, ctx: &str) -> Result<f64, String> {
    ensure(!ctx.is_empty(), "Empty numeric context")?;
    let raw = val.ok_or_else(|| format!("{ctx}: missing numeric value"))?;
    let out = raw
        .as_f64()
        .ok_or_else(|| format!("{ctx}: expected finite numeric value"))?;
    ensure(out.is_finite(), "Non-finite numeric value")?;
    Ok(out)
}

fn optional_finite_f64(
    cand: &JsonValue,
    base: &JsonValue,
    key: &str,
    ctx: &str,
) -> Result<f64, String> {
    ensure(!key.is_empty(), "Empty tolerance key")?;
    if let Some(v) = cand.field(key) {
        return require_finite_f64(Some(v), ctx);
    }
    if let Some(v) = base.field(key) {
        return require_finite_f64(Some(v), ctx);
    }
    Ok(0.0)
}

fn evaluate_metric(
    dim: &str,
    name: &str,
    base_spec: &JsonValue,
    cand_spec: &JsonValue,
) -> Result<MetricEvaluation, String> {
    ensure(!dim.is_empty() && !name.is_empty(), "Empty metric path")?;
    let dir_str = cand_spec
        .field_str("direction")
        .filter(|s| !s.is_empty())
        .or_else(|| base_spec.field_str("direction").filter(|s| !s.is_empty()))
        .unwrap_or("");
    let direction = MetricDirection::parse(dir_str)?;
    let bval = require_finite_f64(base_spec.field("value"), &format!("baseline.{dim}.{name}"))?;
    let cval = require_finite_f64(cand_spec.field("value"), &format!("candidate.{dim}.{name}"))?;
    let tol_pct = optional_finite_f64(
        cand_spec,
        base_spec,
        "tolerance_pct",
        &format!("{dim}.{name}.tolerance_pct"),
    )?;
    let tol_abs = optional_finite_f64(
        cand_spec,
        base_spec,
        "tolerance_abs",
        &format!("{dim}.{name}.tolerance_abs"),
    )?;
    let default_hard = direction == MetricDirection::ZeroOnly || is_hard_floor_dimension(dim);
    let hard_floor = cand_spec
        .field_bool("hard_floor")
        .or_else(|| base_spec.field_bool("hard_floor"))
        .unwrap_or(default_hard);

    let delta_abs = cval - bval;
    let delta_pct = if bval != 0.0 {
        delta_abs / bval.abs() * 100.0
    } else if cval == 0.0 {
        0.0
    } else {
        100.0_f64.copysign(cval)
    };
    let status = classify_metric_status(direction, bval, cval, delta_abs, tol_pct, tol_abs);

    Ok(MetricEvaluation {
        dimension: dim.to_string(),
        metric: name.to_string(),
        direction,
        baseline: bval,
        candidate: cval,
        delta_abs: round_decimals(delta_abs, 1_000_000.0),
        delta_pct: round_decimals(delta_pct, 1_000.0),
        tolerance_pct: tol_pct,
        tolerance_abs: tol_abs,
        hard_floor,
        status,
    })
}

fn classify_metric_status(
    direction: MetricDirection,
    bval: f64,
    cval: f64,
    delta_abs: f64,
    tol_pct: f64,
    tol_abs: f64,
) -> MetricStatus {
    match direction {
        MetricDirection::ZeroOnly => {
            if cval != 0.0 {
                MetricStatus::Regressed
            } else if bval != 0.0 {
                MetricStatus::Improved
            } else {
                MetricStatus::Parity
            }
        }
        MetricDirection::Exact => {
            if delta_abs.abs() > tol_abs {
                MetricStatus::Regressed
            } else {
                MetricStatus::Parity
            }
        }
        MetricDirection::HigherIsBetter => {
            let band = bval.abs() * (tol_pct / 100.0) + tol_abs;
            if cval < bval - band {
                MetricStatus::Regressed
            } else if cval > bval + band {
                MetricStatus::Improved
            } else {
                MetricStatus::Parity
            }
        }
        MetricDirection::LowerIsBetter => {
            let band = bval.abs() * (tol_pct / 100.0) + tol_abs;
            if cval > bval + band {
                MetricStatus::Regressed
            } else if cval < bval - band {
                MetricStatus::Improved
            } else {
                MetricStatus::Parity
            }
        }
    }
}

fn env_channel_matches(base_ch: &JsonValue, cand_ch: &JsonValue) -> bool {
    if let (Some(bf), Some(cf)) = (base_ch.as_f64(), cand_ch.as_f64()) {
        return (bf - cf).abs() < 1e-9;
    }
    base_ch == cand_ch
}

fn format_env_scalar(val: &JsonValue) -> String {
    match val {
        JsonValue::Int(i) => format!("{i}"),
        JsonValue::Float(f) => format!("{f}"),
        JsonValue::String(s) => s.clone(),
        JsonValue::Bool(b) => format!("{b}"),
        JsonValue::Null => "null".to_string(),
        JsonValue::Array(_) | JsonValue::Object(_) => "<complex>".to_string(),
    }
}

fn extract_env_map(doc: &JsonValue) -> Result<Option<&BTreeMap<String, JsonValue>>, String> {
    ensure(doc.as_object().is_some(), "Document must be a JSON object")?;
    match doc.field("environment") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Object(map)) => Ok(Some(map)),
        Some(_) => Err("environment field must be a JSON object".to_string()),
    }
}

fn check_rf_and_payload_confounds(
    b_env: &BTreeMap<String, JsonValue>,
    c_env: &BTreeMap<String, JsonValue>,
    opts: &ParetoOptions,
    confounds: &mut Vec<String>,
) -> Result<(), String> {
    ensure(opts.max_rssi_delta_db >= 0.0, "Negative max_rssi_delta_db")?;
    ensure(
        opts.max_payload_delta_pct >= 0.0,
        "Negative max_payload_delta_pct",
    )?;
    if let (Some(b_ch), Some(c_ch)) = (b_env.get("channel"), c_env.get("channel")) {
        if !env_channel_matches(b_ch, c_ch) {
            confounds.push(format!(
                "RF channel mismatch: baseline={} vs candidate={}",
                format_env_scalar(b_ch),
                format_env_scalar(c_ch)
            ));
        }
    }
    if let (Some(b_bssid), Some(c_bssid)) = (b_env.get("bssid"), c_env.get("bssid")) {
        let bs = format_env_scalar(b_bssid);
        let cs = format_env_scalar(c_bssid);
        if !bs.eq_ignore_ascii_case(&cs) {
            confounds.push(format!(
                "AP BSSID mismatch: baseline={bs} vs candidate={cs}"
            ));
        }
    }
    if let (Some(b_r), Some(c_r)) = (b_env.get("rssi_dbm"), c_env.get("rssi_dbm")) {
        let b_rssi = require_finite_f64(Some(b_r), "baseline.environment.rssi_dbm")?;
        let c_rssi = require_finite_f64(Some(c_r), "candidate.environment.rssi_dbm")?;
        let diff_db = (c_rssi - b_rssi).abs();
        if diff_db > opts.max_rssi_delta_db {
            confounds.push(format!(
                "RSSI drift {diff_db:.2} dB exceeds tolerance {:.2} dB \
                 (baseline={b_rssi:.1} dBm vs candidate={c_rssi:.1} dBm)",
                opts.max_rssi_delta_db
            ));
        }
    }
    if let (Some(b_p), Some(c_p)) = (b_env.get("payload_bytes"), c_env.get("payload_bytes")) {
        let b_pay = require_finite_f64(Some(b_p), "baseline.environment.payload_bytes")?;
        let c_pay = require_finite_f64(Some(c_p), "candidate.environment.payload_bytes")?;
        if b_pay > 0.0 {
            let diff_pct = (c_pay - b_pay).abs() / b_pay * 100.0;
            if diff_pct > opts.max_payload_delta_pct {
                confounds.push(format!(
                    "Payload size drift {diff_pct:.1}% exceeds tolerance {:.1}% \
                     (baseline={b_pay:.0} B vs candidate={c_pay:.0} B)",
                    opts.max_payload_delta_pct
                ));
            }
        }
    }
    Ok(())
}

fn check_confounds(
    baseline: &JsonValue,
    candidate: &JsonValue,
    opts: &ParetoOptions,
) -> Result<Vec<String>, String> {
    let mut confounds = Vec::new();
    let empty = BTreeMap::new();
    let b_env = match extract_env_map(baseline) {
        Ok(Some(m)) => m,
        Ok(None) => &empty,
        Err(msg) => return Ok(vec![msg]),
    };
    let c_env = match extract_env_map(candidate) {
        Ok(Some(m)) => m,
        Ok(None) => &empty,
        Err(msg) => return Ok(vec![msg]),
    };
    check_rf_and_payload_confounds(b_env, c_env, opts, &mut confounds)?;

    let stat_method = candidate
        .field_str("stat_method")
        .or_else(|| baseline.field_str("stat_method"))
        .unwrap_or("median")
        .to_ascii_lowercase();
    let mut max_load: Option<f64> = None;
    if let Some(bl) = b_env.get("host_loadavg") {
        if !matches!(bl, JsonValue::Null) {
            let v = require_finite_f64(Some(bl), "baseline.environment.host_loadavg")?;
            max_load = Some(max_load.map_or(v, |prev| prev.max(v)));
        }
    }
    if let Some(cl) = c_env.get("host_loadavg") {
        if !matches!(cl, JsonValue::Null) {
            let v = require_finite_f64(Some(cl), "candidate.environment.host_loadavg")?;
            max_load = Some(max_load.map_or(v, |prev| prev.max(v)));
        }
    }
    if let Some(load) = max_load {
        if stat_method == "min" && load > opts.max_loadavg_for_min {
            confounds.push(format!(
                "Cherry-picked stat_method='min' under heavy host loadavg={load:.2} \
                 (> {:.2})",
                opts.max_loadavg_for_min
            ));
        } else if load > opts.max_host_loadavg {
            confounds.push(format!(
                "Host CPU contention: host_loadavg={load:.2} exceeds tolerance {:.2} \
                 (stat_method='{stat_method}')",
                opts.max_host_loadavg
            ));
        }
    }
    if opts.require_paired_aba && candidate.field_bool("paired_aba") != Some(true) {
        confounds.push(
            "paired_aba is not true; interleaved A/B/A trial pairing is required".to_string(),
        );
    }
    ensure(opts.max_loadavg_for_min >= 0.0, "Negative loadavg limit")?;
    ensure(opts.max_host_loadavg >= 0.0, "Negative max_host_loadavg")?;
    Ok(confounds)
}

fn collect_all_dimensions(
    b_dims: &BTreeMap<String, JsonValue>,
    c_dims: &BTreeMap<String, JsonValue>,
) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();
    for dim in REQUIRED_DIMENSIONS {
        if seen.insert(dim.to_string()) {
            ordered.push(dim.to_string());
        }
    }
    for dim in b_dims.keys() {
        if seen.insert(dim.clone()) {
            ordered.push(dim.clone());
        }
    }
    for dim in c_dims.keys() {
        if seen.insert(dim.clone()) {
            ordered.push(dim.clone());
        }
    }
    ordered
}

fn evaluate_dimension_metrics(
    dim: &str,
    b_dims: &BTreeMap<String, JsonValue>,
    c_dims: &BTreeMap<String, JsonValue>,
    metrics: &mut Vec<MetricEvaluation>,
    unpaired: &mut Vec<String>,
) -> Result<(), String> {
    let empty = BTreeMap::new();
    let bm = match b_dims.get(dim) {
        None | Some(JsonValue::Null) => &empty,
        Some(JsonValue::Object(m)) => m,
        Some(_) => return Err(format!("baseline dimension '{dim}' must be an object")),
    };
    let cm = match c_dims.get(dim) {
        None | Some(JsonValue::Null) => &empty,
        Some(JsonValue::Object(m)) => m,
        Some(_) => return Err(format!("candidate dimension '{dim}' must be an object")),
    };
    let mut names = BTreeSet::new();
    for key in bm.keys() {
        let _ins = names.insert(key.as_str());
    }
    for key in cm.keys() {
        let _ins = names.insert(key.as_str());
    }
    ensure(names.len() <= MAX_METRICS, "Metric count exceeds bound")?;
    for mname in names {
        match (bm.get(mname), cm.get(mname)) {
            (Some(b_spec), Some(c_spec)) => {
                metrics.push(evaluate_metric(dim, mname, b_spec, c_spec)?);
            }
            _ => unpaired.push(format!("{dim}.{mname}")),
        }
    }
    ensure(!dim.is_empty(), "Dimension name must not be empty")?;
    Ok(())
}

fn verdict_summary(
    verdict: ParetoVerdict,
    improved: usize,
    regressed: usize,
    hard_reg: usize,
    confounds: usize,
    missing: &[String],
    unpaired: &[String],
) -> String {
    match verdict {
        ParetoVerdict::RegressionBlocked => format!(
            "Blocked: {regressed} metric(s) regressed ({hard_reg} hard-floor regression(s))."
        ),
        ParetoVerdict::HostProxyCandidateOnly => {
            "Host-side proxy candidate only; target-runtime/silicon impact is unverified. \
             Do NOT assert 'zero regressions' or 'zero degradations'."
                .to_string()
        }
        ParetoVerdict::ConfoundedInconclusive => format!(
            "Inconclusive: {confounds} environmental/workload confound(s) prevent a \
             'zero degradations' or 'parity' claim."
        ),
        ParetoVerdict::IncompleteDimensions => format!(
            "Incomplete Pareto coverage: missing dimensions={missing:?}, \
             unpaired metrics={unpaired:?}."
        ),
        ParetoVerdict::MixedTradeoff => format!(
            "Mixed trade-off: {improved} metric(s) improved while {regressed} metric(s) \
             regressed; do NOT assert 'zero degradations'."
        ),
        ParetoVerdict::ParetoBetterVerified => format!(
            "Strictly better on target_runtime: {improved} metric(s) improved with 0 \
             regressions across all 5 Pareto dimensions and 0 confounds."
        ),
        ParetoVerdict::NoMeaningfulGain => {
            "Target-runtime parity: 0 regressions and 0 improvements above noise tolerances."
                .to_string()
        }
    }
}

fn decide_verdict(
    cand_domain: &str,
    metrics: &[MetricEvaluation],
    confounds: &[String],
    missing_dimensions: &[String],
    unpaired_metrics: &[String],
) -> (ParetoVerdict, String) {
    let improved = metrics
        .iter()
        .filter(|m| m.status == MetricStatus::Improved)
        .count();
    let regressed = metrics
        .iter()
        .filter(|m| m.status == MetricStatus::Regressed)
        .count();
    let hard_reg = metrics
        .iter()
        .filter(|m| m.status == MetricStatus::Regressed && m.hard_floor)
        .count();

    let verdict = if hard_reg > 0 || (regressed > 0 && improved == 0) {
        ParetoVerdict::RegressionBlocked
    } else if cand_domain != "target_runtime" {
        ParetoVerdict::HostProxyCandidateOnly
    } else if !confounds.is_empty() {
        ParetoVerdict::ConfoundedInconclusive
    } else if !missing_dimensions.is_empty() || !unpaired_metrics.is_empty() {
        ParetoVerdict::IncompleteDimensions
    } else if regressed > 0 && improved > 0 {
        ParetoVerdict::MixedTradeoff
    } else if improved > 0 {
        ParetoVerdict::ParetoBetterVerified
    } else {
        ParetoVerdict::NoMeaningfulGain
    };
    let summary = verdict_summary(
        verdict,
        improved,
        regressed,
        hard_reg,
        confounds.len(),
        missing_dimensions,
        unpaired_metrics,
    );
    (verdict, summary)
}

fn find_missing_dimensions(c_dims: &BTreeMap<String, JsonValue>) -> Vec<String> {
    let mut missing = Vec::new();
    for dim in REQUIRED_DIMENSIONS {
        let non_empty = c_dims
            .get(dim)
            .and_then(JsonValue::as_object)
            .is_some_and(|m| !m.is_empty());
        if !non_empty {
            missing.push(dim.to_string());
        }
    }
    missing
}

/// Evaluates baseline vs. candidate JSON snapshots across all 5 Pareto pillars.
///
/// # Errors
/// Returns an error if required JSON fields are malformed or non-finite.
pub fn evaluate_pareto(
    baseline: &JsonValue,
    candidate: &JsonValue,
    opts: &ParetoOptions,
) -> Result<ParetoReport, String> {
    let cand_domain = candidate.field_str("domain").unwrap_or("");
    let base_domain = baseline.field_str("domain").unwrap_or(cand_domain);
    ensure(
        is_valid_domain(cand_domain),
        "candidate.domain must be 'target_runtime' or 'host_proxy'",
    )?;
    ensure(
        is_valid_domain(base_domain),
        "baseline.domain must be 'target_runtime' or 'host_proxy'",
    )?;
    let b_dims = baseline
        .field("dimensions")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| "baseline.dimensions must be a JSON object".to_string())?;
    let c_dims = candidate
        .field("dimensions")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| "candidate.dimensions must be a JSON object".to_string())?;

    let missing_dimensions = find_missing_dimensions(c_dims);
    let mut metrics = Vec::new();
    let mut unpaired_metrics = Vec::new();
    for dim in collect_all_dimensions(b_dims, c_dims) {
        evaluate_dimension_metrics(&dim, b_dims, c_dims, &mut metrics, &mut unpaired_metrics)?;
    }
    let mut confounds = check_confounds(baseline, candidate, opts)?;
    if base_domain != cand_domain {
        confounds.push(format!(
            "Domain mismatch: baseline={base_domain} vs candidate={cand_domain}"
        ));
    }
    let (verdict, summary) = decide_verdict(
        cand_domain,
        &metrics,
        &confounds,
        &missing_dimensions,
        &unpaired_metrics,
    );
    Ok(ParetoReport {
        verdict,
        domain: cand_domain.to_string(),
        summary,
        confounds,
        missing_dimensions,
        unpaired_metrics,
        metrics,
    })
}

fn is_regression_verdict(v: ParetoVerdict) -> bool {
    matches!(
        v,
        ParetoVerdict::RegressionBlocked | ParetoVerdict::MixedTradeoff
    )
}

fn is_ambient_drift_verdict(v: ParetoVerdict) -> bool {
    matches!(
        v,
        ParetoVerdict::ConfoundedInconclusive
            | ParetoVerdict::RegressionBlocked
            | ParetoVerdict::MixedTradeoff
    )
}

/// Classifies paired `A` vs `B`, locked `floor` vs live `A`, and locked `floor`
/// vs `B` into a 3-way ambient-drift vs firmware-regression verdict.
#[must_use]
pub fn classify_three_way_verdict(
    gate_8a: &ParetoReport,
    gate_ambient: &ParetoReport,
    gate_floor: &ParetoReport,
) -> ThreeWayVerdict {
    let v_8a = gate_8a.verdict;
    let v_amb = gate_ambient.verdict;
    let v_floor = gate_floor.verdict;

    let (classification, exit_code, rationale) = if is_regression_verdict(v_8a) {
        (
            "FIRMWARE_REGRESSION".to_string(),
            v_8a.exit_code(),
            format!(
                "Candidate regressed vs paired live baseline A (gate_8a={}, gate_ambient={}, gate_floor={}).",
                v_8a.as_str(),
                v_amb.as_str(),
                v_floor.as_str()
            ),
        )
    } else if !v_8a.zero_degradation_allowed() {
        (
            v_8a.as_str().to_string(),
            v_8a.exit_code(),
            format!(
                "Paired A vs B comparison did not clear gate_8a ({}; gate_ambient={}, gate_floor={}).",
                v_8a.as_str(),
                v_amb.as_str(),
                v_floor.as_str()
            ),
        )
    } else if is_ambient_drift_verdict(v_amb) {
        (
            "AMBIENT_FLOOR_DRIFT_ONLY".to_string(),
            ParetoVerdict::ConfoundedInconclusive.exit_code(),
            format!(
                "Candidate did not regress vs paired live baseline A (gate_8a={}), but live baseline A drifted vs locked floor (gate_ambient={}, gate_floor={}); do NOT ratchet floor and do NOT blame candidate firmware.",
                v_8a.as_str(),
                v_amb.as_str(),
                v_floor.as_str()
            ),
        )
    } else if v_floor.zero_degradation_allowed() {
        (
            "PARETO_BETTER_VERIFIED".to_string(),
            0,
            format!(
                "Both paired A vs B (gate_8a={}) and locked floor vs B (gate_floor={}) passed with clean ambient baseline (gate_ambient={}).",
                v_8a.as_str(),
                v_floor.as_str(),
                v_amb.as_str()
            ),
        )
    } else if v_floor == ParetoVerdict::ConfoundedInconclusive {
        (
            "AMBIENT_FLOOR_DRIFT_ONLY".to_string(),
            ParetoVerdict::ConfoundedInconclusive.exit_code(),
            format!(
                "Candidate matched paired live baseline A (gate_8a={}), but floor comparison is confounded (gate_floor={}).",
                v_8a.as_str(),
                v_floor.as_str()
            ),
        )
    } else if is_regression_verdict(v_floor) {
        (
            "FIRMWARE_REGRESSION".to_string(),
            v_floor.exit_code(),
            format!(
                "Ambient live baseline matched floor (gate_ambient={}), but candidate regressed vs locked floor (gate_floor={}).",
                v_amb.as_str(),
                v_floor.as_str()
            ),
        )
    } else {
        (
            v_floor.as_str().to_string(),
            v_floor.exit_code(),
            format!(
                "Locked floor comparison returned {} (gate_8a={}, gate_ambient={}).",
                v_floor.as_str(),
                v_8a.as_str(),
                v_amb.as_str()
            ),
        )
    };

    ThreeWayVerdict {
        classification,
        exit_code,
        rationale,
        gate_8a_verdict: v_8a,
        gate_ambient_verdict: v_amb,
        gate_floor_verdict: v_floor,
    }
}

/// Serializes a [`ThreeWayVerdict`] into a JSON object matching
/// `verify_pareto_claim.py`.
#[must_use]
pub fn three_way_to_json(tw: &ThreeWayVerdict) -> JsonValue {
    let mut obj = BTreeMap::new();
    let _c1 = obj.insert(
        "classification".to_string(),
        JsonValue::String(tw.classification.clone()),
    );
    let _c2 = obj.insert(
        "exit_code".to_string(),
        JsonValue::Int(i64::from(tw.exit_code)),
    );
    let _c3 = obj.insert(
        "rationale".to_string(),
        JsonValue::String(tw.rationale.clone()),
    );
    let _c4 = obj.insert(
        "gate_8a_verdict".to_string(),
        JsonValue::String(tw.gate_8a_verdict.as_str().to_string()),
    );
    let _c5 = obj.insert(
        "gate_ambient_verdict".to_string(),
        JsonValue::String(tw.gate_ambient_verdict.as_str().to_string()),
    );
    let _c6 = obj.insert(
        "gate_floor_verdict".to_string(),
        JsonValue::String(tw.gate_floor_verdict.as_str().to_string()),
    );
    JsonValue::Object(obj)
}

/// Attaches 3-way ambient-vs-firmware fields onto an existing Pareto JSON object.
///
/// # Errors
/// Returns an error if `report_json` is not a JSON object.
pub fn attach_three_way_to_json(
    report_json: &mut JsonValue,
    tw: &ThreeWayVerdict,
) -> Result<(), String> {
    let map = report_json
        .as_object_mut()
        .ok_or_else(|| "Pareto report JSON must be an object".to_string())?;
    let _f1 = map.insert(
        "ambient_drift_vs_firmware_regression".to_string(),
        JsonValue::String(tw.classification.clone()),
    );
    let _f2 = map.insert("three_way".to_string(), three_way_to_json(tw));
    let _f3 = map.insert(
        "exit_code".to_string(),
        JsonValue::Int(i64::from(tw.exit_code)),
    );
    let _f4 = map.insert(
        "zero_degradation_allowed".to_string(),
        JsonValue::Bool(tw.exit_code == 0),
    );
    let _f5 = map.insert(
        "strictly_better".to_string(),
        JsonValue::Bool(tw.classification == "PARETO_BETTER_VERIFIED"),
    );
    Ok(())
}

fn metric_eval_to_json(m: &MetricEvaluation) -> JsonValue {
    let mut obj = BTreeMap::new();
    let _f1 = obj.insert(
        "dimension".to_string(),
        JsonValue::String(m.dimension.clone()),
    );
    let _f2 = obj.insert("metric".to_string(), JsonValue::String(m.metric.clone()));
    let _f3 = obj.insert(
        "direction".to_string(),
        JsonValue::String(m.direction.as_str().to_string()),
    );
    let _f4 = obj.insert("baseline".to_string(), JsonValue::Float(m.baseline));
    let _f5 = obj.insert("candidate".to_string(), JsonValue::Float(m.candidate));
    let _f6 = obj.insert("delta_abs".to_string(), JsonValue::Float(m.delta_abs));
    let _f7 = obj.insert("delta_pct".to_string(), JsonValue::Float(m.delta_pct));
    let _f8 = obj.insert(
        "tolerance_pct".to_string(),
        JsonValue::Float(m.tolerance_pct),
    );
    let _f9 = obj.insert(
        "tolerance_abs".to_string(),
        JsonValue::Float(m.tolerance_abs),
    );
    let _f10 = obj.insert("hard_floor".to_string(), JsonValue::Bool(m.hard_floor));
    let _f11 = obj.insert(
        "status".to_string(),
        JsonValue::String(m.status.as_str().to_string()),
    );
    JsonValue::Object(obj)
}

fn usize_to_json_int(value: usize) -> Result<JsonValue, String> {
    let i = i64::try_from(value).map_err(|_| "Count exceeds i64".to_string())?;
    ensure(i >= 0, "Negative count")?;
    Ok(JsonValue::Int(i))
}

fn build_counts_json(
    report: &ParetoReport,
    improved: usize,
    regressed: usize,
    hard_reg: usize,
) -> Result<JsonValue, String> {
    let parity = report.metrics.len().saturating_sub(improved + regressed);
    let mut counts = BTreeMap::new();
    let entries: [(&str, usize); 8] = [
        ("total", report.metrics.len()),
        ("improved", improved),
        ("parity", parity),
        ("regressed", regressed),
        ("hard_regressions", hard_reg),
        ("confounds", report.confounds.len()),
        ("missing_dimensions", report.missing_dimensions.len()),
        ("unpaired_metrics", report.unpaired_metrics.len()),
    ];
    for (k, v) in entries {
        let _ins = counts.insert(k.to_string(), usize_to_json_int(v)?);
    }
    ensure(counts.len() == 8, "Unexpected counts map size")?;
    Ok(JsonValue::Object(counts))
}

/// Converts a [`ParetoReport`] into JSON matching `verify_pareto_claim.py`.
///
/// # Errors
/// Returns an error if counts overflow `i64`.
pub fn report_to_json(report: &ParetoReport) -> Result<JsonValue, String> {
    let mut improved = Vec::new();
    let mut regressed = Vec::new();
    let mut all_metrics = Vec::with_capacity(report.metrics.len());
    let mut hard_reg = 0usize;
    for m in &report.metrics {
        let jv = metric_eval_to_json(m);
        if m.status == MetricStatus::Improved {
            improved.push(jv.clone());
        } else if m.status == MetricStatus::Regressed {
            if m.hard_floor {
                hard_reg += 1;
            }
            regressed.push(jv.clone());
        }
        all_metrics.push(jv);
    }
    let counts = build_counts_json(report, improved.len(), regressed.len(), hard_reg)?;
    let mut root = BTreeMap::new();
    let _r1 = root.insert(
        "verdict".to_string(),
        JsonValue::String(report.verdict.as_str().to_string()),
    );
    let _r2 = root.insert(
        "exit_code".to_string(),
        JsonValue::Int(i64::from(report.verdict.exit_code())),
    );
    let _r3 = root.insert(
        "zero_degradation_allowed".to_string(),
        JsonValue::Bool(report.verdict.zero_degradation_allowed()),
    );
    let _r4 = root.insert(
        "strictly_better".to_string(),
        JsonValue::Bool(report.verdict == ParetoVerdict::ParetoBetterVerified),
    );
    let _r5 = root.insert(
        "domain".to_string(),
        JsonValue::String(report.domain.clone()),
    );
    let _r6 = root.insert(
        "summary".to_string(),
        JsonValue::String(report.summary.clone()),
    );
    let _r7 = root.insert("counts".to_string(), counts);
    let _r8 = root.insert("confounds".to_string(), str_list_to_json(&report.confounds));
    let _r9 = root.insert(
        "missing_dimensions".to_string(),
        str_list_to_json(&report.missing_dimensions),
    );
    let _r10 = root.insert(
        "unpaired_metrics".to_string(),
        str_list_to_json(&report.unpaired_metrics),
    );
    let _r11 = root.insert("regressions".to_string(), JsonValue::Array(regressed));
    let _r12 = root.insert("improvements".to_string(), JsonValue::Array(improved));
    let _r13 = root.insert("metrics".to_string(), JsonValue::Array(all_metrics));
    ensure(!root.is_empty(), "Empty Pareto JSON object")?;
    Ok(JsonValue::Object(root))
}

fn str_list_to_json(items: &[String]) -> JsonValue {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(JsonValue::String(item.clone()));
    }
    JsonValue::Array(out)
}

fn append_markdown_details(
    out: &mut String,
    report: &ParetoReport,
    regressed: &[&MetricEvaluation],
) -> Result<(), String> {
    ensure(!out.is_empty(), "Markdown header must be written first")?;
    if !report.confounds.is_empty() {
        writeln!(out, "- **Confounds**:").map_err(|e| format!("Markdown format error: {e}"))?;
        for item in &report.confounds {
            writeln!(out, "  - {item}").map_err(|e| format!("Markdown format error: {e}"))?;
        }
    }
    if !report.missing_dimensions.is_empty() {
        writeln!(
            out,
            "- **Unverified Dimensions**: `{}`",
            report.missing_dimensions.join(", ")
        )
        .map_err(|e| format!("Markdown format error: {e}"))?;
    }
    if !regressed.is_empty() {
        writeln!(out, "- **Regressions / Trade-offs**:")
            .map_err(|e| format!("Markdown format error: {e}"))?;
        for r in regressed {
            writeln!(
                out,
                "  - `{}.{}`: `{}` -> `{}` (`{:+.2}%`, `hard_floor={}`)",
                r.dimension, r.metric, r.baseline, r.candidate, r.delta_pct, r.hard_floor
            )
            .map_err(|e| format!("Markdown format error: {e}"))?;
        }
    }
    ensure(!out.is_empty(), "Rendered details empty")?;
    Ok(())
}

/// Renders the standardized `## Pareto Verdict & Trade-offs / Confounds` block.
///
/// # Errors
/// Returns an error if formatting fails.
pub fn render_markdown(report: &ParetoReport) -> Result<String, String> {
    ensure(!report.domain.is_empty(), "Empty Pareto report domain")?;
    let improved = report
        .metrics
        .iter()
        .filter(|m| m.status == MetricStatus::Improved)
        .count();
    let regressed: Vec<&MetricEvaluation> = report
        .metrics
        .iter()
        .filter(|m| m.status == MetricStatus::Regressed)
        .collect();
    let parity = report
        .metrics
        .len()
        .saturating_sub(improved + regressed.len());

    let mut out = String::new();
    writeln!(out, "## Pareto Verdict & Trade-offs / Confounds\n")
        .map_err(|e| format!("Markdown format error: {e}"))?;
    writeln!(
        out,
        "- **Verdict**: `{}` (`domain`: `{}`, `zero_degradation_allowed`: `{}`)",
        report.verdict.as_str(),
        report.domain,
        report.verdict.zero_degradation_allowed()
    )
    .map_err(|e| format!("Markdown format error: {e}"))?;
    writeln!(out, "- **Summary**: {}", report.summary)
        .map_err(|e| format!("Markdown format error: {e}"))?;
    writeln!(
        out,
        "- **Counts**: `{improved}` improved, `{parity}` parity, `{}` regressed, `{}` confounds",
        regressed.len(),
        report.confounds.len()
    )
    .map_err(|e| format!("Markdown format error: {e}"))?;
    append_markdown_details(&mut out, report, &regressed)?;
    Ok(out)
}

#[derive(Debug, Default)]
struct ParetoCli {
    baseline: Option<PathBuf>,
    candidate: Option<PathBuf>,
    paired_baseline_live: Option<PathBuf>,
    opts: ParetoOptions,
    assert_no_degradation: bool,
    markdown: bool,
    out_path: Option<PathBuf>,
    show_help: bool,
}

fn next_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    ensure(!flag.is_empty(), "Empty CLI flag")?;
    let val = args
        .get(idx)
        .ok_or_else(|| format!("Missing value for {flag}"))?;
    ensure(!val.is_empty(), "Empty CLI value")?;
    Ok(val.as_str())
}

fn parse_cli(args: &[String]) -> Result<ParetoCli, String> {
    ensure(args.len() <= MAX_CLI_ARGS, "Too many CLI arguments")?;
    let mut cli = ParetoCli::default();
    let mut idx = 0usize;
    for _ in 0..MAX_CLI_ARGS {
        if idx >= args.len() {
            break;
        }
        let arg = args
            .get(idx)
            .ok_or_else(|| "CLI arg index OOB".to_string())?;
        match arg.as_str() {
            "-h" | "--help" => cli.show_help = true,
            "--require-paired-aba" => cli.opts.require_paired_aba = true,
            "--assert-no-degradation" => cli.assert_no_degradation = true,
            "--markdown" => cli.markdown = true,
            "--baseline" => {
                idx += 1;
                cli.baseline = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            "--candidate" => {
                idx += 1;
                cli.candidate = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            "--out" => {
                idx += 1;
                cli.out_path = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            "--max-rssi-delta-db" => {
                idx += 1;
                cli.opts.max_rssi_delta_db = parse_finite_flag(next_arg(args, idx, arg)?, arg)?;
            }
            "--max-payload-delta-pct" => {
                idx += 1;
                cli.opts.max_payload_delta_pct = parse_finite_flag(next_arg(args, idx, arg)?, arg)?;
            }
            "--max-loadavg-for-min" => {
                idx += 1;
                cli.opts.max_loadavg_for_min = parse_finite_flag(next_arg(args, idx, arg)?, arg)?;
            }
            "--max-host-loadavg" => {
                idx += 1;
                cli.opts.max_host_loadavg = parse_finite_flag(next_arg(args, idx, arg)?, arg)?;
            }
            "--paired-baseline-live" => {
                idx += 1;
                cli.paired_baseline_live = Some(PathBuf::from(next_arg(args, idx, arg)?));
            }
            other => return Err(format!("Unknown pareto-check option '{other}'")),
        }
        idx += 1;
    }
    ensure(idx == args.len(), "CLI parser did not consume all args")?;
    Ok(cli)
}

fn parse_finite_flag(raw: &str, flag: &str) -> Result<f64, String> {
    let parsed: f64 = raw
        .parse()
        .map_err(|_| format!("Invalid float '{raw}' for {flag}"))?;
    ensure(parsed.is_finite(), "Flag value must be finite")?;
    ensure(parsed >= 0.0, "Flag tolerance must be non-negative")?;
    Ok(parsed)
}

fn load_json_file(path: &Path) -> Result<JsonValue, String> {
    ensure(path.is_file(), "Benchmark JSON file does not exist")?;
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    let parsed = parse_json(&raw)?;
    ensure(
        parsed.as_object().is_some(),
        "Expected top-level JSON object",
    )?;
    Ok(parsed)
}

fn print_help() {
    println!(
        "Usage: cargo xtask pareto-check --baseline <JSON> --candidate <JSON> [OPTIONS]\n\n\
         Evaluate 5-dimension Pareto dominance and A/B/A confound parity.\n\n\
         Options:\n\
           --baseline <PATH>               Baseline benchmark JSON snapshot (required)\n\
           --candidate <PATH>              Candidate benchmark JSON snapshot (required)\n\
           --max-rssi-delta-db <FLOAT>     Max RSSI drift in dB (default: 2.0)\n\
           --max-payload-delta-pct <FLOAT> Max payload drift in % (default: 15.0)\n\
           --max-loadavg-for-min <FLOAT>   Max loadavg for stat_method=min (default: 2.0)\n\
           --max-host-loadavg <FLOAT>      Max host loadavg for all stat_methods (default: 4.0)\n\
           --paired-baseline-live <PATH>   Optional paired live A JSON for 3-way classification\n\
           --require-paired-aba            Require candidate.paired_aba == true\n\
           --assert-no-degradation         Exit non-zero unless zero_degradation_allowed\n\
           --markdown                      Print Markdown verdict block instead of JSON\n\
           --out <PATH>                    Optional JSON report output path\n\
           -h, --help                      Print help"
    );
}

/// Runs `cargo xtask pareto-check` and returns the exact Pareto exit code.
///
/// # Errors
/// Returns an error if arguments or input JSON files are invalid.
pub fn run_with_exit_code(args: &[String]) -> Result<i32, String> {
    let cli = parse_cli(args)?;
    if cli.show_help {
        print_help();
        return Ok(0);
    }
    let base_path = cli
        .baseline
        .as_deref()
        .ok_or_else(|| "Missing required --baseline <PATH>".to_string())?;
    let cand_path = cli
        .candidate
        .as_deref()
        .ok_or_else(|| "Missing required --candidate <PATH>".to_string())?;

    let baseline = load_json_file(base_path)?;
    let candidate = load_json_file(cand_path)?;
    let report = evaluate_pareto(&baseline, &candidate, &cli.opts)?;
    let mut report_json = report_to_json(&report)?;
    let mut three_way: Option<ThreeWayVerdict> = None;
    if let Some(paired_path) = cli.paired_baseline_live.as_deref() {
        let paired_live = load_json_file(paired_path)?;
        let gate_8a = evaluate_pareto(&paired_live, &candidate, &cli.opts)?;
        let gate_ambient = evaluate_pareto(&baseline, &paired_live, &cli.opts)?;
        let tw = classify_three_way_verdict(&gate_8a, &gate_ambient, &report);
        attach_three_way_to_json(&mut report_json, &tw)?;
        three_way = Some(tw);
    }
    let pretty_json = to_json_pretty(&report_json)?;

    if let Some(out_path) = cli.out_path.as_deref() {
        fs::write(out_path, &pretty_json)
            .map_err(|e| format!("Failed to write '{}': {e}", out_path.display()))?;
    }
    if cli.markdown {
        let mut md = render_markdown(&report)?;
        if let Some(tw) = &three_way {
            writeln!(
                md,
                "- **Ambient vs Firmware Classification**: `{}` (gate_8a=`{}`, gate_ambient=`{}`, gate_floor=`{}`) — {}",
                tw.classification,
                tw.gate_8a_verdict.as_str(),
                tw.gate_ambient_verdict.as_str(),
                tw.gate_floor_verdict.as_str(),
                tw.rationale
            )
            .map_err(|e| format!("Markdown format error: {e}"))?;
        }
        print!("{md}");
    } else {
        print!("{pretty_json}");
    }
    let code = three_way
        .as_ref()
        .map_or_else(|| report.verdict.exit_code(), |tw| tw.exit_code);
    let zero_deg_ok = three_way.as_ref().map_or_else(
        || report.verdict.zero_degradation_allowed(),
        |tw| tw.exit_code == 0,
    );
    ensure((0..=6).contains(&code), "Invalid Pareto exit code")?;
    if cli.assert_no_degradation {
        return Ok(if zero_deg_ok {
            0
        } else if code != 0 {
            code
        } else {
            1
        });
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_real_silicon_floor() -> JsonValue {
        let path = crate::ota_deploy::repo_root()
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_silicon.json");
        load_json_file(&path).expect("load real silicon floor json")
    }

    fn load_real_host_floor() -> JsonValue {
        let path = crate::ota_deploy::repo_root()
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_host_glb046.json");
        load_json_file(&path).expect("load real host floor json")
    }

    fn set_dim_value(doc: &mut JsonValue, dim: &str, metric: &str, value: f64) {
        let m = doc
            .as_object_mut()
            .expect("root obj")
            .get_mut("dimensions")
            .and_then(JsonValue::as_object_mut)
            .expect("dimensions")
            .get_mut(dim)
            .and_then(JsonValue::as_object_mut)
            .expect("dim")
            .get_mut(metric)
            .and_then(JsonValue::as_object_mut)
            .expect("metric");
        let _old = m.insert("value".to_string(), JsonValue::Float(value));
    }

    fn set_env_field(doc: &mut JsonValue, key: &str, val: JsonValue) {
        let env = doc
            .as_object_mut()
            .expect("root obj")
            .get_mut("environment")
            .and_then(JsonValue::as_object_mut)
            .expect("env");
        let _old = env.insert(key.to_string(), val);
    }

    #[test]
    fn silicon_floor_self_comparison_is_parity_and_improvement_is_pareto_better() {
        let base = load_real_silicon_floor();
        let opts = ParetoOptions {
            require_paired_aba: true,
            ..ParetoOptions::default()
        };

        let parity = evaluate_pareto(&base, &base, &opts).expect("parity eval");
        assert_eq!(parity.verdict, ParetoVerdict::NoMeaningfulGain);
        assert_eq!(parity.verdict.exit_code(), 0);
        assert!(parity.verdict.zero_degradation_allowed());

        let mut cand = base.clone();
        set_dim_value(&mut cand, "throughput", "phase1_solo_goodput_mbps", 3.65);
        set_dim_value(
            &mut cand,
            "latency_distribution",
            "phase5_status_p50_ms",
            31.0,
        );
        let better = evaluate_pareto(&base, &cand, &opts).expect("better eval");
        assert_eq!(better.verdict, ParetoVerdict::ParetoBetterVerified);
        assert_eq!(better.verdict.exit_code(), 0);
        assert!(better.verdict.zero_degradation_allowed());

        let md = render_markdown(&better).expect("render md");
        assert!(md.contains("PARETO_BETTER_VERIFIED"));
        assert!(md.contains("`2` improved"));
    }

    #[test]
    fn mixed_tradeoff_and_regression_blocked_verdicts() {
        let base = load_real_silicon_floor();
        let opts = ParetoOptions {
            require_paired_aba: true,
            ..ParetoOptions::default()
        };

        // Soft gain paired with soft regression yields MIXED_TRADEOFF (6).
        let mut mixed_cand = base.clone();
        set_dim_value(
            &mut mixed_cand,
            "throughput",
            "phase1_solo_goodput_mbps",
            3.70,
        );
        set_dim_value(
            &mut mixed_cand,
            "latency_distribution",
            "phase5_status_p50_ms",
            45.0,
        );
        let mixed = evaluate_pareto(&base, &mixed_cand, &opts).expect("mixed");
        assert_eq!(mixed.verdict, ParetoVerdict::MixedTradeoff);
        assert_eq!(mixed.verdict.exit_code(), 6);
        assert!(!mixed.verdict.zero_degradation_allowed());

        // Hard-floor regression blocks even with throughput gain -> exit 2.
        let mut hard_cand = mixed_cand.clone();
        set_dim_value(&mut hard_cand, "correctness", "reboots_during_suite", 1.0);
        let blocked = evaluate_pareto(&base, &hard_cand, &opts).expect("blocked");
        assert_eq!(blocked.verdict, ParetoVerdict::RegressionBlocked);
        assert_eq!(blocked.verdict.exit_code(), 2);

        // Regression without any improvement -> REGRESSION_BLOCKED (2)
        let mut pure_reg = base.clone();
        set_dim_value(
            &mut pure_reg,
            "throughput",
            "phase1_solo_goodput_mbps",
            3.10,
        );
        let blocked2 = evaluate_pareto(&base, &pure_reg, &opts).expect("blocked2");
        assert_eq!(blocked2.verdict, ParetoVerdict::RegressionBlocked);
        assert_eq!(blocked2.verdict.exit_code(), 2);
    }

    #[test]
    fn host_proxy_verdict_matches_exit_3() {
        let host_floor = load_real_host_floor();
        let mut cand = host_floor.clone();
        set_dim_value(
            &mut cand,
            "latency_distribution",
            "aes128_encrypt_block_ns",
            180.0,
        );
        let res = evaluate_pareto(&host_floor, &cand, &ParetoOptions::default()).expect("host");
        assert_eq!(res.verdict, ParetoVerdict::HostProxyCandidateOnly);
        assert_eq!(res.verdict.exit_code(), 3);
        assert!(!res.verdict.zero_degradation_allowed());
    }

    #[test]
    fn confounds_detect_rssi_payload_bssid_channel_paired_aba_and_min_loadavg() {
        let base = load_real_silicon_floor();
        let opts = ParetoOptions {
            require_paired_aba: true,
            ..ParetoOptions::default()
        };

        // 1. RSSI drift > 2 dB (-61.0 -> -63.5)
        let mut rssi_bad = base.clone();
        set_env_field(&mut rssi_bad, "rssi_dbm", JsonValue::Float(-63.5));
        let r1 = evaluate_pareto(&base, &rssi_bad, &opts).expect("rssi");
        assert_eq!(r1.verdict, ParetoVerdict::ConfoundedInconclusive);
        assert_eq!(r1.verdict.exit_code(), 4);
        assert!(r1.confounds[0].contains("RSSI drift"));

        // Exact 2.0 dB boundary passes
        let mut rssi_ok = base.clone();
        set_env_field(&mut rssi_ok, "rssi_dbm", JsonValue::Float(-63.0));
        let r1_ok = evaluate_pareto(&base, &rssi_ok, &opts).expect("rssi ok");
        assert_eq!(r1_ok.verdict, ParetoVerdict::NoMeaningfulGain);

        // 2. Payload size drift > 15% (27822.4 -> 33000.0 = 18.6%)
        let mut pay_bad = base.clone();
        set_env_field(&mut pay_bad, "payload_bytes", JsonValue::Float(33000.0));
        let r2 = evaluate_pareto(&base, &pay_bad, &opts).expect("payload");
        assert_eq!(r2.verdict, ParetoVerdict::ConfoundedInconclusive);
        assert!(r2.confounds[0].contains("Payload size drift"));

        // 3. BSSID mismatch
        let mut bssid_bad = base.clone();
        set_env_field(
            &mut bssid_bad,
            "bssid",
            JsonValue::String("aa:bb:cc:dd:ee:ff".to_string()),
        );
        let r3 = evaluate_pareto(&base, &bssid_bad, &opts).expect("bssid");
        assert_eq!(r3.verdict, ParetoVerdict::ConfoundedInconclusive);
        assert!(r3.confounds[0].contains("BSSID mismatch"));

        // 4. Channel mismatch
        let mut ch_bad = base.clone();
        set_env_field(&mut ch_bad, "channel", JsonValue::Int(11));
        let r4 = evaluate_pareto(&base, &ch_bad, &opts).expect("ch");
        assert_eq!(r4.verdict, ParetoVerdict::ConfoundedInconclusive);
        assert!(r4.confounds[0].contains("RF channel mismatch"));

        // 5. paired_aba = false when required
        let mut unpaired_aba = base.clone();
        let _old = unpaired_aba
            .as_object_mut()
            .expect("obj")
            .insert("paired_aba".to_string(), JsonValue::Bool(false));
        let r5 = evaluate_pareto(&base, &unpaired_aba, &opts).expect("aba");
        assert_eq!(r5.verdict, ParetoVerdict::ConfoundedInconclusive);
        assert!(r5.confounds[0].contains("paired_aba"));

        // 6. stat_method=min under heavy loadavg
        let mut min_load = base.clone();
        let _old2 = min_load.as_object_mut().expect("obj").insert(
            "stat_method".to_string(),
            JsonValue::String("min".to_string()),
        );
        set_env_field(&mut min_load, "host_loadavg", JsonValue::Float(3.25));
        let r6 = evaluate_pareto(&base, &min_load, &opts).expect("min load");
        assert_eq!(r6.verdict, ParetoVerdict::ConfoundedInconclusive);
        assert!(r6.confounds[0].contains("Cherry-picked"));
    }

    #[test]
    fn incomplete_dimensions_returns_exit_5() {
        let base = load_real_silicon_floor();
        let mut cand = base.clone();
        let _removed = cand
            .as_object_mut()
            .expect("obj")
            .get_mut("dimensions")
            .and_then(JsonValue::as_object_mut)
            .expect("dims")
            .remove("footprint_layout");
        let res = evaluate_pareto(&base, &cand, &ParetoOptions::default()).expect("incomplete");
        assert_eq!(res.verdict, ParetoVerdict::IncompleteDimensions);
        assert_eq!(res.verdict.exit_code(), 5);
        assert!(res
            .missing_dimensions
            .contains(&"footprint_layout".to_string()));
    }

    #[test]
    fn median_stat_method_gates_high_host_loadavg_and_allows_low() {
        let base = load_real_silicon_floor();
        let opts = ParetoOptions {
            require_paired_aba: true,
            ..ParetoOptions::default()
        };

        let mut high = base.clone();
        set_env_field(&mut high, "host_loadavg", JsonValue::Float(5.5));
        let r_high = evaluate_pareto(&base, &high, &opts).expect("high loadavg");
        assert_eq!(r_high.verdict, ParetoVerdict::ConfoundedInconclusive);
        assert_eq!(r_high.verdict.exit_code(), 4);
        assert!(r_high
            .confounds
            .iter()
            .any(|c| c.contains("host_loadavg=5.50")));

        let mut low = base.clone();
        set_env_field(&mut low, "host_loadavg", JsonValue::Float(1.2));
        set_dim_value(&mut low, "throughput", "phase1_solo_goodput_mbps", 3.65);
        let r_low = evaluate_pareto(&base, &low, &opts).expect("low loadavg");
        assert_eq!(r_low.verdict, ParetoVerdict::ParetoBetterVerified);
        assert_eq!(r_low.verdict.exit_code(), 0);
    }

    #[test]
    fn three_way_classification_separates_ambient_drift_from_firmware_regression() {
        let floor = load_real_silicon_floor();
        let opts = ParetoOptions {
            require_paired_aba: true,
            ..ParetoOptions::default()
        };

        // 1. Ambient payload drift on both live A and live B; B >= A -> AMBIENT_FLOOR_DRIFT_ONLY (exit 4)
        let mut live_a_drift = floor.clone();
        set_env_field(
            &mut live_a_drift,
            "payload_bytes",
            JsonValue::Float(39_000.0),
        );
        let mut live_b_drift = live_a_drift.clone();
        set_dim_value(
            &mut live_b_drift,
            "throughput",
            "phase1_solo_goodput_mbps",
            3.65,
        );
        let g8a_1 = evaluate_pareto(&live_a_drift, &live_b_drift, &opts).expect("g8a 1");
        let gamb_1 = evaluate_pareto(&floor, &live_a_drift, &opts).expect("gamb 1");
        let gflr_1 = evaluate_pareto(&floor, &live_b_drift, &opts).expect("gflr 1");
        let tw_amb = classify_three_way_verdict(&g8a_1, &gamb_1, &gflr_1);
        assert_eq!(tw_amb.classification, "AMBIENT_FLOOR_DRIFT_ONLY");
        assert_eq!(tw_amb.exit_code, 4);

        // 2. Candidate regresses vs live A -> FIRMWARE_REGRESSION (exit 2)
        let mut live_b_reg = floor.clone();
        set_dim_value(
            &mut live_b_reg,
            "throughput",
            "phase1_solo_goodput_mbps",
            3.10,
        );
        let g8a_2 = evaluate_pareto(&floor, &live_b_reg, &opts).expect("g8a 2");
        let gamb_2 = evaluate_pareto(&floor, &floor, &opts).expect("gamb 2");
        let gflr_2 = evaluate_pareto(&floor, &live_b_reg, &opts).expect("gflr 2");
        let tw_reg = classify_three_way_verdict(&g8a_2, &gamb_2, &gflr_2);
        assert_eq!(tw_reg.classification, "FIRMWARE_REGRESSION");
        assert_eq!(tw_reg.exit_code, 2);

        // 3. Clean ambient baseline + candidate improves both -> PARETO_BETTER_VERIFIED (exit 0)
        let mut live_b_win = floor.clone();
        set_dim_value(
            &mut live_b_win,
            "throughput",
            "phase1_solo_goodput_mbps",
            3.65,
        );
        let g8a_3 = evaluate_pareto(&floor, &live_b_win, &opts).expect("g8a 3");
        let gamb_3 = evaluate_pareto(&floor, &floor, &opts).expect("gamb 3");
        let gflr_3 = evaluate_pareto(&floor, &live_b_win, &opts).expect("gflr 3");
        let tw_win = classify_three_way_verdict(&g8a_3, &gamb_3, &gflr_3);
        assert_eq!(tw_win.classification, "PARETO_BETTER_VERIFIED");
        assert_eq!(tw_win.exit_code, 0);

        let cli = parse_cli(&[
            "--baseline".to_string(),
            "floor.json".to_string(),
            "--candidate".to_string(),
            "b.json".to_string(),
            "--paired-baseline-live".to_string(),
            "a.json".to_string(),
            "--max-host-loadavg".to_string(),
            "3.5".to_string(),
        ])
        .expect("parse cli");
        assert_eq!(cli.opts.max_host_loadavg, 3.5);
        assert_eq!(cli.paired_baseline_live, Some(PathBuf::from("a.json")));
    }
}
