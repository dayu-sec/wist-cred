//! issuer root 轮换编排：API 手动触发与内置定时任务共用同一条两阶段流程。
//!
//! 流程：
//! 1. `ensure_root_rotation` 生成新 root，keyset 双签并携带 roots 元数据；
//! 2. 等所有带 endpoint 的 peer 确认 keyset generation；
//! 3. `finalize_root_rotation` 收缩到只信任新 root，再等 peer 确认；
//! 4. `complete_root_rotation` 清 pending 并记录 `last_rotated_at`。
//!
//! 任意阶段超时/失败都保留 pending；下一次定时 tick 或手动重试会从断点继续。

use std::time::{Duration, Instant};

use crate::api::AppState;
use crate::issuer_keys::KeyError;

/// 内置定时任务的默认 tick 间隔。轮换周期以天计，5 分钟足够且避免无意义的频繁检查；
/// 手动触发（API）不受 tick 影响。
pub const SCHEDULER_TICK_SECONDS: u64 = 300;
/// 单阶段等待 peer 确认的默认超时。
pub const DEFAULT_ROTATION_TIMEOUT_SECONDS: u64 = 180;

#[derive(Debug, Clone)]
pub struct RootRotationDone {
    pub kid: String,
    pub generation: u64,
    pub roots: Vec<String>,
    pub removed_roots: Vec<String>,
}

#[derive(Debug)]
pub enum RootRotationError {
    Unavailable,
    UnsupportedPeers {
        peers: Vec<String>,
        kid: String,
        generation: u64,
    },
    Key(KeyError),
    Timeout {
        phase: &'static str,
        kid: String,
        generation: u64,
        pending: Vec<String>,
    },
}

impl RootRotationError {
    pub(crate) fn summary(&self) -> String {
        match self {
            Self::Unavailable => "issuer keyset is not configured".to_string(),
            Self::UnsupportedPeers {
                peers,
                kid,
                generation,
            } => format!(
                "issuer root {kid:?} was added (generation {generation}, dual-signed); cannot shrink old roots until peers are reachable and have reported root_rotation support: {}",
                peers.join(", ")
            ),
            Self::Key(error) => error.to_string(),
            Self::Timeout {
                phase,
                kid,
                generation,
                pending,
            } => format!(
                "issuer root rotation {kid:?} timed out in phase {phase}: peers have not acknowledged keyset generation {generation}: {}",
                pending.join(", ")
            ),
        }
    }
}

pub(crate) fn has_endpoint(peer: &crate::peers::Peer) -> bool {
    peer.endpoint
        .as_deref()
        .map(str::trim)
        .is_some_and(|endpoint| !endpoint.is_empty())
}

pub(crate) fn blocking_finalize_peers(state: &AppState) -> Vec<String> {
    state
        .peers
        .list()
        .into_iter()
        .filter(has_endpoint)
        .filter(|item| {
            let status = state.peers.trust_push(&item.name);
            // 已上报支持 root_rotation 的 peer 会进入等待确认（见 wait_for_peers_keyset_ack）。
            if status.root_rotation == Some(true) {
                return false;
            }
            // 可达且没上报支持（旧版 healthz 没字段 / 明确 false）的 peer 不消费 keyset / root，
            // 收缩旧 root 对它没影响。
            // 不可达 / 还没探测过的 peer 无法判断它是否依赖 keyset，保守阻塞。
            !state.peers.health(&item.name).is_up()
        })
        .map(|item| item.name)
        .collect()
}

pub(crate) async fn wait_for_peers_keyset_ack(
    state: &AppState,
    required_generation: u64,
    timeout: Duration,
) -> Result<(), Vec<String>> {
    let started = Instant::now();
    loop {
        let pending: Vec<String> = state
            .peers
            .list()
            .into_iter()
            .filter(has_endpoint)
            // 只有会采纳 keyset 的 peer（root_rotation=true）才需要等它确认 generation；
            // 旧版 / 未配置 keyset 的 peer 不消费 root，不需要等。
            .filter(|item| state.peers.trust_push(&item.name).root_rotation == Some(true))
            .filter(|item| {
                let status = state.peers.trust_push(&item.name);
                status.issuer_keys_unsupported_endpoint.is_some()
                    || status
                        .issuer_keys_generation
                        .is_none_or(|generation| generation < required_generation)
            })
            .map(|item| item.name)
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(pending);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// 执行一次完整的 root 轮换（含两阶段等待）。调用方通过 `rotation_gate` 串行化。
/// `trigger`: `manual` / `scheduled`；`operator` 仅手动触发时有值。
pub async fn rotate_root(
    state: &AppState,
    requested_kid: Option<&str>,
    timeout: Duration,
    trigger: &str,
    operator: Option<&str>,
) -> Result<RootRotationDone, RootRotationError> {
    let Some(service) = state.issuer_keys.as_ref() else {
        return Err(RootRotationError::Unavailable);
    };
    let _gate = service.rotation_gate.lock().await;
    // 新一轮尝试开始：先清掉上一次失败留下的错误，避免页面把旧错误当成这次的结果。
    // （如果这次又失败，对应分支会重新写入新错误。）
    service.set_root_rotation_error(None);

    // 1. 先加新 root（旧+新双签 keyset）：这一步是安全的、不依赖任何 peer，
    //    旧 root 仍在 active 集合里，现有验证方不会被破坏。
    let rotation = match service.ensure_root_rotation(requested_kid) {
        Ok(rotation) => rotation,
        Err(error) => {
            service.set_root_rotation_error(Some(error.to_string()));
            return Err(RootRotationError::Key(error));
        }
    };
    let kid = rotation.kid;
    let prepare_generation = service.generation();

    // 2. 只有「收缩到只信新 root」才需要确认：不可达/未知 peer 阻塞；
    //    可达的旧版 peer 不消费 keyset，不阻塞。
    let blocking = blocking_finalize_peers(state);
    if !blocking.is_empty() {
        let error = RootRotationError::UnsupportedPeers {
            peers: blocking,
            kid: kid.clone(),
            generation: prepare_generation,
        };
        service.set_root_rotation_error(Some(error.summary()));
        return Err(error);
    }
    // 若是从 `finalizing` 断点续跑（已收缩到新 root），等待阶段应按 finalize 上报。
    let prepare_phase = if service.root_rotation_phase() == "finalizing" {
        "finalize"
    } else {
        "prepare"
    };
    if let Err(pending) = wait_for_peers_keyset_ack(state, prepare_generation, timeout).await {
        let error = RootRotationError::Timeout {
            phase: prepare_phase,
            kid: kid.clone(),
            generation: prepare_generation,
            pending,
        };
        let summary = error.summary();
        service.set_root_rotation_error(Some(summary.clone()));
        service.record_root_rotation_failed(&kid, prepare_generation, trigger, operator, &summary);
        return Err(error);
    }
    let finalized = match service.finalize_root_rotation() {
        Ok(finalized) => finalized,
        Err(error) => {
            let summary = error.to_string();
            service.set_root_rotation_error(Some(summary.clone()));
            service.record_root_rotation_failed(
                &kid,
                prepare_generation,
                trigger,
                operator,
                &summary,
            );
            return Err(RootRotationError::Key(error));
        }
    };
    let final_kid = finalized.kid.clone();
    let final_generation = service.generation();
    if let Err(pending) = wait_for_peers_keyset_ack(state, final_generation, timeout).await {
        let error = RootRotationError::Timeout {
            phase: "finalize",
            kid: final_kid.clone(),
            generation: final_generation,
            pending,
        };
        let summary = error.summary();
        service.set_root_rotation_error(Some(summary.clone()));
        service.record_root_rotation_failed(
            &final_kid,
            final_generation,
            trigger,
            operator,
            &summary,
        );
        return Err(error);
    }
    if let Err(error) = service.complete_root_rotation() {
        let summary = error.to_string();
        service.set_root_rotation_error(Some(summary.clone()));
        service.record_root_rotation_failed(
            &final_kid,
            final_generation,
            trigger,
            operator,
            &summary,
        );
        return Err(RootRotationError::Key(error));
    }
    service.set_root_rotation_error(None);
    service.record_root_rotation_completed(
        &final_kid,
        final_generation,
        finalized.removed_roots.clone(),
        trigger,
        operator,
    );
    log::info!(
        "event=IssuerRootRotationFinished kid={} generation={} removed={:?} trigger={} operator={}",
        final_kid,
        final_generation,
        finalized.removed_roots,
        trigger,
        operator.unwrap_or("scheduled")
    );
    Ok(RootRotationDone {
        kid: final_kid,
        generation: final_generation,
        roots: finalized.roots,
        removed_roots: finalized.removed_roots,
    })
}

/// 定时任务单次 tick 的结果（便于日志与测试观察）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerStep {
    Disabled,
    Baseline(i64),
    NotDue,
    /// 已有一轮轮换在跑（手动或上一轮定时任务），本轮跳过。
    InProgress,
    Unsupported(Vec<String>),
    Rotated {
        kid: String,
        generation: u64,
    },
    Failed(String),
}

/// 单次调度检查：初始化基线 / 判断到期 / 检查能力 / 执行轮换。
pub async fn scheduler_tick(state: &AppState, timeout: Duration, now: i64) -> SchedulerStep {
    let Some(service) = state.issuer_keys.as_ref() else {
        return SchedulerStep::Disabled;
    };
    if service.root_rotation_interval_days() == 0 {
        return SchedulerStep::Disabled;
    }
    if service.last_root_rotated_at().is_none() {
        match service.set_root_rotation_baseline(now) {
            Ok(()) => {
                log::info!(
                    "event=IssuerRootRotationBaselineSet at={} interval_days={}",
                    now,
                    service.root_rotation_interval_days()
                );
                // 已有 pending 时视为续跑，继续走下面的到期判断。
                if service.pending_root_rotation().is_none() {
                    return SchedulerStep::Baseline(now);
                }
            }
            Err(error) => {
                let message = error.to_string();
                if service.set_root_rotation_error(Some(message.clone())) {
                    log::warn!("event=IssuerRootRotationBaselineFailed error={message}");
                }
                return SchedulerStep::Failed(message);
            }
        }
    }
    if !service.root_rotation_due(now) {
        return SchedulerStep::NotDue;
    }
    let Some(_running) = service.try_start_rotation() else {
        return SchedulerStep::InProgress;
    };
    let previous_error = service.root_rotation_last_error();
    match rotate_root(state, None, timeout, "scheduled", None).await {
        Ok(done) => {
            log::info!(
                "event=IssuerRootRotationCompleted kid={} generation={} interval_days={}",
                done.kid,
                done.generation,
                service.root_rotation_interval_days()
            );
            SchedulerStep::Rotated {
                kid: done.kid,
                generation: done.generation,
            }
        }
        Err(error) => {
            let summary = error.summary();
            if previous_error != Some(summary.clone()) {
                log::warn!(
                    "event=IssuerRootRotationFailed phase={} error={summary}",
                    service.root_rotation_phase()
                );
            }
            if let RootRotationError::UnsupportedPeers { peers, .. } = error {
                return SchedulerStep::Unsupported(peers);
            }
            SchedulerStep::Failed(summary)
        }
    }
}

/// 后台定时任务入口：首次 tick 立即运行（设置基线/续跑 pending），之后按 `tick` 周期检查。
pub async fn run(state: AppState, tick: Duration) {
    let mut ticker = tokio::time::interval(tick);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let step = scheduler_tick(
            &state,
            Duration::from_secs(DEFAULT_ROTATION_TIMEOUT_SECONDS),
            now_secs(),
        )
        .await;
        log::debug!("event=IssuerRootRotationTick step={step:?}");
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}
