//! 安全资源投递 outbox worker：失败自动重试、离线后补推。
//!
//! 发布 / 删除时会在 `secrets.json` 里为每个订阅者写一条 outbox 任务：
//!
//! - 接口层先同步推一次；成功 → 删除任务，失败 → 任务记为第 1 次失败并排下一次；
//! - 后台 worker 每 5s 扫一次到点任务，按退避重试（5s→15s→30s→60s→120s→300s 封顶），
//!   直到成功或任务被更新的 revision 取代；
//! - 任务落盘，cred 重启后继续补推；订阅者离线恢复后能收到错过的更新与删除墓碑。

use std::time::Duration;

use crate::api::AppState;
use crate::peers::origin_of;
use crate::push::Pusher;
use crate::secrets::{DeliveryKind, OutboxTask, SecretDeletion, SecretItem, now_secs};

/// 后台 worker 主循环。`tick` 是扫描间隔。
pub async fn run(state: AppState, tick: Duration) {
    let mut interval = tokio::time::interval(tick);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        worker_once(&state).await;
    }
}

/// 扫一轮到点任务（测试 / 手动触发可单独调用）。
pub(crate) async fn worker_once(state: &AppState) {
    if state.push.is_none() {
        return;
    }
    let tasks = match state.secrets.due_deliveries(now_secs()) {
        Ok(tasks) => tasks,
        Err(error) => {
            log::warn!("secret delivery outbox read failed: {error}");
            return;
        }
    };
    for task in tasks {
        process_task(state, &task).await;
    }
}

async fn process_task(state: &AppState, task: &OutboxTask) {
    match task.kind {
        DeliveryKind::Put => {
            let item = match state.secrets.get_item(&task.collection, &task.key) {
                Ok(Some(item)) => item,
                Ok(None) => {
                    // 条目已被删除：旧的 put 任务作废。
                    let _ = state.secrets.discard_delivery(
                        &task.collection,
                        &task.key,
                        task.revision,
                        &task.subscriber,
                        DeliveryKind::Put,
                    );
                    return;
                }
                Err(error) => {
                    log::warn!(
                        "secret delivery outbox load {}/{} failed: {error}",
                        task.collection,
                        task.key
                    );
                    return;
                }
            };
            if item.revision != task.revision {
                let _ = state.secrets.discard_delivery(
                    &task.collection,
                    &task.key,
                    task.revision,
                    &task.subscriber,
                    DeliveryKind::Put,
                );
                return;
            }
            let result = push_item_to_subscriber(state, &item, &task.subscriber).await;
            if let Err(error) = &result {
                log::warn!(
                    "secret delivery retry {}/{} revision {} to {} failed: {error}",
                    task.collection,
                    task.key,
                    task.revision,
                    task.subscriber
                );
            }
            let _ = state.secrets.mark_delivery(
                &task.collection,
                &task.key,
                task.revision,
                &task.subscriber,
                result,
                now_secs(),
            );
        }
        DeliveryKind::Delete => {
            // 删除之后又发布了更新的 revision：delete 任务被 put 取代。
            if let Ok(Some(item)) = state.secrets.get_item(&task.collection, &task.key)
                && item.revision > task.revision
            {
                let _ = state.secrets.discard_delivery(
                    &task.collection,
                    &task.key,
                    task.revision,
                    &task.subscriber,
                    DeliveryKind::Delete,
                );
                return;
            }
            let deletion = SecretDeletion {
                collection: task.collection.clone(),
                key: task.key.clone(),
                revision: task.revision,
                subscribers: vec![task.subscriber.clone()],
            };
            let result = push_deletion_to_subscriber(state, &deletion, &task.subscriber).await;
            if let Err(error) = &result {
                log::warn!(
                    "secret delivery retry delete {}/{} revision {} to {} failed: {error}",
                    task.collection,
                    task.key,
                    task.revision,
                    task.subscriber
                );
            }
            let _ = state.secrets.mark_delete_delivery(
                &task.collection,
                &task.key,
                task.revision,
                &task.subscriber,
                result,
                now_secs(),
            );
        }
    }
}

fn push_target(
    state: &AppState,
    subscriber: &str,
) -> Result<(std::sync::Arc<Pusher>, String), String> {
    let Some(push) = state.push.clone() else {
        return Err("push is not configured ([push] missing)".to_string());
    };
    let Some(endpoint) = state.peers.get(subscriber).and_then(|peer| peer.endpoint) else {
        return Err("addressed auth system has no ingest endpoint".to_string());
    };
    let Some(origin) = origin_of(&endpoint) else {
        return Err(format!("endpoint {endpoint:?} has no usable origin"));
    };
    Ok((push, origin))
}

/// 把一条条目推给一个订阅者（接口同步推送与后台重试共用）。
pub(crate) async fn push_item_to_subscriber(
    state: &AppState,
    item: &SecretItem,
    subscriber: &str,
) -> Result<(), String> {
    let (push, origin) = push_target(state, subscriber)?;
    push.push_secret(subscriber, &origin, item)
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// 把一次删除推给一个订阅者（接口同步推送与后台重试共用）。
pub(crate) async fn push_deletion_to_subscriber(
    state: &AppState,
    deletion: &SecretDeletion,
    subscriber: &str,
) -> Result<(), String> {
    let (push, origin) = push_target(state, subscriber)?;
    push.push_secret_delete(subscriber, &origin, deletion)
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use crate::secrets::delivery_backoff_seconds;

    #[test]
    fn backoff_is_bounded() {
        assert_eq!(delivery_backoff_seconds(1), 5);
        assert_eq!(delivery_backoff_seconds(2), 15);
        assert_eq!(delivery_backoff_seconds(3), 30);
        assert_eq!(delivery_backoff_seconds(4), 60);
        assert_eq!(delivery_backoff_seconds(5), 120);
        assert_eq!(delivery_backoff_seconds(10), 300);
    }
}
