use std::{future::Future, sync::Arc, time::Duration};

use sqlx::PgPool;
use tokio::{sync::watch, task::JoinSet};

use crate::{
    services::{
        geofence_alert_service::run_geofence_alert_loop,
        notification_delivery::run_notification_delivery_loop,
        post_check_service::run_post_check_loop, shift_alert_service::run_shift_alert_loop,
        tracking_consent_audit::run_tracking_consent_audit_loop,
    },
    shutdown::wait_for_tick,
};

const RESTART_DELAY: Duration = Duration::from_secs(1);

pub(crate) fn start(pool: &Arc<PgPool>, shutdown: &watch::Receiver<bool>) -> JoinSet<()> {
    let mut workers = JoinSet::new();
    workers.spawn(supervise(
        "geofence_alerts",
        Arc::clone(pool),
        shutdown.clone(),
        run_geofence_alert_loop,
    ));
    workers.spawn(supervise(
        "shift_alerts",
        Arc::clone(pool),
        shutdown.clone(),
        run_shift_alert_loop,
    ));
    workers.spawn(supervise(
        "post_checks",
        Arc::clone(pool),
        shutdown.clone(),
        run_post_check_loop,
    ));
    workers.spawn(supervise(
        "notification_delivery",
        Arc::clone(pool),
        shutdown.clone(),
        run_notification_delivery_loop,
    ));
    workers.spawn(supervise(
        "tracking_consent_audit",
        Arc::clone(pool),
        shutdown.clone(),
        run_tracking_consent_audit_loop,
    ));
    workers
}

async fn supervise<F, Fut>(
    name: &'static str,
    pool: Arc<PgPool>,
    mut shutdown: watch::Receiver<bool>,
    run: F,
) where
    F: Fn(Arc<PgPool>, watch::Receiver<bool>) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    // Owning the active task in a JoinSet also cancels it if the shutdown deadline expires.
    let mut active = JoinSet::new();
    while !*shutdown.borrow() {
        active.spawn(run(Arc::clone(&pool), shutdown.clone()));
        let result = active.join_next().await;
        if *shutdown.borrow() {
            if let Some(Err(error)) = result {
                tracing::error!(worker = name, %error, "Background worker failed during shutdown");
            }
            break;
        }
        match result {
            Some(Err(error)) => {
                tracing::error!(worker = name, %error, "Background worker failed and will restart");
            }
            _ => tracing::warn!(worker = name, "Background worker exited and will restart"),
        }
        if !wait_for_tick(&mut shutdown, tokio::time::sleep(RESTART_DELAY)).await {
            break;
        }
    }
}

pub(crate) async fn drain(workers: &mut JoinSet<()>) {
    while let Some(result) = workers.join_next().await {
        if let Err(error) = result {
            tracing::error!(%error, "Background worker supervisor stopped unexpectedly");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::supervise;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::{sync::Arc, time::Duration};
    use tokio::sync::{mpsc, watch};

    #[tokio::test]
    async fn supervisor_restarts_exited_worker() {
        let pool = Arc::new(PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new()));
        let (stop, shutdown) = watch::channel(false);
        let (started, mut observed) = mpsc::unbounded_channel();
        let supervisor = tokio::spawn(supervise("fixture", pool, shutdown, move |_, _| {
            let started = started.clone();
            async move { started.send(()).expect("fixture observer is running") }
        }));

        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(observed.recv().await, Some(()));
            assert_eq!(observed.recv().await, Some(()));
        })
        .await
        .expect("worker should start again");
        stop.send_replace(true);
        supervisor.await.expect("supervisor should stop");
    }
}
