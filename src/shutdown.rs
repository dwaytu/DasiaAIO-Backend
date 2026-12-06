use std::future::{pending, Future};

use tokio::sync::watch;

pub(crate) async fn wait_for_tick<T>(
    shutdown: &mut watch::Receiver<bool>,
    tick: impl Future<Output = T>,
) -> bool {
    tokio::select! {
        biased;
        _ = shutdown.changed() => false,
        _ = tick => true,
    }
}

pub(crate) async fn signal() {
    tokio::select! {
        () = wait_for_interrupt() => {},
        () = wait_for_termination() => {},
    }
}

async fn wait_for_interrupt() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "Could not listen for interruption signal");
        pending::<()>().await;
    }
}

#[cfg(unix)]
async fn wait_for_termination() {
    use tokio::signal::unix::{signal, SignalKind};

    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            terminate.recv().await;
        }
        Err(error) => {
            tracing::error!(%error, "Could not listen for termination signal");
            pending::<()>().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_termination() {
    pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::wait_for_tick;
    use std::future;
    use tokio::sync::watch;

    #[tokio::test]
    async fn shutdown_precedes_even_a_ready_tick() {
        let (stop, mut shutdown) = watch::channel(false);
        stop.send_replace(true);
        assert!(!wait_for_tick(&mut shutdown, future::ready(())).await);
    }
}
