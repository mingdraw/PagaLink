use super::*;
use tokio::time::sleep;

const MAX_RECONNECTS: u8 = 5;

#[cfg(test)]
mod tests;

fn retryable(protocol: Protocol, ready: bool, attempts: u8, error: Fault) -> bool {
    if attempts >= MAX_RECONNECTS {
        return false;
    }
    if !ready {
        // Recovery must have started from Ready. Only read-only setup
        // failures prove that a login POST was never submitted.
        return attempts > 0
            && protocol == Protocol::EasyConnect
            && matches!(error, Fault::EasySetupTimeout | Fault::EasySetupInterrupted);
    }
    // An explicit session end (including a gateway session timeout) is final.
    error.is_session_network_error(protocol)
}

impl Engine {
    // Sleeping can race with a blocking vault read or with plugin startup.
    // Check the power state and commit the result under the same session lock.
    pub(super) async fn with_login_slot<T>(
        &self,
        id: SessionId,
        cancel: &CancellationToken,
        action: impl FnOnce(&mut Slot) -> Result<T>,
    ) -> Result<T> {
        let mut changes = self.subscribe();
        loop {
            {
                let mut state = self.state.lock().unwrap();
                if cancel.is_cancelled() {
                    return Err(Fault::Cancelled);
                }
                if !state.suspended {
                    let slot = state
                        .sessions
                        .get_mut(&id.profile)
                        .filter(|s| s.status.id == id && !s.cancel.is_cancelled())
                        .ok_or(Fault::Stale)?;
                    if slot.credentials_revoked {
                        return Err(Fault::Reauthenticate);
                    }
                    return action(slot);
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Fault::Cancelled),
                change = changes.changed() => change.map_err(|_| Fault::Cancelled)?,
            }
        }
    }

    pub(super) async fn reconnect(
        &self,
        id: SessionId,
        cfg: &mut Profile,
        ready: bool,
        error: Fault,
        cancel: &CancellationToken,
    ) -> Result<(SessionId, Secret)> {
        let attempt = self.scoped(id, |slot| {
            let attempts = slot.status.attempts;
            if !retryable(cfg.protocol, ready, attempts, error) {
                return Err(error);
            }
            let can_retry = cfg.protocol.is_demo()
                || self.credentials.is_some()
                || (cfg.auto_connect
                    && cfg.protocol.plugin().capabilities.resume
                    && self.sessions_source.is_some());
            if !can_retry {
                return Err(Fault::Reauthenticate);
            }
            if let Some(confirmed) = &slot.confirmed_profile {
                cfg.clone_from(confirmed);
            }
            slot.status.phase = Phase::Reconnecting;
            slot.status.error = Some(error);
            slot.status.pid = None;
            Ok(attempts)
        })?;
        self.notify_change();
        let delay = Duration::from_millis((1000u64 << attempt) + u64::from(id.boot.as_bytes()[0]));
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Fault::Cancelled),
            _ = sleep(delay) => {}
        }
        // A channel may drop just as the machine goes to sleep. Don't spend
        // the next attempt or read login material before the link is back.
        self.with_login_slot(id, cancel, |_| Ok(())).await?;
        let (password, resume) = if cfg.protocol.is_demo() {
            (Secret::new(""), None)
        } else {
            let engine = self.clone();
            let profile = cfg.clone();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Fault::Cancelled),
                read = tokio::task::spawn_blocking(move || engine.stored_login(&profile)) => read.map_err(|_| Fault::Vault)??,
            }
        };
        let next = self.id(cfg.id);
        self.with_login_slot(id, cancel, |slot| {
            slot.pending_resume = resume;
            slot.clash_update = None;
            slot.status = ProfileStatus::new(next, attempt + 1);
            Ok(())
        })
        .await?;
        self.notify_change();
        Ok((next, password))
    }
}
