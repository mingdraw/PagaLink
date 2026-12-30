//! An optional TCP open/close through one already authenticated session.
//! Never selects a target, adds a grant, sends payload, or initiates a login.
use super::*;

#[cfg(test)]
mod tests;

const LIMIT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct Timer {
    // Start of this interval. Ordinary resource publications keep this value.
    started: Option<Instant>,
    // Own the Flow until acknowledgment. Dropping it enqueues Reset
    // synchronously before the next foreground dial can be registered.
    pending: Option<(Flow, Instant)>,
    pub(super) last: Option<(u64, Result<()>)>,
}

impl Timer {
    pub(super) fn arm(&mut self, time: Instant) {
        self.started.get_or_insert(time);
    }

    pub(super) fn cancel_check(&mut self) {
        self.pending = None;
    }

    pub(super) fn pause(&mut self) {
        self.started = None;
        self.cancel_check();
    }

    /// Both the UI and the supervisor use this deadline. The mux records the
    /// last business close even for a relay that lived less than one tick.
    pub(super) fn schedule(
        &self,
        mux: &Mux,
        idle: Option<&IdleTarget>,
    ) -> (usize, Option<IdleSchedule>) {
        let (count, last_end) = mux.activity();
        let flows = count.saturating_sub(usize::from(self.pending.is_some()));
        let (Some(start), Some(idle)) = (self.started, idle) else {
            return (flows, None);
        };
        if flows != 0 {
            return (flows, None);
        }
        if self.pending.is_some() {
            return (0, Some(IdleSchedule::Checking));
        }
        let since = last_end.map_or(start, |end| start.max(end));
        let period = Duration::from_secs(u64::from(idle.interval_minutes.get()) * 60);
        (0, Some(IdleSchedule::Countdown(since + period)))
    }

    fn poll(&mut self, time: Instant) -> bool {
        let Some((flow, deadline)) = self.pending.as_mut() else {
            return false;
        };
        let result = match flow.poll_check() {
            Some(result) => result,
            None if time >= *deadline => Err(Fault::Timeout),
            None => return false,
        };
        self.pending = None;
        // The session refreshes grants every 30 seconds. If it rejected a
        // stale revision, count from this later tick to break the periodic
        // alignment without dialing again during the same idle interval.
        if result == Err(Fault::Stale) {
            self.started = Some(time);
        }
        self.last = Some((now(), result));
        true
    }
}

impl Engine {
    /// Driven by the existing per-session supervisor, even with the window
    /// hidden. Authorization and enqueueing share the foreground open lock.
    pub(super) fn tick_idle(&self, id: SessionId, time: Instant) {
        let mut state = self.state.lock().unwrap();
        if state.shutting_down || state.controller_late(SystemTime::now()) {
            return;
        }
        if let Some(idle) = state.idle_targets.get(&id.profile)
            && state
                .profiles
                .get(&id.profile)
                .is_some_and(|p| p.protocol.is_egress())
            && !state
                .candidates(None, &idle.target, Transport::Tcp)
                .0
                .contains(&id.profile)
        {
            return;
        }
        let State {
            profiles,
            sessions,
            idle_targets,
            router,
            ..
        } = &mut *state;
        let (Some(idle), Some(profile), Some(slot)) = (
            idle_targets.get(&id.profile),
            profiles.get(&id.profile),
            sessions.get_mut(&id.profile),
        ) else {
            return;
        };
        if slot.status.id != id || slot.cancel.is_cancelled() {
            return;
        }
        let Some(mux) = &slot.mux else { return };
        let target = &idle.target;
        let Ok(revision) = slot.authorize(target) else {
            slot.idle = Timer::default();
            return;
        };
        slot.idle.arm(time);
        if slot.idle.poll(time) {
            self.notify_change();
            return;
        }
        if !matches!(slot.idle.schedule(mux, Some(idle)), (_, Some(IdleSchedule::Countdown(due))) if time >= due)
        {
            return;
        }
        // Never catch up missed ticks or retry in a tight loop after failure.
        slot.idle.started = Some(time);
        let policy = slot.status.clash.as_ref().map_or(Ok(None), |clash| {
            router.match_egress(id.profile, target, Transport::Tcp, clash)
        });
        match policy.and_then(|binding| {
            slot.register_flow(
                profile,
                target,
                revision,
                self.certificate_prompts,
                TcpPurpose::IdleCheck,
                binding,
            )
        }) {
            Ok(flow) => slot.idle.pending = Some((flow, time + LIMIT)),
            Err(error) => slot.idle.last = Some((now(), Err(error))),
        }
        self.notify_change();
    }
}
