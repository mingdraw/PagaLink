//! UI-side throughput rate ring buffer derived solely from published `View` snapshots.
use crate::backend::View;
use pagalink_contracts::{Phase, Uuid, wire::SessionId};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const HISTORY_LEN: usize = 60;
const MIN_SAMPLE_GAP: Duration = Duration::from_millis(400);
const MIN_DT_SECS: f64 = 0.2;

#[derive(Clone, Copy, Default)]
struct RateSample {
    rx_bps: f64,
    tx_bps: f64,
}

#[derive(Clone, Copy)]
struct ProfileCounters {
    session: SessionId,
    sent: u64,
    received: u64,
    rx_bps: f64,
    tx_bps: f64,
}

#[derive(Default)]
pub(crate) struct Telemetry {
    samples: VecDeque<RateSample>,
    profiles: HashMap<Uuid, ProfileCounters>,
    last_at: Option<Instant>,
    preview_seeded: bool,
}

impl Telemetry {
    pub(crate) fn shared() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::default()))
    }

    pub(crate) fn record(&mut self, view: &View) {
        self.record_at(view, Instant::now());
    }

    fn record_at(&mut self, view: &View, now: Instant) {
        if self.preview_seeded {
            return;
        }
        let dt = self
            .last_at
            .map(|prev| now.saturating_duration_since(prev))
            .unwrap_or_default();
        if self.last_at.is_some() && dt < MIN_SAMPLE_GAP {
            return;
        }
        let dt_secs = dt.as_secs_f64().max(MIN_DT_SECS);
        let first_sample = self.last_at.is_none();
        self.last_at = Some(now);

        let mut total_rx = 0.0;
        let mut total_tx = 0.0;
        self.profiles.retain(|id, _| view.sessions.contains_key(id));
        for (&id, s) in &view.sessions {
            if s.phase != Phase::Ready {
                self.profiles.remove(&id);
                continue;
            }
            let (rx_bps, tx_bps) = match self.profiles.get(&id) {
                Some(prev)
                    if !first_sample
                        && prev.session == s.id
                        && s.received >= prev.received
                        && s.sent >= prev.sent =>
                {
                    (
                        (s.received - prev.received) as f64 / dt_secs,
                        (s.sent - prev.sent) as f64 / dt_secs,
                    )
                }
                _ => (0.0, 0.0),
            };
            self.profiles.insert(
                id,
                ProfileCounters {
                    session: s.id,
                    sent: s.sent,
                    received: s.received,
                    rx_bps,
                    tx_bps,
                },
            );
            total_rx += rx_bps;
            total_tx += tx_bps;
        }
        if self.samples.len() == HISTORY_LEN {
            self.samples.pop_front();
        }
        self.samples.push_back(RateSample {
            rx_bps: total_rx,
            tx_bps: total_tx,
        });
    }

    #[cfg(all(feature = "visual-check", debug_assertions))]
    pub(crate) fn seed_preview(&mut self, profiles: &[Uuid]) {
        self.preview_seeded = true;
        self.samples.clear();
        for i in 0..40 {
            let t = i as f64 * 0.34;
            let burst = if (16..24).contains(&i) || (30..36).contains(&i) {
                1.65
            } else {
                1.0
            };
            let rx =
                (180_000.0 + 130_000.0 * t.sin().abs() + 90_000.0 * (t * 0.45).cos().abs()) * burst;
            let tx = (42_000.0 + 38_000.0 * (t * 0.8 + 0.9).sin().abs()) * burst * 0.85;
            self.samples.push_back(RateSample {
                rx_bps: rx,
                tx_bps: tx,
            });
        }
        let last = self.samples.back().copied().unwrap_or_default();
        self.profiles.clear();
        let count = profiles.len().max(1) as f64;
        for (i, &id) in profiles.iter().enumerate() {
            let share = if profiles.len() > 1 && i == 0 {
                0.62
            } else if profiles.len() > 1 {
                0.38
            } else {
                1.0 / count
            };
            self.profiles.insert(
                id,
                ProfileCounters {
                    session: SessionId {
                        profile: id,
                        generation: 1,
                        boot: id,
                    },
                    sent: 0,
                    received: 0,
                    rx_bps: last.rx_bps * share,
                    tx_bps: last.tx_bps * share,
                },
            );
        }
    }

    pub(crate) fn total_rates(&self) -> (f64, f64) {
        self.samples
            .back()
            .map_or((0.0, 0.0), |s| (s.rx_bps, s.tx_bps))
    }

    pub(crate) fn peak_rates(&self) -> (f64, f64) {
        self.samples.iter().fold((0.0_f64, 0.0_f64), |(mr, mt), s| {
            (mr.max(s.rx_bps), mt.max(s.tx_bps))
        })
    }

    pub(crate) fn profile_rates(&self, id: Uuid) -> (f64, f64) {
        self.profiles
            .get(&id)
            .map_or((0.0, 0.0), |p| (p.rx_bps, p.tx_bps))
    }

    pub(crate) fn series(&self) -> Vec<(f64, f64)> {
        self.samples.iter().map(|s| (s.rx_bps, s.tx_bps)).collect()
    }
}

pub(crate) fn format_rate(bps: f64) -> String {
    if !bps.is_finite() || bps <= 0.5 {
        "0 B/s".into()
    } else if bps >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB/s", bps / 1_073_741_824.0)
    } else if bps >= 1024.0 * 1024.0 {
        format!("{:.1} MB/s", bps / 1_048_576.0)
    } else if bps >= 1024.0 {
        format!("{:.1} KB/s", bps / 1024.0)
    } else {
        format!("{bps:.0} B/s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Client, ready_status};
    use pagalink_contracts::Settings;

    #[test]
    fn telemetry_tracks_deltas_and_resets_on_new_session() {
        let mut cfg = Settings::default();
        let [a, b] = crate::desktop::demo(&mut cfg);
        let (client, _rx) = Client::for_test(cfg);
        let mut telemetry = Telemetry::default();
        let t0 = Instant::now();

        let mut sa = ready_status(a, 1, vec![]);
        sa.received = 1_000;
        sa.sent = 200;
        client.test_status(sa.clone());
        telemetry.record_at(&client.view(), t0);
        assert_eq!(telemetry.total_rates(), (0.0, 0.0));

        // Updates inside the minimum sample window are coalesced.
        sa.received = 2_000;
        client.test_status(sa.clone());
        telemetry.record_at(&client.view(), t0 + Duration::from_millis(100));
        assert_eq!(telemetry.series().len(), 1);

        sa.received = 11_240;
        sa.sent = 2_248;
        client.test_status(sa.clone());
        telemetry.record_at(&client.view(), t0 + Duration::from_secs(1));
        let (rx, tx) = telemetry.profile_rates(a);
        assert!((rx - 10_240.0).abs() < 1.0);
        assert!((tx - 2_048.0).abs() < 1.0);
        assert_eq!(telemetry.profile_rates(b), (0.0, 0.0));
        let (peak_rx, peak_tx) = telemetry.peak_rates();
        assert!((peak_rx - 10_240.0).abs() < 1.0);
        assert!((peak_tx - 2_048.0).abs() < 1.0);

        // A new generation resets counters instead of producing negative spikes.
        sa.id.generation += 1;
        sa.received = 500;
        sa.sent = 100;
        client.test_status(sa);
        telemetry.record_at(&client.view(), t0 + Duration::from_secs(2));
        assert_eq!(telemetry.profile_rates(a), (0.0, 0.0));
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(2048.0), "2.0 KB/s");
        assert_eq!(format_rate(2.5 * 1024.0 * 1024.0), "2.5 MB/s");
    }
}
