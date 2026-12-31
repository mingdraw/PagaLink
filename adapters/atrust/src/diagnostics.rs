//! Bounded observations for managed TCP names. A flow's latest event replaces
//! earlier events in the same heartbeat, retaining the first-reply evidence.
use libreatrust_core::{TcpEvent, TcpObserver};
use pagalink_contracts::wire::{
    ATrustTcpClose, ATrustTcpFrames, ATrustTcpPath, ATrustTcpReply, ATrustTcpReport, ATrustTcpState,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Default)]
pub(super) struct Reports {
    next: u32,
    pending: VecDeque<ATrustTcpReport>,
}

impl Reports {
    pub fn drain(&mut self) -> Vec<ATrustTcpReport> {
        self.pending.drain(..).collect()
    }

    fn record(&mut self, report: ATrustTcpReport) {
        if let Some(index) = self
            .pending
            .iter()
            .position(|r| r.sequence == report.sequence)
        {
            self.pending.remove(index);
        } else if self.pending.len() == ATrustTcpReport::LIMIT {
            self.pending.pop_front();
        }
        self.pending.push_back(report);
    }
}

pub(super) struct Trace {
    reports: Arc<Mutex<Reports>>,
    start: Instant,
    report: ATrustTcpReport,
}

impl Trace {
    pub fn new(reports: &Arc<Mutex<Reports>>, start: Instant, path: ATrustTcpPath) -> Self {
        let mut state = reports.lock().unwrap();
        state.next = state.next.wrapping_add(1).max(1);
        Self {
            reports: reports.clone(),
            start,
            report: ATrustTcpReport {
                sequence: state.next,
                path,
                state: ATrustTcpState::SelectionFailed,
                elapsed_ms: 0,
                opened_ms: None,
                reply: None,
                first_reply_ms: None,
                uploaded: false,
                upload_eof: false,
                frames: None,
            },
        }
    }

    pub fn selection_failed(mut self) {
        self.publish();
    }

    pub fn observer(self) -> TcpObserver {
        let trace = Mutex::new(self);
        Arc::new(move |event| trace.lock().unwrap().update(event))
    }

    fn elapsed(&self) -> u32 {
        self.start.elapsed().as_millis().min(u32::MAX as u128) as u32
    }

    fn update(&mut self, event: TcpEvent) {
        use ATrustTcpState as State;
        use TcpEvent::*;
        self.report.state = match event {
            NodeFailed => State::NodeFailed,
            InitFailed => State::InitFailed,
            AddressFailed => State::AddressFailed,
            AuthorizationFailed => State::AuthorizationFailed,
            AwaitingStatus { sent_empty } => {
                self.report.frames = Some(ATrustTcpFrames {
                    status_wait_started_ms: self.elapsed(),
                    sent_empty,
                    received_empty: false,
                    first_upload_ms: None,
                    peer_close: None,
                });
                // Publish together with the CONNECT outcome. Authorization
                // alone is neither an open nor a failed connection.
                return;
            }
            ConnectFailed => State::ConnectFailed,
            Opened => {
                self.report.opened_ms = Some(self.elapsed());
                State::Connected
            }
            ShortStatus => {
                self.report.reply = Some(ATrustTcpReply::Short);
                State::Connected
            }
            BoundStatus => {
                self.report.reply = Some(ATrustTcpReply::Bound);
                State::Connected
            }
            ReusableStatus => {
                self.report.reply = Some(ATrustTcpReply::Reusable);
                State::Connected
            }
            FirstUpload => {
                self.report.uploaded = true;
                let elapsed = self.elapsed();
                if let Some(f) = &mut self.report.frames {
                    f.first_upload_ms = Some(elapsed);
                }
                State::Connected
            }
            EmptyReply => {
                if let Some(f) = &mut self.report.frames {
                    f.received_empty = true;
                }
                State::Connected
            }
            FirstReply => {
                self.report.first_reply_ms = Some(self.elapsed());
                State::Connected
            }
            UploadEof => {
                self.report.upload_eof = true;
                State::Connected
            }
            LocalClosed => State::LocalClosed,
            PeerTlsClosed | PeerCloseFrame => {
                if let Some(f) = &mut self.report.frames {
                    f.peer_close = Some(if event == PeerCloseFrame {
                        ATrustTcpClose::Frame
                    } else {
                        ATrustTcpClose::TlsNotify
                    });
                }
                State::PeerClosed
            }
            Interrupted => State::Interrupted,
            InvalidFrame => State::InvalidFrame,
        };
        self.publish();
    }

    fn publish(&mut self) {
        self.report.elapsed_ms = self.elapsed();
        self.reports.lock().unwrap().record(self.report);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_are_session_local_bounded_and_keep_first_reply_across_ticks() {
        let reports = Arc::default();
        let other = Arc::default();
        let trace = Trace::new(&reports, Instant::now(), ATrustTcpPath::NativeName).observer();
        trace(TcpEvent::AwaitingStatus { sent_empty: false });
        assert!(reports.lock().unwrap().drain().is_empty());
        trace(TcpEvent::Opened);
        trace(TcpEvent::EmptyReply);
        let waiting = reports.lock().unwrap().drain();
        assert_eq!(waiting[0].first_reply_ms, None);
        assert!(waiting[0].frames.unwrap().received_empty);
        trace(TcpEvent::FirstUpload);
        trace(TcpEvent::FirstReply);
        let first = reports.lock().unwrap().drain();
        assert_eq!(first.len(), 1);
        assert!(first[0].first_reply_ms.is_some());
        assert!(first[0].uploaded);
        assert!(first[0].frames.unwrap().first_upload_ms.is_some());
        assert!(reports.lock().unwrap().drain().is_empty());
        Trace::new(&other, Instant::now(), ATrustTcpPath::StaticDns).observer()(
            TcpEvent::NodeFailed,
        );
        for _ in 0..ATrustTcpReport::LIMIT + 1 {
            Trace::new(&reports, Instant::now(), ATrustTcpPath::Unselected).selection_failed();
        }
        trace(TcpEvent::UploadEof);
        trace(TcpEvent::LocalClosed);
        let second = reports.lock().unwrap().drain();
        assert_eq!(second.len(), ATrustTcpReport::LIMIT);
        let last = second.last().unwrap();
        assert_eq!(last.sequence, first[0].sequence);
        assert_eq!(last.first_reply_ms, first[0].first_reply_ms);
        assert_eq!(last.frames, first[0].frames);
        assert_eq!(last.state, ATrustTcpState::LocalClosed);
        assert!(last.upload_eof);
        let other = other.lock().unwrap().drain();
        assert_eq!(other.len(), 1);
        assert_eq!(other[0].sequence, 1);
        assert_eq!(other[0].path, ATrustTcpPath::StaticDns);
    }
}
