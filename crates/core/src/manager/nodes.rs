//! Interactive aTrust data-node reviews live in the controller, outside the
//! worker's TCP timeout. No TLS socket, credential or request body waits here.
use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeQuestion {
    pub session: SessionId,
    pub id: Uuid,
    pub cert: NodeCertificate,
    pub expires_at: u64,
}

struct Pending {
    question: NodeQuestion,
    deadline: Instant,
    answer: watch::Sender<bool>,
}

impl Pending {
    fn live(&self) -> bool {
        self.answer.receiver_count() > 0
            && self.deadline > Instant::now()
            && self.question.expires_at > now()
    }
}

#[derive(Default)]
pub(super) struct Reviews {
    approved: Vec<NodeCertificate>,
    pending: Vec<Pending>,
}

impl Reviews {
    pub(super) fn cancel_pending(&mut self) {
        self.pending.clear();
    }

    pub(super) fn trust(&self, profile: &Profile) -> Vec<NodeCertificate> {
        let mut trusted = profile.node_certificates.clone();
        for cert in self.approved.iter().rev() {
            cert.remember(&mut trusted);
        }
        trusted
    }

    // Saving the exact node just accepted is the only new in-place edit.
    pub(super) fn permits_save(&self, before: &Profile, after: &Profile) -> bool {
        let Some(cert) = self.approved.first() else {
            return false;
        };
        let mut expected = before.clone();
        cert.remember(&mut expected.node_certificates);
        &expected == after
    }
}

impl Engine {
    pub fn node_question(&self) -> Option<NodeQuestion> {
        let state = self.state.lock().unwrap();
        state
            .sessions
            .values()
            .filter(|s| s.status.phase == Phase::Ready && !s.cancel.is_cancelled())
            .flat_map(|s| &s.nodes.pending)
            .filter(|p| p.live())
            .min_by_key(|p| p.deadline)
            .map(|p| p.question.clone())
    }

    pub(super) async fn review_node(
        &self,
        session: SessionId,
        cert: NodeCertificate,
    ) -> Result<()> {
        let (deadline, mut answer) = {
            let mut state = self.state.lock().unwrap();
            let State {
                profiles, sessions, ..
            } = &mut *state;
            let profile = profiles.get(&session.profile).ok_or(Fault::Stale)?;
            let slot = sessions
                .get_mut(&session.profile)
                .filter(|s| {
                    s.status.id == session
                        && s.status.phase == Phase::Ready
                        && !s.cancel.is_cancelled()
                })
                .ok_or(Fault::Stale)?;
            if !self.certificate_prompts || !cert.applies_to(profile) || cert.expired_at >= now() {
                return Err(Fault::Protocol);
            }
            // Another concurrent request might already have shown this exact certificate.
            if slot.nodes.approved.contains(&cert) {
                return Ok(());
            }
            let pending = &mut slot.nodes.pending;
            pending.retain(Pending::live);
            if pending
                .iter()
                .map(|p| p.answer.receiver_count())
                .sum::<usize>()
                >= MAX_FLOWS
            {
                return Err(Fault::Busy);
            }
            let created = if let Some(p) = pending.iter().find(|p| p.question.cert == cert) {
                (p.deadline, p.answer.subscribe(), false)
            } else {
                let (tx, rx) = watch::channel(false);
                let deadline = Instant::now() + Duration::from_secs(CODE_TTL);
                pending.push(Pending {
                    question: NodeQuestion {
                        session,
                        id: Uuid::new_v4(),
                        cert,
                        expires_at: now() + CODE_TTL,
                    },
                    deadline,
                    answer: tx,
                });
                (deadline, rx, true)
            };
            drop(state);
            if created.2 {
                self.notify_change();
            }
            (created.0, created.1)
        };
        let waited = tokio::time::timeout_at(deadline, answer.changed()).await;
        self.notify_change();
        waited
            .map_err(|_| Fault::Expired)?
            .map_err(|_| Fault::Cancelled)?;
        if *answer.borrow() {
            Ok(())
        } else {
            Err(Fault::Cancelled)
        }
    }

    pub fn decide_node_certificate(
        &self,
        session: SessionId,
        question: Uuid,
        sha256: [u8; 32],
        accept: bool,
    ) -> Result<Option<NodeCertificate>> {
        let mut state = self.state.lock().unwrap();
        let State {
            profiles, sessions, ..
        } = &mut *state;
        let profile = profiles.get(&session.profile).ok_or(Fault::Stale)?;
        let slot = sessions
            .get_mut(&session.profile)
            .filter(|s| {
                self.certificate_prompts
                    && s.status.id == session
                    && s.status.phase == Phase::Ready
                    && !s.cancel.is_cancelled()
            })
            .ok_or(Fault::Stale)?;
        let pending = &mut slot.nodes.pending;
        let index = pending
            .iter()
            .position(|p| {
                p.question.id == question
                    && p.question.session == session
                    && p.question.cert.sha256 == sha256
                    && p.question.cert.applies_to(profile)
                    && p.live()
            })
            .ok_or(Fault::Stale)?;
        let p = pending.remove(index);
        let cert = p.question.cert;
        if accept && cert.expired_at >= now() {
            return Err(Fault::Stale);
        }
        // The lock orders the approval before any waiting flow re-registers.
        p.answer.send(accept).map_err(|_| Fault::Stale)?;
        if accept {
            cert.remember(&mut slot.nodes.approved);
            drop(state);
            self.notify_change();
            Ok(Some(cert))
        } else {
            drop(state);
            self.notify_change();
            Ok(None)
        }
    }
}
