//! TCP peer selection ends before the first byte of aTrust session data.
use super::{CONNECT_ATTEMPT_TIMEOUT, TlsStream, connect_tcp_bound, node_tls, resolve_node};
use crate::{
    client::{AtrClient, NodeReviews, TcpNode},
    error::{AtrError, AtrResult, TcpFailure},
    types::ClientConfig,
};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

pub(super) fn connect(client: &AtrClient, group: &str) -> AtrResult<(TlsStream, TcpNode)> {
    let snapshot = client
        .resource()
        .ok_or_else(|| AtrError::NotFound("no node list".into()))?;
    let first = snapshot
        .best_nodes
        .get(group)
        .ok_or_else(|| AtrError::NotFound("no node".into()))?;
    let mut endpoints = vec![first.as_str()];
    endpoints.extend(
        snapshot
            .node_groups
            .get(group)
            .into_iter()
            .flatten()
            .filter(|a| *a != first)
            .map(String::as_str),
    );
    let preferred = client.tcp_nodes.lock().unwrap().get(group).cloned();
    select(
        client.client_config(),
        endpoints,
        preferred.as_ref(),
        client.node_reviews.as_ref(),
    )
}

// No alternate application, group, hostname or port can be synthesized here.
// Resolve afresh, always using the published endpoint for SNI and pin scope.
fn select(
    cfg: &ClientConfig,
    mut endpoints: Vec<&str>,
    preferred: Option<&TcpNode>,
    reviews: Option<&NodeReviews>,
) -> AtrResult<(TlsStream, TcpNode)> {
    if let Some(node) = preferred {
        prefer(&mut endpoints, |name| *name == node.endpoint);
    }
    let published = u16::try_from(endpoints.len()).unwrap_or(u16::MAX);
    let deadline = Instant::now() + Duration::from_millis(cfg.connect_timeout_ms.max(1));
    let mut attempted = 0u16;
    let mut validity = None;
    let mut expired = None;
    let mut last = TcpFailure::Resolve;
    'nodes: for (i, &endpoint) in endpoints.iter().enumerate() {
        if Instant::now() >= deadline {
            last = TcpFailure::Timeout;
            break;
        }
        let mut sockets = match resolve_node(endpoint) {
            Ok(sockets) => sockets,
            Err(AtrError::Tcp(TcpFailure::Resolve)) => continue,
            Err(err) => return Err(err),
        };
        let mut seen = HashSet::new();
        sockets.retain(|a| seen.insert(*a));
        if let Some(node) = preferred.filter(|n| n.endpoint == endpoint) {
            prefer(&mut sockets, |addr| *addr == node.socket);
        }
        for (j, &socket) in sockets.iter().enumerate() {
            let now = Instant::now();
            if now >= deadline {
                last = TcpFailure::Timeout;
                break 'nodes;
            }
            let mut until = deadline;
            if i + 1 < endpoints.len() || j + 1 < sockets.len() {
                until = until.min(now + Duration::from_millis(cfg.node_probe_timeout_ms.max(1)));
            }
            let mut budget = until.saturating_duration_since(now);
            if j + 1 < sockets.len() {
                budget = budget.min(CONNECT_ATTEMPT_TIMEOUT);
            }
            attempted = attempted.saturating_add(1);
            let Ok(tcp) = connect_tcp_bound(&socket, budget, cfg) else {
                last = TcpFailure::Connect;
                continue;
            };
            let review = reviews
                .map(|r| pagalink_gateway_tls::NodeReview::new(r.approved.get(endpoint).copied()));
            let mut stream = node_tls(endpoint, cfg, tcp, review.clone())?;
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last = TcpFailure::Timeout;
                continue;
            }
            stream.sock.set_read_timeout(Some(remaining))?;
            stream.sock.set_write_timeout(Some(remaining))?;
            if let Err(e) = stream.conn.complete_io(&mut stream.sock) {
                let cause = TcpFailure::handshake(e, socket.port(), published);
                match cause {
                    TcpFailure::Validity { .. } => {
                        // This connection is discarded. Only an independently
                        // valid peer may receive the subsequent tunnel request.
                        if expired.is_none()
                            && let Some(peer) = review.and_then(|r| r.rejected())
                        {
                            expired = Some((endpoint.to_owned(), peer));
                            validity = Some(cause);
                        } else {
                            validity.get_or_insert(cause);
                        }
                        continue;
                    }
                    TcpFailure::Timeout => {
                        last = cause;
                        continue;
                    }
                    // Changed pins, untrusted chains, wrong names, signature
                    // failures and other protocol errors remain terminal.
                    _ => return Err(cause.into()),
                }
            }
            if stream.conn.is_handshaking() {
                return Err(TcpFailure::Tls.into());
            }
            // A socket timeout applies to each read, so a fragmented handshake
            // can finish after the total budget for this candidate.
            if Instant::now() >= until {
                last = TcpFailure::Timeout;
                continue;
            }
            let io_timeout = Duration::from_millis(cfg.io_timeout_ms.max(1));
            stream.sock.set_read_timeout(Some(io_timeout))?;
            stream.sock.set_write_timeout(Some(io_timeout))?;
            return Ok((
                stream,
                TcpNode {
                    endpoint: endpoint.to_owned(),
                    socket,
                },
            ));
        }
    }
    // A dead standby must not mask an actionable certificate error.
    // Only offer a review after exhausting the group's verified alternatives.
    if let (Some(r), Some(peer)) = (reviews, expired) {
        let _ = r.rejected.set(peer);
    }
    if let Some(TcpFailure::Validity { attempted: n, .. }) = &mut validity {
        *n = attempted;
    }
    Err(validity.unwrap_or(last).into())
}

fn prefer<T>(items: &mut [T], is_preferred: impl Fn(&T) -> bool) {
    if let Some(i) = items.iter().position(is_preferred) {
        items[..=i].rotate_right(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_never_inserts_a_removed_address_or_reorders_the_others() {
        let mut addresses = ["a", "b", "c", "d"];
        prefer(&mut addresses, |a| *a == "c");
        assert_eq!(addresses, ["c", "a", "b", "d"]);
        prefer(&mut addresses, |a| *a == "old");
        assert_eq!(addresses, ["c", "a", "b", "d"]);
    }
}
