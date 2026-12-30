import Foundation
import NetworkExtension
import PagaLinkCore

private extension TunnelPlan {
    func settings() -> NEPacketTunnelNetworkSettings? {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: address)
        settings.mtu = NSNumber(value: mtu)
        let ipv4 = NEIPv4Settings(addresses: [address], subnetMasks: ["255.255.255.255"])
        let ipv6 = addressV6.map { NEIPv6Settings(addresses: [$0], networkPrefixLengths: [128]) }
        for (prefixes, included) in [(includedRoutes, true), (excludedRoutes, false)] {
            var routes4 = [NEIPv4Route]()
            var routes6 = [NEIPv6Route]()
            for prefix in prefixes {
                let parts = prefix.split(separator: "/")
                guard parts.count == 2, let bits = Int(parts[1]), bits >= 0 else { return nil }
                let ip = String(parts[0])
                if ip.contains(":") {
                    guard bits <= 128, !included || ipv6 != nil else { return nil }
                    routes6.append(NEIPv6Route(destinationAddress: ip, networkPrefixLength: NSNumber(value: bits)))
                } else {
                    guard bits <= 32 else { return nil }
                    let mask = (0..<4).map { octet -> String in
                        let width = min(8, max(0, bits - 8 * octet))
                        return String(256 - (1 << (8 - width)))
                    }.joined(separator: ".")
                    routes4.append(NEIPv4Route(destinationAddress: ip, subnetMask: mask))
                }
            }
            if included {
                ipv4.includedRoutes = routes4
                ipv6?.includedRoutes = routes6
            } else {
                ipv4.excludedRoutes = routes4
                ipv6?.excludedRoutes = routes6
            }
        }
        settings.ipv4Settings = ipv4
        settings.ipv6Settings = ipv6
        if !matchDomains.isEmpty {
            let dns = NEDNSSettings(servers: [dnsServer])
            dns.matchDomains = matchDomains.map { $0 == "." ? "" : $0 }
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        return settings
    }
}

final class FlowHost: TunnelHost, @unchecked Sendable {
    private weak var provider: NEPacketTunnelProvider?
    weak var core: MobileCore?
    private let lock = NSLock()
    private let settingsQueue = DispatchQueue(label: "app.pagalink.settings")
    private let packets = DispatchQueue(label: "app.pagalink.packets")
    private var latest: UInt64 = 0
    private var cancelled: UInt64 = 0
    private var current: UInt64?
    private var reading = false // accessed only on packets

    init(_ provider: NEPacketTunnelProvider) { self.provider = provider }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    // Called by Rust's blocking executor. Serialize replacement and removal,
    // including a cancellation that races the asynchronous system completion.
    func apply(plan: TunnelPlan) -> TunnelAttachment {
        guard let settings = plan.settings(), let provider else { return .rejected }
        let id = plan.generation
        guard locked({
            guard id > latest, id > cancelled else { return false }
            latest = id
            current = nil
            return true
        }) else { return .rejected }
        let applied = settingsQueue.sync { () -> Bool in
            guard self.locked({ self.latest == id && self.cancelled < id }) else { return false }
            let done = DispatchSemaphore(value: 0)
            provider.setTunnelNetworkSettings(settings) { [weak self] error in
                if let self, error == nil {
                    self.locked { if self.latest == id && self.cancelled < id { self.current = id } }
                }
                done.signal()
            }
            guard done.wait(timeout: .now() + 8) == .success else {
                provider.cancelTunnelWithError(CocoaError(.userCancelled))
                return false
            }
            return active(generation: id)
        }
        guard applied else { return .rejected }
        packets.async { [weak self] in self?.readNext() }
        return .packetFlow
    }

    func active(generation: UInt64) -> Bool { locked { generation == current && provider != nil } }

    func stop(generation: UInt64) {
        locked {
            guard generation > cancelled else { return }
            cancelled = generation
            guard latest == generation else { return }
            current = nil
            // Rust invalidates the cancelled generation before issuing another.
            settingsQueue.async { [self] in
                guard let provider = self.provider,
                      self.locked({ self.latest == generation && self.current == nil }) else { return }
                let done = DispatchSemaphore(value: 0)
                provider.setTunnelNetworkSettings(nil) { error in
                    if let error { provider.cancelTunnelWithError(error) }
                    done.signal()
                }
                if done.wait(timeout: .now() + 5) == .timedOut {
                    provider.cancelTunnelWithError(CocoaError(.userCancelled))
                }
            }
        }
    }

    private func readNext() {
        guard !reading, let id = locked({ current }), let provider else { return }
        reading = true
        provider.packetFlow.readPackets { [weak self] batch, _ in
            self?.packets.async { [weak self] in
                guard let self else { return }
                self.reading = false
                if self.active(generation: id), let core = self.core {
                    for first in stride(from: 0, to: batch.count, by: 32) {
                        let chunk = Array(batch[first..<min(first + 32, batch.count)])
                        // On congestion or a stale generation, drop instead of
                        // retrying against a different network.
                        if !core.inputPackets(generation: id, packets: chunk) { break }
                    }
                }
                self.readNext()
            }
        }
    }

    func writePackets(generation: UInt64, packets: [Data]) -> Bool {
        guard let provider, packets.count <= 32 else { return false }
        let families = packets.compactMap { data -> NSNumber? in
            guard let byte = data.first else { return nil }
            switch byte >> 4 {
            case 4: return NSNumber(value: AF_INET)
            case 6: return NSNumber(value: AF_INET6)
            default: return nil
            }
        }
        guard families.count == packets.count else { return false }
        return locked {
            current == generation && provider.packetFlow.writePackets(packets, withProtocols: families)
        }
    }
}
