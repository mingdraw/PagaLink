import Foundation
import Network
import PagaLinkCore
import PhysicalDNS

private func addresses(_ fill: (UnsafeMutablePointer<CChar>, Int32) -> Void) -> [String] {
    var output = [CChar](repeating: 0, count: 2048)
    output.withUnsafeMutableBufferPointer { fill($0.baseAddress!, Int32($0.count)) }
    return String(cString: output).split(separator: "\n").map(String.init)
}

extension PhysicalNetwork {
    static func capture(_ path: NWPath) -> PhysicalNetwork {
        let offline = PhysicalNetwork(ipv4Interface: nil, ipv6Interface: nil, gateway: nil,
                                      dnsServers: [], lanPrefixes: [], sleeping: false)
        guard path.status == .satisfied,
              let nic = path.availableInterfaces.first(where: {
                  [.cellular, .wifi, .wiredEthernet].contains($0.type) && path.usesInterfaceType($0.type)
              }), let index = UInt32(exactly: nic.index), index != 0 else { return offline }
        let gateway = path.gateways.compactMap { endpoint -> String? in
            guard case .hostPort(.ipv4(let address), _) = endpoint else { return nil }
            return String(describing: address).split(separator: "%").first.map(String.init)
        }.first
        let dns = addresses { pagalink_nameservers($0, $1) }
            .filter { $0.contains(":") ? path.supportsIPv6 : path.supportsIPv4 }
        // A connected prefix is not proof of a usable default route. Keep
        // both families so the core can detect a partially connected path.
        let lan = addresses { pagalink_lan(index, $0, $1) }
        return PhysicalNetwork(ipv4Interface: path.supportsIPv4 ? index : nil,
                               ipv6Interface: path.supportsIPv6 ? index : nil,
                               gateway: path.supportsIPv4 ? gateway : nil,
                               dnsServers: dns, lanPrefixes: lan, sleeping: false)
    }
}

final class PhysicalSockets: SocketProtector, @unchecked Sendable {
    private let lock = NSLock()
    private var index: UInt32?

    func update(_ network: PhysicalNetwork) {
        lock.lock()
        index = network.ipv4Interface ?? network.ipv6Interface
        lock.unlock()
    }

    // iOS socket binding is performed by Rust with IP_BOUND_IF/IPV6_BOUND_IF.
    func protect(fd: Int32) -> Bool { false }

    func resolvePhysical(hostname: String) -> [String] {
        lock.lock()
        let original = index
        lock.unlock()
        guard let original else { return [] }
        let result = addresses { pagalink_resolve(original, hostname, $0, $1) }
        lock.lock()
        defer { lock.unlock() }
        return original == index ? result : []
    }
}
