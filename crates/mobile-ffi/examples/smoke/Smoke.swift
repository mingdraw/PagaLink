import Foundation

// Runs on the build host. This mock never starts a tunnel or accesses a vault.
private final class Fixture: SecureVault, SocketProtector, TunnelHost {
    func readKey(key: String) -> KeyRead { .missing }
    func writeKey(key: String, value: Data) -> Bool { false }
    func deleteKey(key: String) -> Bool { true }
    func protect(fd: Int32) -> Bool { false }
    func resolvePhysical(hostname: String) -> [String] { [] }
    func apply(plan: TunnelPlan) -> TunnelAttachment { .rejected }
    func active(generation: UInt64) -> Bool { false }
    func writePackets(generation: UInt64, packets: [Data]) -> Bool { false }
    func stop(generation: UInt64) {}
}

@main
private enum Smoke {
    static func main() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fixture = Fixture()
        let network = PhysicalNetwork(ipv4Interface: nil, ipv6Interface: nil, gateway: nil,
                                      dnsServers: [], lanPrefixes: [], sleeping: true)
        let core = try MobileCore.open(dataDir: directory.path, vault: fixture,
                                       sockets: fixture, tunnel: fixture, initial: network)
        defer { core.shutdown() }
        let start = core.snapshot()
        precondition(start.capabilities.tunnel && !start.capabilities.socks)
        let draft = ProfileDraft(alias: "Swift smoke", kind: .aTrust,
                                 gateway: "https://example.invalid", skipNodeCertificateCheck: false)
        let id = try await core.saveProfile(version: start.version, profile: nil, draft: draft)
        let event = await core.nextEvent(after: start.sequence)
        let state = core.snapshot()
        precondition(event.sequence > start.sequence && state.profiles.first?.profile == id)
        let report = try core.exportReport(profile: id)
        precondition(!report.contains(draft.alias) && !report.contains("example.invalid"))
        try await core.removeProfile(version: state.version, profile: id)
        precondition(core.snapshot().profiles.isEmpty)
        print("Swift UniFFI smoke passed")
    }
}
