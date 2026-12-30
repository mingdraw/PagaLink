import Foundation
import Network
import NetworkExtension
import PagaLinkCore

public extension MobileCore {
    func snapshots() -> AsyncStream<CoreSnapshot> {
        AsyncStream(bufferingPolicy: .bufferingNewest(1)) { sink in
            let task = Task {
                while !Task.isCancelled {
                    let next = snapshot()
                    sink.yield(next)
                    if next.stopped { break }
                    _ = await nextEvent(after: next.sequence)
                }
                sink.finish()
            }
            sink.onTermination = { _ in task.cancel() }
        }
    }
}

// Subclass in a Packet Tunnel extension. Add the two group identifiers to its
// Info.plist and entitlements. No credentials or tokens belong in providerConfiguration.
open class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let queue = DispatchQueue(label: "app.pagalink.provider")
    private var monitor: NWPathMonitor?
    private var core: MobileCore?
    private var path: PhysicalNetwork?
    private var sockets: PhysicalSockets?
    private var updates: Task<Void, Never>?
    private var completion: ((Error?) -> Void)?
    private var sleeping = false

    open override func startTunnel(options: [String: NSObject]?,
                                   completionHandler: @escaping (Error?) -> Void) {
        queue.async { [self] in
            guard self.monitor == nil else { completionHandler(CocoaError(.fileWriteFileExists)); return }
            self.completion = completionHandler
            self.sleeping = false
            let monitor = NWPathMonitor()
            self.monitor = monitor
            monitor.pathUpdateHandler = { [weak self, weak monitor] next in
                guard let self, let monitor, self.monitor === monitor, !self.sleeping else { return }
                self.update(next)
            }
            monitor.start(queue: self.queue)
        }
    }

    private func update(_ next: Network.NWPath) {
        let network = PhysicalNetwork.capture(next)
        guard network != path else { return }
        path = network
        do {
            if let core {
                try core.sleep()
                sockets?.update(network)
                try core.networkChanged(network: network)
                return
            }
            let bundle = Bundle.main
            guard network.ipv4Interface != nil || network.ipv6Interface != nil,
                  let appGroup = bundle.object(forInfoDictionaryKey: "PagaLinkAppGroup") as? String,
                  let group = bundle.object(forInfoDictionaryKey: "PagaLinkKeychainGroup") as? String,
                  !group.isEmpty,
                  let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
            else { throw CocoaError(.fileReadNoPermission) }
            let dir = shared.appendingPathComponent("PagaLink", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let physical = PhysicalSockets()
            physical.update(network)
            sockets = physical
            let flow = FlowHost(self)
            let running = try MobileCore.open(dataDir: dir.path, vault: GroupVault(group), sockets: physical,
                                              tunnel: flow, initial: network)
            core = running
            flow.core = running
            updates = Task { [weak self] in
                do {
                    try await running.setTunnel(version: running.snapshot().version, mode: .split)
                    for await state in running.snapshots() {
                        if Task.isCancelled { break }
                        self?.queue.async { [weak self] in
                            guard let self, self.core === running else { return }
                            if state.tunnel == .failed || state.stopped {
                                self.fail(CocoaError(.fileReadUnknown))
                            } else if [.split, .all, .fallback].contains(state.tunnel) {
                                self.completion?(nil)
                                self.completion = nil
                            }
                        }
                    }
                } catch {
                    self?.queue.async { [weak self] in
                        if self?.core === running { self?.fail(error) }
                    }
                }
            }
        } catch { fail(error) }
    }

    private func fail(_ error: Error) {
        let pending = completion
        close()
        if let pending { pending(error) } else { cancelTunnelWithError(error) }
    }

    private func close() {
        completion = nil
        monitor?.cancel()
        monitor = nil
        updates?.cancel()
        updates = nil
        core?.shutdown()
        core = nil
        sockets = nil
        path = nil
    }

    open override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            let pending = self.completion
            self.close()
            pending?(CocoaError(.userCancelled))
            completionHandler()
        }
    }

    open override func sleep(completionHandler: @escaping () -> Void) {
        queue.async {
            self.sleeping = true
            try? self.core?.sleep()
            self.path = nil
            completionHandler()
        }
    }

    open override func wake() {
        queue.async {
            self.sleeping = false
            if let monitor = self.monitor { self.update(monitor.currentPath) }
        }
    }
}
