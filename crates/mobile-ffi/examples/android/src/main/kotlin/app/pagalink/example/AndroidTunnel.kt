package app.pagalink.example

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import app.pagalink.core.*
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.NetworkInterface

internal class AndroidTunnel(private val service: VpnService) : SocketProtector, TunnelHost {
    private val manager = service.getSystemService(ConnectivityManager::class.java)
    @Volatile private var physical: Network? = null
    private var descriptor: ParcelFileDescriptor? = null
    private var generation = 0uL
    private var cancelled = 0uL
    @Volatile private var closed = false

    // The default network of this excluded UID must be a physical network.
    // Do not ask the system resolver to guess if the callback is stale.
    fun refresh(): PhysicalNetwork {
        physical = null
        return runCatching {
            val net = checkNotNull(manager.activeNetwork)
            val caps = checkNotNull(manager.getNetworkCapabilities(net))
            check(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
            val link = checkNotNull(manager.getLinkProperties(net))
            val path = snapshot(link)
            if (!closed) physical = net
            path
        }.getOrElse { PhysicalNetwork(null, null, null, emptyList(), emptyList(), false) }
    }

    private fun snapshot(link: LinkProperties): PhysicalNetwork {
        val index = NetworkInterface.getByName(checkNotNull(link.interfaceName)).index
        require(index > 0)
        val routes = link.routes.filter {
            Build.VERSION.SDK_INT < 33 || it.type == RouteInfo.RTN_UNICAST
        }
        val defaults = routes.filter { it.isDefaultRoute }
        val v4 = index.toUInt().takeIf { defaults.any { r -> r.destination.address is Inet4Address } }
        val v6 = index.toUInt().takeIf { defaults.any { r -> r.destination.address is Inet6Address } }
        val gateway = defaults.mapNotNull { it.gateway as? Inet4Address }
            .firstOrNull { !it.isAnyLocalAddress }?.hostAddress
        val dns = link.dnsServers.filter {
            (it is Inet4Address && v4 != null) || (it is Inet6Address && v6 != null)
        }.filterNot { it.isLinkLocalAddress }.mapNotNull { it.hostAddress }
        val lan = routes.filter { route ->
            val ip = route.destination.address
            val bits = route.destination.prefixLength
            // API 26-28 has no hasGateway(). On-link routes can have a
            // null or unspecified next hop. Include a family without a
            // default so the Rust planner can prevent unsafe full capture.
            val hop = route.gateway
            (hop == null || hop.isAnyLocalAddress) && !ip.isLinkLocalAddress && !ip.isMulticastAddress &&
                !ip.isLoopbackAddress && !ip.isAnyLocalAddress && when (ip) {
                    is Inet4Address -> bits in 8..32
                    is Inet6Address -> {
                        val first = ip.address[0].toInt() and 0xff
                        bits in 32..128 &&
                            (first in 0x20..0x3f || first in 0xfc..0xfd)
                    }
                    else -> false
                }
        }.map { it.destination.toString() }.distinct()
        return PhysicalNetwork(v4, v6, gateway, dns, lan, false)
    }

    override fun protect(fd: Int): Boolean = runCatching {
        val net = physical ?: return false
        if (closed || !service.protect(fd)) return false
        // Only close the duplicate. Rust still owns the original fd.
        ParcelFileDescriptor.fromFd(fd).use { net.bindSocket(it.fileDescriptor) }
        net == physical && !closed
    }.getOrDefault(false)

    override fun resolvePhysical(hostname: String): List<String> = runCatching {
        val net = physical ?: return emptyList()
        val result = net.getAllByName(hostname).mapNotNull { it.hostAddress }.take(32)
        if (!closed && net == physical) result else emptyList()
    }.getOrDefault(emptyList())

    override fun apply(plan: TunnelPlan): TunnelAttachment {
        val net = physical ?: return TunnelAttachment.Rejected
        if (closed || VpnService.prepare(service) != null) return TunnelAttachment.Rejected
        return runCatching {
            val builder = service.Builder()
                .setSession("PagaLink").setMtu(plan.mtu.toInt())
                .setBlocking(false).addDisallowedApplication(service.packageName)
                .addAddress(plan.address, 32)
            val addressV6 = plan.addressV6
            if (addressV6 != null) builder.addAddress(addressV6, 128)
            else if (plan.mode == TunnelMode.SPLIT) builder.allowFamily(OsConstants.AF_INET6)
            // RoutePlan already subtracted every exclusion, including on API < 33.
            for (prefix in plan.includedRoutes) {
                builder.addRoute(prefix.substringBefore('/'), prefix.substringAfter('/').toInt())
            }
            if (plan.matchDomains.isNotEmpty()) builder.addDnsServer(plan.dnsServer)
            val next = builder.establish() ?: return TunnelAttachment.Rejected
            synchronized(this) {
                if (closed || plan.generation <= cancelled || physical != net ||
                    !runCatching { service.setUnderlyingNetworks(arrayOf(net)) }.getOrDefault(false)) {
                    next.close()
                    return TunnelAttachment.Rejected
                }
                runCatching { descriptor?.close() }
                descriptor = next
                generation = plan.generation
                TunnelAttachment.Android(next.fd)
            }
        }.getOrDefault(TunnelAttachment.Rejected)
    }

    @Synchronized override fun active(generation: ULong) =
        !closed && generation == this.generation && descriptor?.fileDescriptor?.valid() == true

    // The Rust fd driver handles both directions on Android.
    override fun writePackets(generation: ULong, packets: List<ByteArray>) = false

    @Synchronized override fun stop(generation: ULong) {
        cancelled = maxOf(generation, cancelled)
        if (this.generation != generation) return
        runCatching { descriptor?.close() }
        descriptor = null
    }

    // Do not close the fd concurrently with Rust's F_DUPFD_CLOEXEC. The
    // service shuts down the engine, which releases each lease via stop().
    @Synchronized fun revoke() {
        closed = true
        physical = null
    }
}
