package app.pagalink.smoke

import app.pagalink.core.*
import java.nio.file.Files
import kotlinx.coroutines.runBlocking

// JVM host test for the same Android binding. No Android service is started.
private object Fixture : SecureVault, SocketProtector, TunnelHost {
    override fun readKey(key: String) = KeyRead.Missing
    override fun writeKey(key: String, value: ByteArray) = false
    override fun deleteKey(key: String) = true
    override fun protect(fd: Int) = false
    override fun resolvePhysical(hostname: String) = emptyList<String>()
    override fun apply(plan: TunnelPlan) = TunnelAttachment.Rejected
    override fun active(generation: ULong) = false
    override fun writePackets(generation: ULong, packets: List<ByteArray>) = false
    override fun stop(generation: ULong) {}
}

fun main() = runBlocking {
    val dir = Files.createTempDirectory("pagalink-smoke").toFile()
    try {
        val path = PhysicalNetwork(null, null, null, emptyList(), emptyList(), true)
        MobileCore.open(dir.absolutePath, Fixture, Fixture, Fixture, path).use { core ->
            try {
                val start = core.snapshot()
                check(start.capabilities.tunnel && !start.capabilities.socks)
                val draft = ProfileDraft("Kotlin smoke", VpnKind.A_TRUST, "https://example.invalid", false)
                val id = core.saveProfile(start.version, null, draft)
                check(core.nextEvent(start.sequence).sequence > start.sequence)
                val state = core.snapshot()
                check(state.profiles.single().profile == id)
                val report = core.exportReport(id)
                check(draft.alias !in report && "example.invalid" !in report)
                core.removeProfile(state.version, id)
                check(core.snapshot().profiles.isEmpty())
            } finally {
                core.shutdown()
            }
        }
        println("Kotlin UniFFI smoke passed")
    } finally {
        dir.deleteRecursively()
    }
}
