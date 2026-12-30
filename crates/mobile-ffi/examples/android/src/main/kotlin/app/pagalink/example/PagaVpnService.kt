package app.pagalink.example

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.PowerManager
import app.pagalink.core.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

class PagaVpnService : VpnService() {
    companion object {
        private val latest = MutableStateFlow<CoreSnapshot?>(null)
        val state = latest.asStateFlow()
    }

    private val io = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1))
    private val tunnel by lazy { AndroidTunnel(this) }
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private var core: MobileCore? = null
    private var started = false
    private fun changed() {
        io.launch {
            val running = core ?: return@launch
            runCatching {
                if (getSystemService(PowerManager::class.java).isDeviceIdleMode) running.sleep()
                else running.networkChanged(tunnel.refresh())
            }.onFailure {
                runCatching { running.sleep() }
                stopSelf()
            }
        }
    }
    private val power = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = changed()
    }
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, link: LinkProperties) = changed()
        override fun onLost(network: Network) = changed()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (started) return START_NOT_STICKY
        if (intent?.action != "app.pagalink.START" || prepare(this) != null) {
            stopSelf()
            return START_NOT_STICKY
        }
        started = true
        val channel = NotificationChannel("vpn", "PagaLink", NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        startForeground(1, Notification.Builder(this, channel.id)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(R.string.notification_title)).setOngoing(true).build())
        io.launch {
            try {
                val directory = filesDir.resolve("pagalink")
                check(directory.isDirectory || directory.mkdirs())
                val running = MobileCore.open(directory.absolutePath,
                    AndroidVault(applicationContext), tunnel, tunnel, tunnel.refresh())
                core = running
                connectivity.registerDefaultNetworkCallback(callback)
                registerReceiver(power, IntentFilter(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED).apply {
                    addAction(Intent.ACTION_SCREEN_ON)
                })
                running.setTunnel(running.snapshot().version, TunnelMode.SPLIT)
                while (isActive) {
                    val view = running.snapshot()
                    latest.value = view
                    if (view.stopped || view.tunnel == TunnelState.FAILED) {
                        stopSelf()
                        break
                    }
                    running.nextEvent(view.sequence)
                }
            } catch (_: Exception) {
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        tunnel.revoke()
        stopSelf()
    }

    override fun onDestroy() {
        tunnel.revoke()
        io.launch {
            runCatching { unregisterReceiver(power) }
            runCatching { connectivity.unregisterNetworkCallback(callback) }
            core?.shutdown()
            core?.close()
            core = null
            latest.value = null
            io.cancel()
        }
        super.onDestroy()
    }
}
