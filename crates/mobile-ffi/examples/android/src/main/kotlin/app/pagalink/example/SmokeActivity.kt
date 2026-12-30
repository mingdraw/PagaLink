package app.pagalink.example

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import app.pagalink.core.TunnelState
import kotlinx.coroutines.*

class SmokeActivity : Activity() {
    private val service get() = Intent(this, PagaVpnService::class.java).setAction("app.pagalink.START")
    private val scope = MainScope()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val status = TextView(this)
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 160, 48, 64)
            addView(status)
            addView(Button(context).apply {
                setText(R.string.start_tunnel)
                setOnClickListener {
                    val request = VpnService.prepare(this@SmokeActivity)
                    if (request == null) startForegroundService(service)
                    else startActivityForResult(request, 1)
                }
            })
            addView(Button(context).apply {
                setText(R.string.stop_tunnel)
                setOnClickListener { stopService(service) }
            })
        })
        scope.launch {
            PagaVpnService.state.collect { view ->
                val label = when (view?.tunnel) {
                    null, TunnelState.OFF -> R.string.tunnel_off
                    TunnelState.STARTING -> R.string.tunnel_starting
                    TunnelState.RECOVERING -> R.string.tunnel_recovering
                    TunnelState.SPLIT -> R.string.tunnel_split
                    TunnelState.ALL -> R.string.tunnel_all
                    TunnelState.FALLBACK -> R.string.tunnel_fallback
                    TunnelState.FAILED -> R.string.tunnel_failed
                }
                status.text = view?.tunnelMessage ?: getString(label)
            }
        }
    }

    @Deprecated("API 26 smoke fixture")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1 && resultCode == RESULT_OK) startForegroundService(service)
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
