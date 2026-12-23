package com.example.netscanner
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.*
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteOrder
data class PortAlert(val port: Int, val service: String, val risk: String, val isHighRisk: Boolean)
data class ScannedDevice(val ip: String, val name: String, val ports: List<PortAlert>)
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme(colorScheme = darkColorScheme()) { ScannerApp() } }
    }
}
@Composable
fun ScannerApp() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var isScanning by remember { mutableStateOf(false) }
    var progress by remember { mutableFloatStateOf(0f) }
    var devices by remember { mutableStateOf<List<ScannedDevice>>(emptyList()) }
    var statusText by remember { mutableStateOf("Ready to scan local Wi-Fi") }
    val commonPorts = mapOf(
        21 to Triple("FTP", "High Risk: Unencrypted transfer", true),
        22 to Triple("SSH", "Warning: Remote access", false),
        23 to Triple("Telnet", "Critical: Unencrypted protocol", true),
        80 to Triple("HTTP", "Warning: Unencrypted web", false),
        443 to Triple("HTTPS", "Safe: Encrypted web", false),
        445 to Triple("SMB", "High Risk: File sharing", true),
        3389 to Triple("RDP", "High Risk: Remote desktop", true),
        8080 to Triple("Proxy", "Warning: Open proxy", false)
    )
    Column(modifier = Modifier.fillMaxSize().background(Color(0xFF0A0E17)).padding(16.dp)) {
        Text("NetShield Scanner", color = Color(0xFF00F0FF), fontSize = 24.sp, fontWeight = FontWeight.Bold)
        Text(statusText, color = Color.LightGray, fontSize = 14.sp, modifier = Modifier.padding(vertical = 8.dp))
        Button(
            onClick = {
                val subnet = getLocalSubnet(context)
                if (subnet == null) { statusText = "Connect to Wi-Fi first!"; return@Button }
                isScanning = true; devices = emptyList(); progress = 0f; statusText = "Scanning $subnet.x..."
                scope.launch(Dispatchers.IO) {
                    val found = mutableListOf<ScannedDevice>(); var completed = 0
                    val jobs = (1..254).map { i -> async {
                        val host = "$subnet.$i"
                        val res = try {
                            val addr = InetAddress.getByName(host)
                            if (addr.isReachable(250)) {
                                val openPorts = commonPorts.mapNotNull { (port, info) ->
                                    try { Socket().use { s -> s.connect(InetSocketAddress(host, port), 200); PortAlert(port, info.first, info.second, info.third) } } catch (_: Exception) { null }
                                }
                                ScannedDevice(host, addr.hostName ?: host, openPorts)
                            } else null
                        } catch (_: Exception) { null }
                        completed++; withContext(Dispatchers.Main) { progress = completed / 254f }; res
                    }}
                    found.addAll(jobs.awaitAll().filterNotNull())
                    withContext(Dispatchers.Main) { devices = found; isScanning = false; statusText = "Done: ${found.size} devices found" }
                }
            },
            enabled = !isScanning,
            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF00F0FF), contentColor = Color.Black),
            modifier = Modifier.fillMaxWidth().height(50.dp)
        ) { Text(if (isScanning) "Scanning... ${(progress * 100).toInt()}%" else "Start Security Scan", fontWeight = FontWeight.Bold) }
        if (isScanning) { LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp), color = Color(0xFF00F0FF)) }
        Spacer(modifier = Modifier.height(12.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items(devices) { device ->
                Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF141B29)), shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("IP: ${device.ip}", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                        Text("Host: ${device.name}", color = Color.Gray, fontSize = 12.sp)
                        Spacer(modifier = Modifier.height(6.dp))
                        if (device.ports.isEmpty()) { Text("No risky open ports", color = Color(0xFF34C759), fontSize = 13.sp) }
                        else { device.ports.forEach { p -> Text("• Port ${p.port} (${p.service}): ${p.risk}", color = if (p.isHighRisk) Color(0xFFFF3B30) else Color(0xFFFFCC00), fontSize = 13.sp) } }
                    }
                }
            }
        }
    }
}
fun getLocalSubnet(context: Context): String? {
    val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    val ip = wm.connectionInfo.ipAddress
    if (ip == 0) return null
    val bytes = BigInteger.valueOf(if (ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN) Integer.reverseBytes(ip).toLong() else ip.toLong()).toByteArray()
    return InetAddress.getByAddress(bytes).hostAddress?.substringBeforeLast(".")
}
