package com.vphoneos.vtitestfixture

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Base64
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread

/**
 * VTI Test Fixture — AUTHORIZED_TEST_FIXTURE.
 *
 * App Android MINIMAL yang satu-satunya tugasnya adalah melakukan request HTTPS biasa
 * (tanpa modifikasi, tanpa bypass apa pun) ke sebuah endpoint TLS yang bisa dipilih bebas
 * oleh pengguna. Tujuannya murni memberi VPhoneOS TLS Inspector sebuah PROSES NYATA yang
 * benar-benar melakukan handshake TLS di perangkat, supaya probe-probe read-only-nya
 * (`runtime_tls`, `frida_environment`, `libraries`) punya sesuatu yang sah untuk diamati —
 * ini BUKAN tiruan, clone, atau turunan dari aplikasi pihak ketiga manapun.
 *
 * Default endpoint: https://pinning-test.badssl.com/ — domain publik yang memang
 * disediakan industri (badssl.com) khusus untuk menguji perilaku klien TLS/certificate
 * pinning. Ganti endpoint ke target milikmu sendiri bila perlu.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            VtiTestFixtureTheme {
                TestFixtureScreen()
            }
        }
    }
}

@Composable
private fun VtiTestFixtureTheme(content: @Composable () -> Unit) {
    val colors = lightColorScheme(
        primary = Color(0xFF0D47A1),
        secondary = Color(0xFF00838F)
    )
    MaterialTheme(colorScheme = colors, content = content)
}

private data class TlsCheckResult(
    val success: Boolean,
    val message: String,
    val httpStatus: Int? = null,
    val cipherSuite: String? = null,
    val chainLength: Int? = null,
    val leafSubject: String? = null,
    val leafIssuer: String? = null,
    val notBefore: String? = null,
    val notAfter: String? = null,
    val spkiSha256Pin: String? = null
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TestFixtureScreen() {
    var endpoint by remember { mutableStateOf("https://pinning-test.badssl.com/") }
    var isRunning by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<TlsCheckResult?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("VTI Test Fixture") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    titleContentColor = MaterialTheme.colorScheme.onPrimaryContainer
                )
            )
        }
    ) { innerPadding ->
        SelectionContainer {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(16.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    "Target Uji TLS/HTTPS (AUTHORIZED_TEST_FIXTURE)",
                    style = MaterialTheme.typography.titleLarge
                )
                Text(
                    "App ini murni memicu proses yang melakukan handshake TLS nyata, supaya " +
                        "probe VPhoneOS TLS Inspector (runtime_tls, frida, libraries) punya " +
                        "target yang sah untuk diamati — bukan tiruan aplikasi siapa pun.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                OutlinedTextField(
                    value = endpoint,
                    onValueChange = { endpoint = it },
                    label = { Text("Endpoint HTTPS") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text(
                    "Default: pinning-test.badssl.com — domain publik yang memang disediakan " +
                        "untuk menguji klien TLS/pinning. Ganti ke endpoint milikmu sendiri bila perlu.",
                    style = MaterialTheme.typography.labelSmall
                )

                Button(
                    onClick = {
                        if (!isRunning) {
                            isRunning = true
                            result = null
                            val target = endpoint
                            thread(name = "vti-test-fixture-tls-check") {
                                val checked = runTlsHandshakeCheck(target)
                                Handler(Looper.getMainLooper()).post {
                                    result = checked
                                    isRunning = false
                                }
                            }
                        }
                    },
                    enabled = !isRunning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.PlayArrow, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(if (isRunning) "Menjalankan handshake..." else "Jalankan Uji Handshake TLS")
                }

                if (isRunning) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }

                result?.let { r -> ResultCard(r) }
            }
        }
    }
}

@Composable
private fun ResultCard(r: TlsCheckResult) {
    val containerColor = if (r.success) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.errorContainer
    }
    val contentColor = if (r.success) {
        MaterialTheme.colorScheme.onPrimaryContainer
    } else {
        MaterialTheme.colorScheme.onErrorContainer
    }
    Card(colors = CardDefaults.cardColors(containerColor = containerColor)) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(imageVector = Icons.Default.Lock, contentDescription = null, tint = contentColor)
                Spacer(Modifier.width(8.dp))
                Text(
                    if (r.success) "Handshake TLS berhasil" else "Handshake TLS gagal",
                    style = MaterialTheme.typography.titleMedium,
                    color = contentColor
                )
            }
            Spacer(Modifier.height(8.dp))
            Text(r.message, style = MaterialTheme.typography.bodyMedium, color = contentColor)
            r.httpStatus?.let {
                Text("HTTP Status: $it", style = MaterialTheme.typography.bodySmall, color = contentColor)
            }
            r.cipherSuite?.let {
                Text("Cipher Suite: $it", style = MaterialTheme.typography.bodySmall, color = contentColor)
            }
            r.chainLength?.let {
                Text("Panjang Rantai Sertifikat: $it", style = MaterialTheme.typography.bodySmall, color = contentColor)
            }
            r.leafSubject?.let {
                Text("Subject: $it", style = MaterialTheme.typography.bodySmall, color = contentColor, fontFamily = FontFamily.Monospace)
            }
            r.leafIssuer?.let {
                Text("Issuer: $it", style = MaterialTheme.typography.bodySmall, color = contentColor, fontFamily = FontFamily.Monospace)
            }
            r.notBefore?.let {
                Text("Berlaku Sejak: $it", style = MaterialTheme.typography.bodySmall, color = contentColor)
            }
            r.notAfter?.let {
                Text("Berlaku Sampai: $it", style = MaterialTheme.typography.bodySmall, color = contentColor)
            }
            r.spkiSha256Pin?.let {
                Spacer(Modifier.height(4.dp))
                Text("SPKI SHA-256 Pin:", style = MaterialTheme.typography.labelMedium, color = contentColor)
                Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = contentColor)
            }
        }
    }
}

/**
 * Melakukan satu request HTTPS biasa (GET) ke [urlString] lewat [HttpsURLConnection] standar
 * — tidak ada custom TrustManager, tidak ada bypass validasi sertifikat apa pun — lalu
 * membaca info rantai sertifikat leaf untuk ditampilkan.
 */
private fun runTlsHandshakeCheck(urlString: String): TlsCheckResult {
    return try {
        val url = URL(urlString)
        val conn = url.openConnection() as HttpsURLConnection
        conn.connectTimeout = 10_000
        conn.readTimeout = 10_000
        conn.requestMethod = "GET"
        conn.connect()

        val status = conn.responseCode
        val cipherSuite = conn.cipherSuite
        val certs = conn.serverCertificates
        val leaf = certs.firstOrNull() as? X509Certificate

        val spkiPin = leaf?.let { cert ->
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
            "sha256/" + Base64.encodeToString(digest, Base64.NO_WRAP)
        }

        val df = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US)
        conn.disconnect()

        TlsCheckResult(
            success = true,
            message = "Request berhasil ke $urlString",
            httpStatus = status,
            cipherSuite = cipherSuite,
            chainLength = certs.size,
            leafSubject = leaf?.subjectX500Principal?.name,
            leafIssuer = leaf?.issuerX500Principal?.name,
            notBefore = leaf?.notBefore?.let { df.format(it) },
            notAfter = leaf?.notAfter?.let { df.format(it) },
            spkiSha256Pin = spkiPin
        )
    } catch (e: Exception) {
        TlsCheckResult(
            success = false,
            message = "Gagal: ${e.javaClass.simpleName}: ${e.message ?: "tidak ada detail"}"
        )
    }
}
