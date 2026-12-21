package ragewarden.ragedroid.data

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Base64
import org.json.JSONObject
import ragewarden.ragedroid.data.BitwardenVaultRepository.PendingKey
import ragewarden.ragedroid.identities.HybridPqUtil
import ragewarden.ragedroid.jni.RageNative

data class ScannedPairing(
    val entryId: String,
    val fingerprint: String,
    val deviceName: String,
    val shortSas: String,
    val nonce: String? = null,
)

object PairingUriHelper {
    private const val PAIR_URI_PREFIX = "rw-pair://v1?"
    private const val MAX_PAIR_ID_BYTES = 256
    private const val MAX_PAIR_NAME_BYTES = 256
    private const val PAIR_NONCE_BYTES = 32
    private const val PAIR_NONCE_B64_LEN = 43

    /** Parses `rw-pair://v1?...` via JNI when loaded, or pure Kotlin fallback in JVM unit tests. */
    fun parse(uri: String): Result<ScannedPairing> = runCatching {
        val trimmed = uri.trim()
        val jniResult = runCatching {
            val bytes = RageNative.parsePairingUri(trimmed)
            val o = JSONObject(String(bytes, Charsets.UTF_8))
            val nonce = if (o.isNull("nonce")) null else o.optString("nonce").takeIf { it.isNotEmpty() }
            ScannedPairing(
                entryId = o.getString("entry_id"),
                fingerprint = o.getString("fingerprint"),
                deviceName = o.getString("device_name"),
                shortSas = o.getString("short_sas"),
                nonce = nonce,
            )
        }
        if (jniResult.isSuccess) return@runCatching jniResult.getOrThrow()
        val jniErr = jniResult.exceptionOrNull()
        if (jniErr !is UnsatisfiedLinkError && jniErr !is NoClassDefFoundError) {
            throw jniErr!!
        }
        parsePureKotlin(trimmed)
    }

    internal fun parsePureKotlin(input: String): ScannedPairing {
        val trimmed = input.trim()
        require(!trimmed.contains('#')) { "Pairing URI must not contain a # fragment" }
        require(trimmed.startsWith(PAIR_URI_PREFIX)) { "Expected rw-pair://v1? URI" }
        val query = trimmed.removePrefix(PAIR_URI_PREFIX)
        require(query.isNotEmpty()) { "Empty pairing URI" }
        val map = LinkedHashMap<String, String>()
        for (part in query.split('&')) {
            val eq = part.indexOf('=')
            require(eq > 0) { "Malformed parameter" }
            val k = part.substring(0, eq)
            val v = part.substring(eq + 1)
            require(k == "id" || k == "fp" || k == "name" || k == "n") { "Unknown query parameter $k" }
            require(!map.containsKey(k)) { "Duplicate parameter $k" }
            map[k] = v
        }
        val id = strictPctDecode(map["id"] ?: error("Missing id"))
        val idLen = id.toByteArray(Charsets.UTF_8).size
        require(idLen in 1..MAX_PAIR_ID_BYTES) { "id must be 1..=256 bytes" }

        val fpRaw = map["fp"] ?: error("Missing fp")
        require(fpRaw.length == 64 && fpRaw.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            "Invalid fingerprint"
        }
        val fp = fpRaw.lowercase()

        val name = strictPctDecode(map["name"] ?: error("Missing name"))
        require(name.toByteArray(Charsets.UTF_8).size <= MAX_PAIR_NAME_BYTES) {
            "name must be at most 256 bytes"
        }

        val nonce = map["n"]?.also { validateNonceB64(it) }

        return ScannedPairing(
            entryId = id,
            fingerprint = fp,
            deviceName = name,
            shortSas = HybridPqUtil.shortSas(id, fp),
            nonce = nonce,
        )
    }

    private fun validateNonceB64(s: String) {
        require(s.length == PAIR_NONCE_B64_LEN) { "n must be 43 base64url chars" }
        require(s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) {
            "n is not valid unpadded base64url"
        }
        val decoded = Base64.getUrlDecoder().decode(s)
        try {
            require(decoded.size == PAIR_NONCE_BYTES) { "n must decode to 32 bytes" }
            val reencoded = Base64.getUrlEncoder().withoutPadding().encodeToString(decoded)
            require(
                MessageDigest.isEqual(
                    reencoded.toByteArray(Charsets.US_ASCII),
                    s.toByteArray(Charsets.US_ASCII),
                ),
            ) {
                "n is not canonical unpadded base64url"
            }
        } finally {
            decoded.fill(0)
        }
    }

    private fun strictPctDecode(s: String): String {
        val bytes = s.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream(bytes.size)
        var i = 0
        while (i < bytes.size) {
            val b = bytes[i]
            if (b == '%'.code.toByte()) {
                require(i + 2 < bytes.size) { "Truncated percent-encoding" }
                val hi = hexNibble(bytes[i + 1])
                val lo = hexNibble(bytes[i + 2])
                out.write((hi shl 4) or lo)
                i += 3
            } else {
                out.write(b.toInt() and 0xFF)
                i += 1
            }
        }
        val decoder = Charsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
    }

    private fun hexNibble(b: Byte): Int = when (b.toInt() and 0xFF) {
        in '0'.code..'9'.code -> (b.toInt() and 0xFF) - '0'.code
        in 'a'.code..'f'.code -> (b.toInt() and 0xFF) - 'a'.code + 10
        in 'A'.code..'F'.code -> (b.toInt() and 0xFF) - 'A'.code + 10
        else -> throw IllegalArgumentException("Invalid hex digit in percent-encoding")
    }

    fun matchesPending(scanned: ScannedPairing, pending: PendingKey): Boolean {
        val idOk = MessageDigest.isEqual(
            scanned.entryId.toByteArray(Charsets.UTF_8),
            pending.id.toByteArray(Charsets.UTF_8),
        )
        val fpOk = MessageDigest.isEqual(
            scanned.fingerprint.lowercase().toByteArray(Charsets.UTF_8),
            pending.fingerprint.lowercase().toByteArray(Charsets.UTF_8),
        )
        return idOk && fpOk
    }
}
