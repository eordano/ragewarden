package ragewarden.ragedroid.identities

import java.security.MessageDigest

/**
 * Pure-Kotlin helpers matching `ragewarden_core::hybrid_pq`, `recovery`, and
 * `pairing` byte-for-byte so descriptor matching, 4-byte recipient tag checks
 * (before triggering biometrics!), and SAS formatting work identically on
 * Android and in JVM unit tests without requiring JNI.
 */
object HybridPqUtil {
    const val RECIPIENT_HRP: String = "age1mlkem1024x25519"
    const val RECIPIENT_PREFIX: String = "${RECIPIENT_HRP}1"
    const val PUBLIC_KEY_BYTES_LEN: Int = 1568 + 32 // ML-KEM-1024 EK + X25519 PK

    private const val BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private val BECH32_GEN = intArrayOf(
        0x3b6a57b2,
        0x26508e6d,
        0x1ea119fa,
        0x3d4233dd,
        0x2a1462b3,
    )
    private val TAG_DOMAIN = "mlkem1024x25519-sha512:tag".toByteArray(Charsets.UTF_8)
    private val PAIR_SAS_DOMAIN = "ragewarden:pair-sas:v1".toByteArray(Charsets.UTF_8)

    fun isForbiddenMlkem768(input: String): Boolean {
        val s = input.trim().lowercase()
        return s.startsWith("age1pq1") ||
            s.startsWith("age1tagpq1") ||
            s.startsWith("age-secret-key-pq-1")
    }

    fun isClassicalAgeX25519(input: String): Boolean {
        val s = input.trim().lowercase()
        return s.startsWith("age1") && !s.startsWith(RECIPIENT_PREFIX) && !isForbiddenMlkem768(s)
    }

    /** Decodes a validated `age1mlkem1024x255191...` public key to its 1600 raw bytes, or null. */
    fun decodePubkeyBytes(armored: String): ByteArray? {
        val trimmed = armored.trim()
        if (!trimmed.lowercase().startsWith(RECIPIENT_PREFIX)) return null
        val bytes = bech32Decode(trimmed, RECIPIENT_HRP) ?: return null
        if (bytes.size != PUBLIC_KEY_BYTES_LEN) return null
        // Reject all-zero X25519 tail (matches core::hybrid_pq::HybridPqRecipient::from_raw).
        var x25519NonZero = 0
        for (i in 1568 until PUBLIC_KEY_BYTES_LEN) {
            x25519NonZero = x25519NonZero or (bytes[i].toInt() and 0xFF)
        }
        if (x25519NonZero == 0) return null
        return bytes
    }

    fun isValidPubkey(armored: String): Boolean = decodePubkeyBytes(armored) != null

    /** Exact match to `core::hybrid_pq::compute_recipient_tag`: SHA-512("mlkem1024x25519-sha512:tag" || raw1600)[..4]. */
    fun recipientTag(armored: String): ByteArray? {
        val raw = decodePubkeyBytes(armored) ?: return null
        val md = MessageDigest.getInstance("SHA-512")
        md.update(TAG_DOMAIN)
        md.update(raw)
        return md.digest().copyOf(4)
    }

    fun recipientTagB64(armored: String): String? =
        recipientTag(armored)?.let(StanzaCrypto::b64StdEncode)

    /** Exact match to `core::hybrid_pq::HybridPqRecipient::descriptor`. */
    fun descriptor(armored: String): String? =
        recipientTagB64(armored)?.let { "${StanzaTags.MLKEM1024_X25519_SHA512}:$it" }

    /** Exact match to `core::recovery::pubkey_fingerprint` (SHA-256 hex lowercase). */
    fun pubkeyFingerprint(armored: String): String {
        val digest = StanzaCrypto.sha256(armored.trim().toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    /** Exact match to `core::pairing::short_sas_for` (`XXXX · XXXX` from SHA-512). */
    fun shortSas(entryId: String, fingerprint: String): String {
        val md = MessageDigest.getInstance("SHA-512")
        md.update(PAIR_SAS_DOMAIN)
        md.update(entryId.toByteArray(Charsets.UTF_8))
        md.update(':'.code.toByte())
        md.update(fingerprint.trim().lowercase().toByteArray(Charsets.UTF_8))
        val d = md.digest()
        return "%02X%02X · %02X%02X".format(
            d[0].toInt() and 0xFF,
            d[1].toInt() and 0xFF,
            d[2].toInt() and 0xFF,
            d[3].toInt() and 0xFF,
        )
    }

    /** BIP-173 Bech32 decode matching `core/src/bech32.rs`. */
    internal fun bech32Decode(input: String, expectedHrp: String): ByteArray? {
        val s = input.trim().lowercase()
        val sep = s.lastIndexOf('1')
        if (sep <= 0) return null
        val hrp = s.substring(0, sep)
        if (hrp != expectedHrp.lowercase()) return null
        val data = s.substring(sep + 1)
        if (data.length < 6) return null

        val values = IntArray(data.length)
        for (i in data.indices) {
            val idx = BECH32_CHARSET.indexOf(data[i])
            if (idx < 0) return null
            values[i] = idx
        }
        if (!verifyChecksum(hrp, values)) return null

        val payloadLen = values.size - 6
        val out = ByteArray(payloadLen * 5 / 8)
        var outPos = 0
        var acc = 0
        var accBits = 0
        for (i in 0 until payloadLen) {
            acc = (acc shl 5) or values[i]
            accBits += 5
            if (accBits >= 8) {
                accBits -= 8
                if (outPos < out.size) {
                    out[outPos++] = ((acc ushr accBits) and 0xFF).toByte()
                }
            }
        }
        return if (outPos == out.size) out else out.copyOf(outPos)
    }

    private fun polymod(values: IntArray): Int {
        var chk = 1
        for (v in values) {
            val top = chk ushr 25
            chk = ((chk and 0x01ffffff) shl 5) xor v
            for (i in 0 until 5) {
                if (((top ushr i) and 1) != 0) {
                    chk = chk xor BECH32_GEN[i]
                }
            }
        }
        return chk
    }

    private fun verifyChecksum(hrp: String, values: IntArray): Boolean {
        val expanded = IntArray(hrp.length * 2 + 1 + values.size)
        var pos = 0
        for (c in hrp) expanded[pos++] = c.code ushr 5
        expanded[pos++] = 0
        for (c in hrp) expanded[pos++] = c.code and 0x1f
        for (v in values) expanded[pos++] = v
        return polymod(expanded) == 1
    }

    /** Multi-frame `rw-pub:<index>/<total>:<digest8>:<chunk>` parser/assembler matching `core::pairing::PubkeyFrameAssembler`. */
    class PubkeyFrameCollector {
        var total: Int = 0
            private set
        private var digest8: String? = null
        private val slots = LinkedHashMap<Int, String>()

        val receivedIndices: Set<Int> get() = slots.keys.toSet()
        val receivedCount: Int get() = slots.size
        val isComplete: Boolean get() = total > 0 && slots.size == total
        val rawFrames: List<String> get() = rawByIndex.values.toList()
        private val rawByIndex = LinkedHashMap<Int, String>()

        fun reset() {
            total = 0
            digest8 = null
            slots.clear()
            rawByIndex.clear()
        }

        fun pushFrame(frame: String): Result<Pair<Int, Int>> = runCatching {
            val trimmed = frame.trim()
            require(trimmed.startsWith("rw-pub:")) { "Not a backup key QR frame (expected rw-pub:)" }
            val rest = trimmed.removePrefix("rw-pub:")
            val c1 = rest.indexOf(':')
            val c2 = if (c1 >= 0) rest.indexOf(':', c1 + 1) else -1
            require(c1 > 0 && c2 > c1) { "Malformed rw-pub frame" }
            val frac = rest.substring(0, c1)
            val d8 = rest.substring(c1 + 1, c2)
            val chunk = rest.substring(c2 + 1)
            val slash = frac.indexOf('/')
            require(slash > 0) { "Malformed frame index" }
            val idx = frac.substring(0, slash).toInt()
            val tot = frac.substring(slash + 1).toInt()
            require(tot in 1..16 && idx in 1..tot) { "Frame index out of range" }
            require(d8.length == 8 && d8.all { it in '0'..'9' || it in 'a'..'f' }) { "Invalid frame digest" }
            require(chunk.isNotEmpty() && chunk.all { it.isLetterOrDigit() }) { "Invalid frame chunk" }
            if (total == 0) {
                total = tot
                digest8 = d8
            } else {
                require(tot == total && d8 == digest8) { "QR frame belongs to a different key" }
            }
            val prev = slots[idx]
            require(prev == null || prev == chunk) { "Conflicting QR frame $idx/$tot" }
            slots[idx] = chunk
            rawByIndex[idx] = trimmed
            slots.size to total
        }

        fun finish(): Result<String> = runCatching {
            require(isComplete) { "Incomplete frames ($receivedCount/$total)" }
            val joined = buildString {
                for (i in 1..total) append(slots[i] ?: error("Missing frame $i/$total"))
            }
            val md = MessageDigest.getInstance("SHA-512")
            md.update("ragewarden:pub-qr:v1".toByteArray(Charsets.UTF_8))
            md.update(joined.toByteArray(Charsets.UTF_8))
            val d = md.digest()
            val actual8 = "%02x%02x%02x%02x".format(
                d[0].toInt() and 0xFF,
                d[1].toInt() and 0xFF,
                d[2].toInt() and 0xFF,
                d[3].toInt() and 0xFF,
            )
            require(actual8 == digest8) { "Public key checksum mismatch" }
            require(isValidPubkey(joined)) { "Assembled key is not a valid mlkem1024x25519-sha512 public key" }
            joined
        }
    }
}
