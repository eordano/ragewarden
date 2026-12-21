package ragewarden.ragedroid.identities

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import ragewarden.ragedroid.data.BitwardenVaultRepository.PendingKey
import ragewarden.ragedroid.data.PairingUriHelper
import java.security.MessageDigest
import java.util.Base64

class DevicePqAndPairingTest {

    // Golden vector from core/tests/vectors/recipient_policy_v1.json (`e-device-pq`)
    private val goldenDevicePqPubkey =
        "age1mlkem1024x25519140qv3cj5fc30rj7mvr8q64mhw499s6dqwmvve3desffv4x293fu6lns3q3shz6m5pxm69kf3crppma73dgrlkn8kk5ufr6zz2tpewlhycp4az4tlx7py8ccc9s536c4zdmj2fps0kscqqafksx49qds5dwnwdvulvakjnc6navymm0r95rvrv02j57lfmuunk433f9msxe0d4r7zygty90ylfdapr4dv04t4fs7a0qau23emlud8ft8rqr79pnwfy77ltdrkuhzjfxk3j9fcdf9uyfjcdhp02lfkphjygz7ng9ys0d4mrzsvd46hah4h40l6gpks3d5njsn24f6g5gsm2skpzea0s2prpaq22wvx8szrghfvxukyrstn0pmw3cqj7eg3cmjygadjku70wf3efmv93nzfc2nvzmkck393p2ugqz2zvk75shkqwtya7axtt8p0vxmvrcl8sf5djrpvgda0zpu3vajex2ssrkv482e02ps8cekd443m6fmh3x2z2g7ta3al0qtzryykf4h23wvm4jltzehky3fsthjzx9c32cr6f8s0pfca0xnpfk4gch75xjcdtpdh65je3cnkrefh8vqzpeh026tyz7qk0qvlhrj42mzenw77yeps325fsaz34qp5j48m583w49y6sg4vtpu0ca4jalnmc7j08t60fqpzzy5ydxxzr0reth9yzqdzqcz3y94h2vn4yh76qppl902f2wu3atrp79p5tfpgnkquqwl299k7s2e8v0tpcejmcq8j0y2h8ywpx3rmpvg3840q465s3q7lejqdtcm22ufy4qg49g4uchmfc429h6ppp3zm5klzwlwj2w9j7kx7m4d449tqc3fx0xpkxycedzzhfjscrd7ttjlkwtvvymsvf9434utq493xk3tu9zzs4njzugs3hvg28hyq2szg5nuyz3fweywctsdplwggwx3v4wpgg6mk6s5km9u26ccfz30rweq55x46g37dz7z88ufx48dqyccncf49csqkhvdjm8r9c5cjtg56rg9sery25kzgv739tzmppjg3x8rvp3mfg5u5lpshxgqc8xuaz5x43y93k2p3qyr3s0ke39dv3suuksvu9s2yzn24cke588srt2qu3qra8qfwrxrysk7x9n7mjr2dwv9rfy3899mzc8q5p7m500xtpz5cdu48hceh7tjjpnpas43gypkeawmwft9kfmhtqllpjde92gk8sfmh5zzmmyr2r734qtyjudeqex97avu277j2xdte8vju9389pydhfy5cs438xdaggvq3t9cszy7r7ndgjt42x67qtfdsrz7cty4m052plt6mg50fwmqcqwf2swwzdnq99e6ezw26qkpdu6zk0acp3cf3vs0xphv5q7yxx7hfu5a6y6u8k8hunhaac233sx879pp08f5r9uq4qk9jchm2ewfghwefactma8qrqpf9qst6nf65x2vmaadqh4rnpmuqx8mx8jfzv5nshuthtevt23uayknmaqzp02mn9ljky5fmhf2q4rxl77mzuzgvnt3pgz0txxr8cd2ec7uthupczcjjt8l2xffs5anv0y9ahf4jrvdvu3zyvsmwsckstqq9clq2znnj8nvvv7eanvam48pk2jqt389y4wktsah0n2y7q5r9rgxrzuv8hjhpd39dg3erjzmehen6ht6ykp5rr0e5wtmp0sjamhyceyc67aw3jwqm4v5xs3hkqx2l46z87phgs9wk4qgxwzsp0pxwc4s2nmf6p00ewkgdzyk8rdvcp9nhe09cp270h8t3ms9mkamyznd49r7xf8xljakde2r8dxkyyp9t3plrs8z6vxjew90jnxml2f7zrkgrns9s2utcd9ngmzgcztjesx3qdrfjefy52w6ejj5d58jqswhye7ge9xs6vc7pcgagvst8fpqvnr7dsyzanzuqqnvwadje46q33ygn3g4yly8gwvvd4xk8ms3hw9l73gj9uuzwxc5dr0teffsgvgfj0z7rtz79hcjuy2m3ufjh3l2x2y3lypuulkjgr2pn5l69w992r8rd4fnfe23szaqxapczjhcng5gh7k0a3722lmfsxtuyr4g633de0y903jvwjsvkm5a4zdrq54ltyzm3vesluszselgfe6u6ys7qdjhk6vslyhqxvu2ejp2k99upq78658y8utsuyef5xntqzp4edp5avgg7cavek3et495jx38ltwfxd4mvuj5xcqssc9z0ze3du0ykcqn0dqxtjcfhx66w0gsy0fweykcf2d6mnxqmt487vu4v4ydwq7m3265k2rvfrufkewezd20l53jmnj7pt0kv2h664n75wkqrg4ehgs5y3ndtnt36qhgdvde22yu2pwc4zkqyyhha4dmwg9kfdzg64h72hv760ufvzckxw7fax5unhy4y8g64sjfntadke0xlxw6k67aw93ruwhrkcmcmq0q6e9ay30tk7z7ezeygv2cvhxte4n09al4gw62fnanmzhulhy9zjd204x33esxt4ehzv7cx6q7dk3"

    @Test
    fun hybrid_pq_descriptor_matches_rust_golden_vector() {
        assertEquals("mlkem1024x25519-sha512:+t04Tw", HybridPqUtil.descriptor(goldenDevicePqPubkey))
        assertTrue(HybridPqUtil.isValidPubkey(goldenDevicePqPubkey))
    }

    @Test
    fun classical_x25519_and_mlkem768_keys_are_strictly_rejected() {
        val classical = "age1nukguzqzgkpd087j2ju3v54x9rdhzfq6gwms9cw35lvdwq3chpuq6xz32k"
        assertTrue(HybridPqUtil.isClassicalAgeX25519(classical))
        assertFalse(HybridPqUtil.isValidPubkey(classical))
        assertNull(HybridPqUtil.descriptor(classical))

        val mlkem768 = "age1pq1qqqqqqqqqqqqqqqqqq"
        assertTrue(HybridPqUtil.isForbiddenMlkem768(mlkem768))
        assertFalse(HybridPqUtil.isValidPubkey(mlkem768))
        assertNull(HybridPqUtil.descriptor(mlkem768))
    }

    @Test
    fun pubkey_frame_collector_reassembles_out_of_order_frames_and_verifies_digest() {
        val md = MessageDigest.getInstance("SHA-512")
        md.update("ragewarden:pub-qr:v1".toByteArray(Charsets.UTF_8))
        md.update(goldenDevicePqPubkey.toByteArray(Charsets.UTF_8))
        val digestHex = md.digest().take(4).joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        val chunkSize = (goldenDevicePqPubkey.length + 2) / 3
        val frames = (0 until 3).map { i ->
            val start = i * chunkSize
            val end = minOf(goldenDevicePqPubkey.length, start + chunkSize)
            "rw-pub:${i + 1}/3:$digestHex:${goldenDevicePqPubkey.substring(start, end)}"
        }

        val collector = HybridPqUtil.PubkeyFrameCollector()
        assertEquals(1 to 3, collector.pushFrame(frames[2]).getOrThrow())
        assertEquals(setOf(3), collector.receivedIndices)
        assertFalse(collector.isComplete)

        assertEquals(2 to 3, collector.pushFrame(frames[0]).getOrThrow())
        assertEquals(setOf(1, 3), collector.receivedIndices)
        assertFalse(collector.isComplete)

        assertEquals(3 to 3, collector.pushFrame(frames[1]).getOrThrow())
        assertTrue(collector.isComplete)
        assertEquals(goldenDevicePqPubkey, collector.finish().getOrThrow())
    }

    @Test
    fun pairing_uri_parser_and_constant_time_matcher_verify_fingerprint() {
        val fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val uri = "rw-pair://v1?id=entry-42&fp=$fp&name=Chrome%20Linux"
        val parsed = PairingUriHelper.parsePureKotlin(uri)
        assertEquals("entry-42", parsed.entryId)
        assertEquals(fp, parsed.fingerprint)
        assertEquals("Chrome Linux", parsed.deviceName)
        assertNull(parsed.nonce)
        assertEquals(HybridPqUtil.shortSas("entry-42", fp), parsed.shortSas)
        assertTrue(parsed.shortSas.matches(Regex("^[0-9A-F]{4} · [0-9A-F]{4}$")))

        val matchingPending = PendingKey(
            id = "entry-42",
            kind = "DevicePq",
            displayName = "Chrome Linux",
            deviceLabel = "Chrome · Linux",
            createdAt = 1L,
            fingerprint = fp,
        )
        assertTrue(PairingUriHelper.matchesPending(parsed, matchingPending))

        val tamperedPending = matchingPending.copy(fingerprint = fp.replaceFirst('0', 'f'))
        assertFalse(PairingUriHelper.matchesPending(parsed, tamperedPending))
    }

    @Test
    fun pairing_uri_parser_supports_43char_nonce_and_rejects_malformed_inputs() {
        val fp = "abcdef0123456789".repeat(4)
        val rawNonce = ByteArray(32) { (it * 7 + 3).toByte() }
        val validNonce = Base64.getUrlEncoder().withoutPadding().encodeToString(rawNonce)
        assertEquals(43, validNonce.length)

        // Valid URI with 43-char canonical base64url `n` and `+` literal preservation (not converted to space).
        val uriWithNonce = "rw-pair://v1?id=dev+1&fp=$fp&name=Pixel+10%20Pro&n=$validNonce"
        val parsed = PairingUriHelper.parsePureKotlin(uriWithNonce)
        assertEquals("dev+1", parsed.entryId)
        assertEquals(fp, parsed.fingerprint)
        assertEquals("Pixel+10 Pro", parsed.deviceName)
        assertEquals(validNonce, parsed.nonce)

        // Without `n`: nonce is null.
        val uriWithoutNonce = "rw-pair://v1?id=dev+1&fp=$fp&name=Pixel+10"
        val parsedNoNonce = PairingUriHelper.parsePureKotlin(uriWithoutNonce)
        assertNull(parsedNoNonce.nonce)
        assertEquals("Pixel+10", parsedNoNonce.deviceName)

        // Rejects malformed `n` (too short, empty, padded, standard base64 chars, non-canonical trailing bits).
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithoutNonce&n=abc")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithoutNonce&n=")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithoutNonce&n=${validNonce}=")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithoutNonce&n=${validNonce.dropLast(1)}+")
        }
        val zeroNonce = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32))
        val nonCanonical = zeroNonce.dropLast(1) + "B"
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithoutNonce&n=$nonCanonical")
        }

        // Rejects duplicate keys (`n` or `id`), unknown keys, and `#fragment`.
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithNonce&n=$validNonce")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithoutNonce&id=other")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithoutNonce&extra=1")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("$uriWithNonce#frag")
        }

        // Rejects invalid UTF-8 percent-escape and oversized id/name (> 256 bytes).
        assertThrows(Exception::class.java) {
            PairingUriHelper.parsePureKotlin("rw-pair://v1?id=dev1&fp=$fp&name=%FF")
        }
        val over256 = "x".repeat(257)
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("rw-pair://v1?id=$over256&fp=$fp&name=Dev")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingUriHelper.parsePureKotlin("rw-pair://v1?id=dev1&fp=$fp&name=$over256")
        }

        // PairingUriHelper.parse falls back reliably across repeated JVM calls without JNI loaded.
        assertEquals(validNonce, PairingUriHelper.parse(uriWithNonce).getOrThrow().nonce)
        assertNull(PairingUriHelper.parse(uriWithoutNonce).getOrThrow().nonce)
    }

    @Test
    fun device_pq_identity_matches_header_by_4_byte_tag_before_biometric_prompt() {
        val tag = HybridPqUtil.recipientTag(goldenDevicePqPubkey)
        assertNotNull(tag)
        val id = DevicePqIdentity(
            mockSeed = null,
            armoredPubkey = goldenDevicePqPubkey,
            keystoreAlias = "alias-test",
            sealedSeedIvB64 = "AAAAAAAAAAAAAAAA",
            sealedSeedCtB64 = "BBBBBBBBBBBBBBBB",
            authBound = true,
        )
        assertTrue(
            id.matchesHeader(
                StanzaTags.MLKEM1024_X25519_SHA512,
                arrayOf("ephemeral", "+t04Tw"),
            ),
        )
        assertFalse(
            id.matchesHeader(
                StanzaTags.MLKEM1024_X25519_SHA512,
                arrayOf("ephemeral", "pflh8w"),
            ),
        )
        assertFalse(
            id.matchesHeader(
                StanzaTags.FIDO2_HMAC,
                arrayOf("ephemeral", "+t04Tw"),
            ),
        )
    }

    @Test
    fun scoped_pq_batch_identity_fails_closed_after_wipe() {
        val seed = ByteArray(32) { (it + 1).toByte() }
        val scoped = ScopedPqBatchIdentity(
            seed = seed,
            expectedTagB64 = "+t04Tw",
            displayLabel = "This phone (PQ)",
        )

        scoped.wipe()
        assertArrayEquals(ByteArray(32), seed)

        val unwrapEx = assertThrows(IllegalStateException::class.java) {
            runBlocking {
                scoped.tryUnwrap(
                    StanzaTags.MLKEM1024_X25519_SHA512,
                    arrayOf("ephemeral", "+t04Tw"),
                    ByteArray(16),
                )
            }
        }
        assertEquals("pairing batch expired", unwrapEx.message)

        val batchEx = assertThrows(IllegalStateException::class.java) {
            scoped.rewrapBatch(
                "[]".toByteArray(Charsets.UTF_8),
                ByteArray(0),
                "[]".toByteArray(Charsets.UTF_8),
            )
        }
        assertEquals("pairing batch expired", batchEx.message)
    }
}
