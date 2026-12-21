package ragewarden.ragedroid.ui

import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.toImmutableList
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import ragewarden.ragedroid.data.RecipientDescriptors
import ragewarden.ragedroid.data.StoredRecipient
import ragewarden.ragedroid.data.toUiRecipient
import ragewarden.ragedroid.identities.StanzaTags
import ragewarden.ragedroid.model.Recipient
import ragewarden.ragedroid.model.RecipientKind
import ragewarden.ragedroid.model.VaultItem
import java.util.UUID

/**
 * One enrolled recipient, held in the two shapes the app actually deals in.
 *
 * The whole point of this fixture is that neither shape is hand-written:
 *
 *  - [ui] comes out of [toUiRecipient], the same mapper `RecipientStore` uses,
 *    so `Recipient.id` is whatever the enrolment minted (a UUID) and
 *    `Recipient.descriptors` is whatever `RecipientDescriptors.forStored`
 *    computes.
 *  - [descriptors] comes out of `RecipientDescriptors.forStored`, whose output
 *    is pinned byte-for-byte against the Rust producer by
 *    `data/RecipientDescriptorsTest.kt`.
 *
 * A hand-written descriptor literal here would be worth nothing: the last
 * conformance test in this repo asserted an input its producer could never
 * emit, and stayed green for it. Anything a screen is asked to match must have
 * been produced by the code that produces it in the app.
 */
class Enrolled(val stored: StoredRecipient) {

    /** What `LocalLiveRecipients` carries: id is a UUID, descriptors are stanza tags. */
    val ui: Recipient = stored.toUiRecipient()

    /** What an age header of an item wrapped to this recipient carries. */
    val descriptors: List<String> = RecipientDescriptors.forStored(stored)

    val descriptor: String get() = descriptors.single()

    val name: String get() = ui.name

    init {
        // A recipient with no descriptor cannot be matched from a header at all
        // and would make every assertion below vacuous. Software/paper keys are
        // built by [DescriptorFixture.software], which does not come through
        // here expecting a descriptor.
        require(stored.kind == RecipientKind.Software || stored.kind == RecipientKind.Recovery ||
            descriptors.isNotEmpty()) {
            "fixture recipient ${stored.kind} produced no descriptor; it cannot exercise anything"
        }
    }
}

object DescriptorFixture {

    fun yubiKey(name: String, keyByte: Int): Enrolled = Enrolled(
        StoredRecipient(
            id = UUID.randomUUID().toString(),
            kind = RecipientKind.YubiKey,
            displayName = name,
            createdAt = 0L,
            lastUsedAt = 0L,
            pivPubkey = ByteArray(32) { keyByte.toByte() },
            pivSerial = 13371337,
        ),
    )

    private const val DEVICE_PQ_FIXTURE_PUBKEY =
        "age1mlkem1024x25519140qv3cj5fc30rj7mvr8q64mhw499s6dqwmvve3desffv4x293fu6lns3q3shz6m5pxm69kf3crppma73dgrlkn8kk5ufr6zz2tpewlhycp4az4tlx7py8ccc9s536c4zdmj2fps0kscqqafksx49qds5dwnwdvulvakjnc6navymm0r95rvrv02j57lfmuunk433f9msxe0d4r7zygty90ylfdapr4dv04t4fs7a0qau23emlud8ft8rqr79pnwfy77ltdrkuhzjfxk3j9fcdf9uyfjcdhp02lfkphjygz7ng9ys0d4mrzsvd46hah4h40l6gpks3d5njsn24f6g5gsm2skpzea0s2prpaq22wvx8szrghfvxukyrstn0pmw3cqj7eg3cmjygadjku70wf3efmv93nzfc2nvzmkck393p2ugqz2zvk75shkqwtya7axtt8p0vxmvrcl8sf5djrpvgda0zpu3vajex2ssrkv482e02ps8cekd443m6fmh3x2z2g7ta3al0qtzryykf4h23wvm4jltzehky3fsthjzx9c32cr6f8s0pfca0xnpfk4gch75xjcdtpdh65je3cnkrefh8vqzpeh026tyz7qk0qvlhrj42mzenw77yeps325fsaz34qp5j48m583w49y6sg4vtpu0ca4jalnmc7j08t60fqpzzy5ydxxzr0reth9yzqdzqcz3y94h2vn4yh76qppl902f2wu3atrp79p5tfpgnkquqwl299k7s2e8v0tpcejmcq8j0y2h8ywpx3rmpvg3840q465s3q7lejqdtcm22ufy4qg49g4uchmfc429h6ppp3zm5klzwlwj2w9j7kx7m4d449tqc3fx0xpkxycedzzhfjscrd7ttjlkwtvvymsvf9434utq493xk3tu9zzs4njzugs3hvg28hyq2szg5nuyz3fweywctsdplwggwx3v4wpgg6mk6s5km9u26ccfz30rweq55x46g37dz7z88ufx48dqyccncf49csqkhvdjm8r9c5cjtg56rg9sery25kzgv739tzmppjg3x8rvp3mfg5u5lpshxgqc8xuaz5x43y93k2p3qyr3s0ke39dv3suuksvu9s2yzn24cke588srt2qu3qra8qfwrxrysk7x9n7mjr2dwv9rfy3899mzc8q5p7m500xtpz5cdu48hceh7tjjpnpas43gypkeawmwft9kfmhtqllpjde92gk8sfmh5zzmmyr2r734qtyjudeqex97avu277j2xdte8vju9389pydhfy5cs438xdaggvq3t9cszy7r7ndgjt42x67qtfdsrz7cty4m052plt6mg50fwmqcqwf2swwzdnq99e6ezw26qkpdu6zk0acp3cf3vs0xphv5q7yxx7hfu5a6y6u8k8hunhaac233sx879pp08f5r9uq4qk9jchm2ewfghwefactma8qrqpf9qst6nf65x2vmaadqh4rnpmuqx8mx8jfzv5nshuthtevt23uayknmaqzp02mn9ljky5fmhf2q4rxl77mzuzgvnt3pgz0txxr8cd2ec7uthupczcjjt8l2xffs5anv0y9ahf4jrvdvu3zyvsmwsckstqq9clq2znnj8nvvv7eanvam48pk2jqt389y4wktsah0n2y7q5r9rgxrzuv8hjhpd39dg3erjzmehen6ht6ykp5rr0e5wtmp0sjamhyceyc67aw3jwqm4v5xs3hkqx2l46z87phgs9wk4qgxwzsp0pxwc4s2nmf6p00ewkgdzyk8rdvcp9nhe09cp270h8t3ms9mkamyznd49r7xf8xljakde2r8dxkyyp9t3plrs8z6vxjew90jnxml2f7zrkgrns9s2utcd9ngmzgcztjesx3qdrfjefy52w6ejj5d58jqswhye7ge9xs6vc7pcgagvst8fpqvnr7dsyzanzuqqnvwadje46q33ygn3g4yly8gwvvd4xk8ms3hw9l73gj9uuzwxc5dr0teffsgvgfj0z7rtz79hcjuy2m3ufjh3l2x2y3lypuulkjgr2pn5l69w992r8rd4fnfe23szaqxapczjhcng5gh7k0a3722lmfsxtuyr4g633de0y903jvwjsvkm5a4zdrq54ltyzm3vesluszselgfe6u6ys7qdjhk6vslyhqxvu2ejp2k99upq78658y8utsuyef5xntqzp4edp5avgg7cavek3et495jx38ltwfxd4mvuj5xcqssc9z0ze3du0ykcqn0dqxtjcfhx66w0gsy0fweykcf2d6mnxqmt487vu4v4ydwq7m3265k2rvfrufkewezd20l53jmnj7pt0kv2h664n75wkqrg4ehgs5y3ndtnt36qhgdvde22yu2pwc4zkqyyhha4dmwg9kfdzg64h72hv760ufvzckxw7fax5unhy4y8g64sjfntadke0xlxw6k67aw93ruwhrkcmcmq0q6e9ay30tk7z7ezeygv2cvhxte4n09al4gw62fnanmzhulhy9zjd204x33esxt4ehzv7cx6q7dk3"

    fun devicePq(name: String, alias: String = "ragewarden-device-pq-fixture"): Enrolled = Enrolled(
        StoredRecipient(
            id = UUID.randomUUID().toString(),
            kind = RecipientKind.DevicePq,
            displayName = name,
            createdAt = 0L,
            lastUsedAt = 0L,
            recoveryArmoredPubkey = DEVICE_PQ_FIXTURE_PUBKEY,
            keystoreAlias = alias,
        ),
    )

    /**
     * A passphrase-only recipient whose stanza carries no per-recipient tag,
     * so [Enrolled.descriptors] is empty by construction. Used to pin the
     * "coverage is unknowable, not zero" branch apart from "coverage is zero".
     */
    fun software(name: String): Enrolled = Enrolled(
        StoredRecipient(
            id = UUID.randomUUID().toString(),
            kind = RecipientKind.Software,
            displayName = name,
            createdAt = 0L,
            lastUsedAt = 0L,
        ),
    )

    /**
     * An item whose header names [wrappedTo] -- i.e. `recipients` holds
     * stanza descriptors, never recipient ids.
     *
     * [anonymous] adds bare `argon2id-v2` stanzas: passphrase recipients that
     * are wrapped in but unnameable.
     */
    fun protectedItem(
        name: String,
        folder: String = "Work",
        wrappedTo: List<Enrolled> = emptyList(),
        anonymous: Int = 0,
    ): VaultItem = VaultItem(
        id = "item-${name.lowercase().replace(' ', '-')}",
        name = name,
        username = "maya@feldspar.fm",
        site = "${name.lowercase().replace(' ', '-')}.example",
        folder = folder,
        rage = true,
        recipients = (
            wrappedTo.flatMap { it.descriptors } + List(anonymous) { StanzaTags.ARGON2ID_V2 }
            ).toImmutableList(),
        password = "********",
        lastUsed = "5m ago",
        history = 0,
    )

    /** An unprotected item: never counted, never listed, whatever is enrolled. */
    fun plainItem(name: String, folder: String = "Personal"): VaultItem = VaultItem(
        id = "item-${name.lowercase().replace(' ', '-')}",
        name = name,
        username = "maya@personal.example",
        site = "${name.lowercase().replace(' ', '-')}.example",
        folder = folder,
        rage = false,
        recipients = emptyList<String>().toImmutableList(),
        password = "p@ssw0rd",
        lastUsed = "Last week",
        history = 0,
    )

    fun live(vararg enrolled: Enrolled): ImmutableList<Recipient> =
        enrolled.map { it.ui }.toImmutableList()

    fun items(vararg items: VaultItem): ImmutableList<VaultItem> = items.toList().toImmutableList()

    /**
     * The precondition every test in this lane rests on: the id namespace and
     * the descriptor namespace are disjoint, so a screen that compares one
     * against the other can only ever produce an empty result.
     *
     * Asserted rather than assumed. If a future `toUiRecipient` started putting
     * the descriptor in `id` -- or an enrolment started minting descriptor-shaped
     * ids -- every "non-empty" assertion in this lane would pass for the wrong
     * reason, and this is the only place that would notice.
     */
    fun assertNamespacesAreDisjoint(items: List<VaultItem>, live: List<Enrolled>) {
        val ids = live.map { it.ui.id }.toSet()
        val descriptors = items.flatMap { it.recipients }.toSet()
        assertEquals(
            "recipient ids and stanza descriptors must not intersect, or these tests prove nothing",
            emptySet<String>(),
            ids intersect descriptors,
        )
        live.forEach { e ->
            assertTrue(
                "recipient id ${e.ui.id} is not a UUID; the id/descriptor mismatch is the bug",
                UUID_RE.matches(e.ui.id),
            )
        }
    }

    /** The shape `UUID.randomUUID()` mints, which is what enrolment stores. */
    private val UUID_RE =
        Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
}
