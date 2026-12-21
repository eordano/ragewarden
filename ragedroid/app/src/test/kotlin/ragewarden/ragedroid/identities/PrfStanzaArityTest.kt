package ragewarden.ragedroid.identities

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Cross-language contract with `core/src/stanza_format.rs::check_prf_stanza_arity`.
 *
 * `fido2-hmac` and `webauthn-prf-v1` stanzas carry four arguments (including a
 * fresh per-encryption wrap salt). Pre-wrap-salt 3-arg legacy stanzas are
 * retired and refused by core, so Kotlin identities accept only 4-arg stanzas.
 */
class PrfStanzaArityTest {
    @Test
    fun arity_constant_matches_core() {
        assertEquals(4, StanzaTags.PRF_ARGS_CURRENT)
    }

    @Test
    fun current_4_arg_prf_arity_is_accepted() {
        assertTrue("current 4-arg (wrap-salt) PRF stanzas must be accepted", StanzaTags.isPrfArity(4))
    }

    @Test
    fun legacy_3_arg_and_other_arities_are_rejected() {
        assertFalse("retired 3-arg legacy PRF stanzas must be rejected", StanzaTags.isPrfArity(3))
        assertFalse(StanzaTags.isPrfArity(0))
        assertFalse(StanzaTags.isPrfArity(2))
        assertFalse(StanzaTags.isPrfArity(5))
    }
}
