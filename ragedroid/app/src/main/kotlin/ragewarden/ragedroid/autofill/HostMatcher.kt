package ragewarden.ragedroid.autofill

import com.google.common.net.InternetDomainName
import java.util.concurrent.ConcurrentHashMap
import ragewarden.ragedroid.model.VaultItem

object HostMatcher {
    private const val ANDROID_APP_SCHEME = "androidapp://"
    private const val MAX_DOMAIN_CACHE = 2048
    private const val NULL_SENTINEL = ""
    private val domainCache = ConcurrentHashMap<String, String>()
    private val siteCache = ConcurrentHashMap<String, String>()

    fun matchVaultItems(
        items: List<VaultItem>,
        webDomain: String?,
        packageName: String?,
    ): List<VaultItem> {
        val pageSite = registrableDomain(normaliseHost(webDomain))
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        val pkgSite = if (pkg.isEmpty()) null else registrableDomain(pkg.split('.').reversed().joinToString("."))
        val targetSite = pageSite ?: pkgSite
        val result = ArrayList<VaultItem>(4)
        for (item in items) {
            val site = item.site
            if (site.isEmpty()) continue
            val cached = siteCache[site]
            if (cached != null) {
                if (cached === NULL_SENTINEL) continue
                if (cached.startsWith(ANDROID_APP_SCHEME)) {
                    if (pkg.isNotEmpty() && cached.regionMatches(ANDROID_APP_SCHEME.length, pkg, 0, pkg.length, ignoreCase = false)
                        && cached.length == ANDROID_APP_SCHEME.length + pkg.length
                    ) {
                        result.add(item)
                    }
                } else if (targetSite != null && cached == targetSite) {
                    result.add(item)
                }
                continue
            }
            val raw = site.trim()
            if (raw.isEmpty()) {
                cacheSite(site, NULL_SENTINEL)
                continue
            }
            if (raw.regionMatches(0, ANDROID_APP_SCHEME, 0, ANDROID_APP_SCHEME.length, ignoreCase = true)) {
                val appPkg = raw.substring(ANDROID_APP_SCHEME.length).lowercase()
                cacheSite(site, ANDROID_APP_SCHEME + appPkg)
                if (pkg.isNotEmpty() && appPkg == pkg) result.add(item)
                continue
            }
            val itemSite = registrableDomain(normaliseHost(raw))
            cacheSite(site, itemSite ?: NULL_SENTINEL)
            if (itemSite != null && targetSite != null && itemSite == targetSite) {
                result.add(item)
            }
        }
        return result
    }

    private fun cacheSite(site: String, value: String) {
        if (siteCache.size >= MAX_DOMAIN_CACHE) siteCache.clear()
        siteCache[site] = value
    }

    fun normaliseHost(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val stripped = raw
            .trim()
            .lowercase()
            .substringAfter("://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .substringAfterLast('@')
            .substringBefore(':')
            .trimEnd('.')
        if (stripped.isEmpty()) return null
        return stripped.removePrefix("www.")
    }

    fun registrableDomain(host: String?): String? {
        if (host.isNullOrBlank()) return null
        domainCache[host]?.let { cached ->
            return if (cached === NULL_SENTINEL) null else cached
        }
        val computed = computeRegistrableDomain(host)
        if (domainCache.size >= MAX_DOMAIN_CACHE) {
            domainCache.clear()
        }
        domainCache[host] = computed ?: NULL_SENTINEL
        return computed
    }

    private fun computeRegistrableDomain(host: String): String? {
        val name = runCatching { InternetDomainName.from(host) }.getOrNull() ?: return host
        return when {
            name.isTopPrivateDomain || name.isUnderPublicSuffix -> name.topPrivateDomain().toString()
            name.isPublicSuffix -> null
            else -> host
        }
    }
}
