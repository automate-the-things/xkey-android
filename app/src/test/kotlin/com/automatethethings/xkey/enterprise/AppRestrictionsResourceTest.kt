package com.automatethethings.xkey.enterprise

import android.app.Application
import android.content.Context
import android.content.RestrictionEntry
import android.content.RestrictionsManager
import android.content.pm.PackageManager
import android.content.res.XmlResourceParser
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Pins the managed configuration keys an EMM sees to the ones
 * [ManagedConfigPolicySource] reads, so a renamed key cannot silently stop
 * the policy from arriving.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class)
class AppRestrictionsResourceTest {

    private val context: Application = ApplicationProvider.getApplicationContext()

    @Test
    fun `the resource declares exactly the four string keys the source reads`() {
        val restrictions = readRestrictions(context.resources.getXml(R.xml.app_restrictions))
        assertEquals(
            mapOf(
                ManagedConfigPolicySource.KEY_POLICY to "string",
                ManagedConfigPolicySource.KEY_PIN to "string",
                ManagedConfigPolicySource.KEY_KEY to "string",
                ManagedConfigPolicySource.KEY_SIGNATURE_CLASS to "string",
            ),
            restrictions,
        )
        assertEquals(listOf("so_policy", "so_key_pin", "so_key", "so_signature_class"), restrictions.keys.toList())
    }

    @Test
    fun `every key has a title and a description`() {
        val manager = context.getSystemService(Context.RESTRICTIONS_SERVICE) as RestrictionsManager
        val entries = manager.getManifestRestrictions(context.packageName)
        assertEquals(4, entries.size)
        for (entry in entries) {
            assertFalse(entry.key, entry.title.isNullOrBlank())
            assertFalse(entry.key, entry.description.isNullOrBlank())
        }
    }

    @Test
    fun `the application meta-data names the resource`() {
        val info = context.packageManager.getApplicationInfo(context.packageName, PackageManager.GET_META_DATA)
        val metaData = checkNotNull(info.metaData) { "the application declares no meta-data" }
        assertEquals(R.xml.app_restrictions, metaData.getInt("android.content.APP_RESTRICTIONS"))
    }

    /** Each `restriction` element's key and type, in order. */
    private fun readRestrictions(parser: XmlResourceParser): Map<String, String> {
        val found = linkedMapOf<String, String>()
        try {
            var event = parser.next()
            while (event != XmlResourceParser.END_DOCUMENT) {
                if (event == XmlResourceParser.START_TAG && parser.name == "restriction") {
                    val key = parser.getAttributeValue(ANDROID_NS, "key")
                    // A compiled enum attribute reads back as its value, RestrictionEntry.TYPE_STRING.
                    val type = when (val raw = parser.getAttributeValue(ANDROID_NS, "restrictionType")) {
                        RestrictionEntry.TYPE_STRING.toString() -> "string"
                        else -> raw ?: "none"
                    }
                    found[checkNotNull(key) { "a restriction without a key" }] = type
                }
                event = parser.next()
            }
        } finally {
            parser.close()
        }
        return found
    }

    private companion object {
        const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    }
}
