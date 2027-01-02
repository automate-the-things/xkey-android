// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.usb

import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.XmlResourceParser
import android.hardware.usb.UsbManager
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ui.MainActivity
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Pins the Android Open Accessory identity the phone accepts to the one the
 * desktop sends.
 *
 * Android opens an accessory only when the strings the host announces match
 * every attribute that `res/xml/usb_accessory_filter.xml` names, and it routes
 * the attach intent only to an activity that declares both the action and the
 * filter. A change to either side breaks USB pairing without any other error,
 * so these tests fail on any drift.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class)
class UsbAccessoryFilterTest {

    private val context: Application = ApplicationProvider.getApplicationContext()

    @Test
    fun `the filter matches exactly the accessory the desktop probe announces`() {
        val accessories = readAccessoryElements(context.resources.getXml(R.xml.usb_accessory_filter))

        assertEquals("usb-accessory elements in the filter", 1, accessories.size)
        assertEquals(
            "usb-accessory attributes (Android matches on every attribute named)",
            mapOf(
                "manufacturer" to DESKTOP_MANUFACTURER,
                "model" to DESKTOP_MODEL,
                "version" to DESKTOP_VERSION,
            ),
            accessories.single(),
        )
    }

    @Test
    fun `MainActivity declares the attach action and the filter`() {
        val activity = context.packageManager.getActivityInfo(
            ComponentName(context, MainActivity::class.java),
            PackageManager.GET_META_DATA,
        )
        val metaData = checkNotNull(activity.metaData) { "MainActivity declares no meta-data" }
        assertEquals(
            "MainActivity ${UsbManager.ACTION_USB_ACCESSORY_ATTACHED} meta-data",
            R.xml.usb_accessory_filter,
            metaData.getInt(UsbManager.ACTION_USB_ACCESSORY_ATTACHED),
        )

        val attach = Intent(UsbManager.ACTION_USB_ACCESSORY_ATTACHED).setPackage(context.packageName)
        val resolved = context.packageManager.queryIntentActivities(attach, 0)
            .map { it.activityInfo.name }
        assertEquals("activities resolving the attach intent", listOf(MainActivity::class.java.name), resolved)
    }

    /** Returns the attributes of each `usb-accessory` element, by name. */
    private fun readAccessoryElements(parser: XmlResourceParser): List<Map<String, String>> {
        val elements = mutableListOf<Map<String, String>>()
        try {
            var event = parser.next()
            while (event != XmlResourceParser.END_DOCUMENT) {
                if (event == XmlResourceParser.START_TAG && parser.name == "usb-accessory") {
                    elements += (0 until parser.attributeCount).associate { i ->
                        parser.getAttributeName(i) to parser.getAttributeValue(i)
                    }
                }
                event = parser.next()
            }
        } finally {
            parser.close()
        }
        return elements
    }

    private companion object {
        /** The desktop SDK's `pairingproto.XKeyAOAManufacturer` (AOA string index 0). */
        const val DESKTOP_MANUFACTURER = "xKey"

        /** The desktop SDK's `pairingproto.XKeyAOAModel` (AOA string index 1). */
        const val DESKTOP_MODEL = "Desktop"

        /** The desktop SDK's `pairingproto.XKeyAOAVersion` (AOA string index 3). */
        const val DESKTOP_VERSION = "1.0"
    }
}
