// SPDX-License-Identifier: AGPL-3.0-only
// The calls before API 33 are used on every version: they still work there.
@file:Suppress("DEPRECATION")

package com.automatethethings.xkey.tlsproof

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import java.io.Closeable
import java.io.IOException
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** The service of this test app. It is not the app's own one. */
private val SERVICE = UUID.fromString("7a1c5b60-3f0e-4d53-9b5c-6f2b8f9e4c01")
private val TO_SERVER = UUID.fromString("7a1c5b60-3f0e-4d53-9b5c-6f2b8f9e4c02")
private val TO_CLIENT = UUID.fromString("7a1c5b60-3f0e-4d53-9b5c-6f2b8f9e4c03")
private val SUBSCRIPTION = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

private fun manager(context: Context) = context.getSystemService(BluetoothManager::class.java)

private fun started(yes: Boolean, what: String) {
    if (!yes) throw IOException("Bluetooth did not start: $what")
}

/** What the callbacks report, one at a time; [await] fails on a disconnect and on another step than the expected one. */
private class Steps {
    private val done = LinkedBlockingQueue<Pair<String, Int>>()

    fun add(step: String, status: Int) = done.put(step to status)

    fun await(step: String) {
        val (name, status) = done.poll(GattCarrier.WAIT_SECONDS, TimeUnit.SECONDS)
            ?: throw TimeoutException("no $step after ${GattCarrier.WAIT_SECONDS} s")
        if (name != step || status != BluetoothGatt.GATT_SUCCESS) {
            throw IOException("waited for $step, got $name with status $status")
        }
    }
}

// MainActivity asks for the permissions before it starts part C.
@SuppressLint("MissingPermission")
class GattClientCarrier private constructor(mtu: Int) : GattCarrier(mtu) {
    private val steps = Steps()
    private lateinit var gatt: BluetoothGatt
    private lateinit var toServer: BluetoothGattCharacteristic

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) =
            steps.add(if (newState == BluetoothProfile.STATE_CONNECTED) CONNECTED else "disconnected", status)

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) granted = mtu
            steps.add(MTU, status)
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) = steps.add(SERVICES, status)
        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) =
            steps.add(SUBSCRIBED, status)

        override fun onCharacteristicWrite(gatt: BluetoothGatt, written: BluetoothGattCharacteristic, status: Int) =
            steps.add(WRITTEN, status)

        @Deprecated("Called on every version")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, changed: BluetoothGattCharacteristic) =
            arrived(changed.value)
    }

    private fun open(context: Context, device: BluetoothDevice) {
        gatt = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
        steps.await(CONNECTED)
        if (mtu > DEFAULT_MTU) {
            started(gatt.requestMtu(mtu), MTU)
            steps.await(MTU)
        }
        started(gatt.discoverServices(), SERVICES)
        steps.await(SERVICES)
        val service = gatt.getService(SERVICE) ?: throw IOException("the other phone has no tlsproof service")
        toServer = service.getCharacteristic(TO_SERVER)
        toServer.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        val toClient = service.getCharacteristic(TO_CLIENT)
        started(gatt.setCharacteristicNotification(toClient, true), SUBSCRIBED)
        val subscription = toClient.getDescriptor(SUBSCRIPTION)
        subscription.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        started(gatt.writeDescriptor(subscription), SUBSCRIBED)
        steps.await(SUBSCRIBED)
    }

    override fun message(bytes: ByteArray) {
        toServer.value = bytes
        started(gatt.writeCharacteristic(toServer), WRITTEN)
        steps.await(WRITTEN)
    }

    override fun close() {
        gatt.disconnect()
        // The other phone must see the end of this run before the next one connects.
        Thread.sleep(SETTLE_MILLIS)
        gatt.close()
    }

    companion object {
        private const val CONNECTED = "connection"
        private const val MTU = "MTU"
        private const val SERVICES = "services"
        private const val SUBSCRIBED = "subscription"
        private const val WRITTEN = "write"
        private const val SETTLE_MILLIS = 1000L

        fun connect(context: Context, device: BluetoothDevice, mtu: Int): GattCarrier =
            GattClientCarrier(mtu).also {
                try {
                    it.open(context, device)
                } catch (e: Exception) {
                    it.close()
                    throw e
                }
            }

        /** The first phone that advertises the service. */
        fun find(context: Context, millis: Long): BluetoothDevice {
            val scanner = manager(context).adapter?.bluetoothLeScanner ?: throw IOException("Bluetooth is off")
            val found = LinkedBlockingQueue<Any>()
            val callback = object : ScanCallback() {
                override fun onScanResult(type: Int, result: ScanResult) = found.put(result.device)
                override fun onScanFailed(code: Int) = found.put(code)
            }
            scanner.startScan(
                listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE)).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), callback
            )
            try {
                return when (val first = found.poll(millis, TimeUnit.MILLISECONDS)) {
                    is BluetoothDevice -> first
                    null -> throw IOException("no other phone found in ${millis / 1000} s")
                    else -> throw IOException("the scan failed with code $first")
                }
            } finally {
                scanner.stopScan(callback)
            }
        }
    }
}

@SuppressLint("MissingPermission")
class GattServerCarrier private constructor(private val listener: Listener, private val device: BluetoothDevice) :
    GattCarrier(MAX_MTU) {
    private val steps = Steps()

    override fun message(bytes: ByteArray) {
        listener.toClient.value = bytes
        started(listener.server.notifyCharacteristicChanged(device, listener.toClient, false), NOTIFIED)
        steps.await(NOTIFIED)
    }

    /** The client ends the connection of a good run; after a failed one it may still wait. */
    override fun close() = listener.server.cancelConnection(device)

    /** Advertises, and gives a carrier for each phone that subscribes. */
    class Listener(context: Context) : Closeable {
        private val ready = LinkedBlockingQueue<GattServerCarrier>()
        private val problem = LinkedBlockingQueue<Int>()
        private val added = LinkedBlockingQueue<Int>()

        @Volatile private var current: GattServerCarrier? = null
        internal val toClient = BluetoothGattCharacteristic(
            TO_CLIENT, BluetoothGattCharacteristic.PROPERTY_NOTIFY, BluetoothGattCharacteristic.PERMISSION_READ
        ).apply {
            addDescriptor(BluetoothGattDescriptor(SUBSCRIPTION, BluetoothGattDescriptor.PERMISSION_WRITE))
        }

        private val callback = object : BluetoothGattServerCallback() {
            override fun onServiceAdded(status: Int, service: BluetoothGattService) = added.put(status)

            override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    current = GattServerCarrier(this@Listener, device)
                } else current?.takeIf { it.device == device }?.let {
                    it.steps.add("disconnected", status)
                    current = null
                }
            }

            override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
                of(device)?.granted = mtu
            }

            override fun onDescriptorWriteRequest(
                device: BluetoothDevice, id: Int, descriptor: BluetoothGattDescriptor, prepared: Boolean,
                response: Boolean, offset: Int, value: ByteArray?
            ) {
                of(device)?.let(ready::put)
                if (response) server.sendResponse(device, id, BluetoothGatt.GATT_SUCCESS, offset, value)
            }

            override fun onCharacteristicWriteRequest(
                device: BluetoothDevice, id: Int, written: BluetoothGattCharacteristic, prepared: Boolean,
                response: Boolean, offset: Int, value: ByteArray?
            ) {
                if (value != null) of(device)?.arrived(value)
                if (response) server.sendResponse(device, id, BluetoothGatt.GATT_SUCCESS, offset, value)
            }

            override fun onNotificationSent(device: BluetoothDevice, status: Int) {
                of(device)?.steps?.add(NOTIFIED, status)
            }

            private fun of(device: BluetoothDevice) = current?.takeIf { it.device == device }
        }

        private val advertising = object : AdvertiseCallback() {
            override fun onStartFailure(code: Int) = problem.put(code)
        }
        private val adapter = manager(context).adapter ?: throw IOException("this phone has no Bluetooth")
        private val advertiser = adapter.bluetoothLeAdvertiser ?: throw IOException("Bluetooth is off")
        internal val server: BluetoothGattServer =
            manager(context).openGattServer(context, callback) ?: throw IOException("no GATT server")

        init {
            val service = BluetoothGattService(SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
            service.addCharacteristic(BluetoothGattCharacteristic(
                TO_SERVER, BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                BluetoothGattCharacteristic.PERMISSION_WRITE
            ))
            service.addCharacteristic(toClient)
            started(server.addService(service), "the service")
            val status = added.poll(WAIT_SECONDS, TimeUnit.SECONDS)
            if (status != BluetoothGatt.GATT_SUCCESS) {
                server.close()
                throw IOException("the service was not added, status $status")
            }
            advertiser.startAdvertising(
                AdvertiseSettings.Builder().setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                    .setConnectable(true).setTimeout(0).build(),
                AdvertiseData.Builder().addServiceUuid(ParcelUuid(SERVICE)).build(), advertising
            )
        }

        fun accept(millis: Long): GattCarrier = ready.poll(millis, TimeUnit.MILLISECONDS)
            ?: throw IOException(problem.peek()?.let { "advertising failed with code $it" }
                ?: "no other phone connected in ${millis / 1000} s")

        override fun close() {
            advertiser.stopAdvertising(advertising)
            server.close()
        }
    }

    private companion object {
        const val NOTIFIED = "notification"
        const val MAX_MTU = 517
    }
}
