package com.zerotrace.vault.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class GeoDistanceTest {

    @Test
    fun zeroDistanceForIdenticalCoordinates() {
        val meters = GeoDistance.haversineMeters(12.9716, 77.5946, 12.9716, 77.5946)
        assertEquals(0.0, meters, 1e-6)
        val eval = GeoDistance.evaluateGeofence(12.9716, 77.5946, 12.9716, 77.5946, 200.0)
        assertEquals(LocationStatus.VERIFIED, eval.status)
        assertEquals(0, eval.distanceMeters)
    }

    @Test
    fun knownBengaluruDistancesEvaluateVerifiedAndTooFar() {
        val shopLat = 12.9756
        val shopLng = 77.6066

        // ~140m north-east along MG Road
        val nearLat = 12.9765
        val nearLng = 77.6075
        val nearMeters = GeoDistance.haversineMeters(nearLat, nearLng, shopLat, shopLng)
        assertTrue("Expected ~140m, got $nearMeters", nearMeters in 120.0..160.0)
        val nearEval = GeoDistance.evaluateGeofence(nearLat, nearLng, shopLat, shopLng, 200.0)
        assertEquals(LocationStatus.VERIFIED, nearEval.status)
        assertEquals(Math.round(nearMeters).toInt(), nearEval.distanceMeters)

        // ~5km away (Koramangala)
        val farLat = 12.9352
        val farLng = 77.6245
        val farMeters = GeoDistance.haversineMeters(farLat, farLng, shopLat, shopLng)
        assertTrue("Expected ~4.9km, got $farMeters", farMeters in 4_500.0..5_500.0)
        val farEval = GeoDistance.evaluateGeofence(farLat, farLng, shopLat, shopLng, 200.0)
        assertEquals(LocationStatus.TOO_FAR, farEval.status)
        assertEquals(Math.round(farMeters).toInt(), farEval.distanceMeters)
    }

    @Test
    fun boundaryEqualToRadiusIsVerified() {
        val shopLat = 12.9716
        val shopLng = 77.5946
        val targetLat = 12.9736
        val targetLng = 77.5946
        val exactRadius = GeoDistance.haversineMeters(targetLat, targetLng, shopLat, shopLng)

        val atBoundary = GeoDistance.evaluateGeofence(targetLat, targetLng, shopLat, shopLng, exactRadius)
        assertEquals(LocationStatus.VERIFIED, atBoundary.status)

        val outsideBoundary = GeoDistance.evaluateGeofence(
            targetLat,
            targetLng,
            shopLat,
            shopLng,
            exactRadius - 1.0
        )
        assertEquals(LocationStatus.TOO_FAR, outsideBoundary.status)
    }

    @Test
    fun rejectsInvalidOrNonFiniteCoordinatesAndRadius() {
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.haversineMeters(Double.NaN, 77.59, 12.97, 77.59)
        }
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.haversineMeters(12.97, Double.POSITIVE_INFINITY, 12.97, 77.59)
        }
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.haversineMeters(91.0, 77.59, 12.97, 77.59)
        }
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.haversineMeters(-90.1, 77.59, 12.97, 77.59)
        }
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.haversineMeters(12.97, 181.0, 12.97, 77.59)
        }
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.haversineMeters(12.97, -180.1, 12.97, 77.59)
        }
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.evaluateGeofence(12.97, 77.59, 12.97, 77.59, -1.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            GeoDistance.evaluateGeofence(12.97, 77.59, 12.97, 77.59, Double.NaN)
        }
    }
}
