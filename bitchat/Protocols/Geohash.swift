import BitChatCore
import Foundation

/// Lightweight Geohash codec delegating to `BitChatCore`.
enum Geohash {
    /// Validates a geohash string at any channel precision (1-12 characters).
    static func isValidGeohash(_ geohash: String) -> Bool {
        BitChatCore.geohashIsValid(geohash: geohash)
    }

    /// Encodes the provided coordinates into a geohash string.
    /// Values with `precision <= 0` return an empty string.
    static func encode(latitude: Double, longitude: Double, precision: Int) -> String {
        guard precision > 0, let prec = UInt32(exactly: precision) else { return "" }
        let lat = latitude.isNaN ? 90.0 : latitude
        let lon = longitude.isNaN ? 180.0 : longitude
        return BitChatCore.geohashEncode(latitude: lat, longitude: lon, precision: prec)
    }

    /// Decodes a geohash into the center latitude/longitude of its bounding box.
    static func decodeCenter(_ geohash: String) -> (lat: Double, lon: Double) {
        let center = BitChatCore.geohashDecodeCenter(geohash: geohash)
        return (center.lat, center.lon)
    }

    /// Decodes a geohash into its latitude and longitude bounds.
    static func decodeBounds(_ geohash: String) -> (latMin: Double, latMax: Double, lonMin: Double, lonMax: Double) {
        let bounds = BitChatCore.geohashDecodeBounds(geohash: geohash)
        return (bounds.latMin, bounds.latMax, bounds.lonMin, bounds.lonMax)
    }

    /// Returns all neighboring geohash cells at the same precision
    /// (N, NE, E, SE, S, SW, W, NW order, omitting out-of-range polar cells).
    static func neighbors(of geohash: String) -> [String] {
        BitChatCore.geohashNeighbors(geohash: geohash)
    }
}
