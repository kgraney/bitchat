//
// BitchatPacket.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

internal import BitChatCore
import struct Foundation.Data

/// Payload encoding observed on the wire when a packet is decoded by `BinaryProtocol`.
///
/// Signatures cover a canonical re-encoding of the packet, and relays re-encode on
/// TTL decrement. DEFLATE output is encoder-specific (Apple `Compression` vs.
/// `java.util.zip.Deflater` on Android vs. Rust `miniz`), and clients can also
/// disagree on whether to compress a payload, so retaining the received encoding
/// lets verification and relay reproduce the exact bytes the originator signed.
enum WirePayloadEncoding: Sendable {
    case uncompressed
    case compressed(Data)
}

/// The core packet structure for all BitChat protocol messages.
/// Encapsulates all data needed for routing through the mesh network,
/// including TTL for hop limiting and optional encryption.
/// - Note: Packets larger than BLE MTU (512 bytes) are automatically fragmented
public struct BitchatPacket: Codable, Sendable {
    public let version: UInt8
    public let type: UInt8
    public let senderID: Data
    public let recipientID: Data?
    public let timestamp: UInt64
    public let payload: Data
    public var signature: Data?
    public var ttl: UInt8
    public var route: [Data]?
    public var isRSR: Bool
    /// Received wire payload encoding set by `BinaryProtocol.decode`. Excluded
    /// from `Codable` and public `init`; `payload` and `version` are immutable,
    /// so a decoded packet's `wirePayload` always matches both.
    let wirePayload: WirePayloadEncoding?

    enum CodingKeys: String, CodingKey {
        case version
        case type
        case senderID
        case recipientID
        case timestamp
        case payload
        case signature
        case ttl
        case route
        case isRSR
    }

    public init(type: UInt8, senderID: Data, recipientID: Data?, timestamp: UInt64, payload: Data, signature: Data?, ttl: UInt8, version: UInt8 = 1, route: [Data]? = nil, isRSR: Bool = false) {
        self.init(
            type: type,
            senderID: senderID,
            recipientID: recipientID,
            timestamp: timestamp,
            payload: payload,
            signature: signature,
            ttl: ttl,
            version: version,
            route: route,
            isRSR: isRSR,
            wirePayload: nil
        )
    }

    init(
        type: UInt8,
        senderID: Data,
        recipientID: Data?,
        timestamp: UInt64,
        payload: Data,
        signature: Data?,
        ttl: UInt8,
        version: UInt8 = 1,
        route: [Data]? = nil,
        isRSR: Bool = false,
        wirePayload: WirePayloadEncoding?
    ) {
        self.version = version
        self.type = type
        self.senderID = senderID
        self.recipientID = recipientID
        self.timestamp = timestamp
        self.payload = payload
        self.signature = signature
        self.ttl = ttl
        self.route = route
        self.isRSR = isRSR
        self.wirePayload = wirePayload
    }

    init(corePacket: BitChatCore.BitchatPacket) {
        let mappedWirePayload: WirePayloadEncoding? = switch corePacket.wirePayload {
        case .uncompressed:
            .uncompressed
        case .compressed(let bytes):
            .compressed(bytes)
        case .none:
            nil
        }
        self.init(
            type: corePacket.packetType,
            senderID: corePacket.senderId,
            recipientID: corePacket.recipientId,
            timestamp: corePacket.timestamp,
            payload: corePacket.payload,
            signature: corePacket.signature,
            ttl: corePacket.ttl,
            version: corePacket.version,
            route: corePacket.route,
            isRSR: corePacket.isRsr,
            wirePayload: mappedWirePayload
        )
    }

    func toCorePacket() -> BitChatCore.BitchatPacket {
        let mappedWirePayload: BitChatCore.WirePayloadEncoding? = switch wirePayload {
        case .uncompressed:
            .uncompressed
        case .compressed(let bytes):
            .compressed(bytes: bytes)
        case .none:
            nil
        }
        return BitChatCore.BitchatPacket(
            version: version,
            packetType: type,
            senderId: senderID,
            recipientId: recipientID,
            timestamp: timestamp,
            payload: payload,
            signature: signature,
            ttl: ttl,
            route: route,
            isRsr: isRSR,
            wirePayload: mappedWirePayload
        )
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try container.decode(UInt8.self, forKey: .version)
        self.type = try container.decode(UInt8.self, forKey: .type)
        self.senderID = try container.decode(Data.self, forKey: .senderID)
        self.recipientID = try container.decodeIfPresent(Data.self, forKey: .recipientID)
        self.timestamp = try container.decode(UInt64.self, forKey: .timestamp)
        self.payload = try container.decode(Data.self, forKey: .payload)
        self.signature = try container.decodeIfPresent(Data.self, forKey: .signature)
        self.ttl = try container.decode(UInt8.self, forKey: .ttl)
        self.route = try container.decodeIfPresent([Data].self, forKey: .route)
        self.isRSR = try container.decode(Bool.self, forKey: .isRSR)
        self.wirePayload = nil
    }

    /// Total payload bytes retained in memory by this packet, including any
    /// preserved compressed wire stream alongside the decoded `payload`.
    /// Byte-budgeted stores charge this rather than `payload.count` alone.
    public var retainedPayloadBytes: Int {
        switch wirePayload {
        case .compressed(let compressed):
            return payload.count + compressed.count
        case .uncompressed, .none:
            return payload.count
        }
    }

    public func toBinaryData(padding: Bool = true) -> Data? {
        BinaryProtocol.encode(self, padding: padding)
    }

    /// Create binary representation for signing (without signature and TTL fields)
    /// TTL is excluded because it changes during packet relay operations
    public func toBinaryDataForSigning() -> Data? {
        try? BitChatCore.encodePacketForSigning(packet: toCorePacket())
    }

    /// Preimages a verifier accepts. The second, padded like the wire, is what
    /// iOS 2.0.0 and 2.1.0 signed; it exists only for some frame sizes.
    public func signingPreimagesForVerification() -> [Data] {
        (try? BitChatCore.signingPreimagesForVerification(packet: toCorePacket())) ?? []
    }

    /// Sign this packet using a 32-byte Ed25519 signing seed via `BitChatCore`,
    /// preserving any retained wire payload encoding.
    public func signed(withEd25519Seed seed: Data) -> BitchatPacket? {
        guard let coreSigned = try? BitChatCore.cryptoSignPacket(
            packet: toCorePacket(),
            ed25519Seed: seed
        ) else {
            return nil
        }
        var copy = self
        copy.signature = coreSigned.signature
        return copy
    }

    /// Verify this packet's Ed25519 signature via `BitChatCore`, checking all
    /// accepted canonical signing preimages.
    public func verifySignature(ed25519PublicKey publicKey: Data) -> Bool {
        BitChatCore.cryptoVerifyPacketSignature(
            packet: toCorePacket(),
            ed25519PublicKey: publicKey
        )
    }

    public static func from(_ data: Data) -> BitchatPacket? {
        BinaryProtocol.decode(data)
    }
}
