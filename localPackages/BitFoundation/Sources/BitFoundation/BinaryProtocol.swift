//
// BinaryProtocol.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import struct Foundation.Data
private import BitChatCore
private import BitLogger

/// Implements binary encoding and decoding for BitChat protocol messages
/// by delegating framing, compression, PKCS#7 padding, and per-type admission
/// limits to `BitChatCore`.
/// - Note: All multi-byte values use network byte order (big-endian)
public struct BinaryProtocol {
    public static let v1HeaderSize = 14
    static let v2HeaderSize = 16
    public static let senderIDSize = 8
    public static let recipientIDSize = 8
    public static let signatureSize = 64

    // Field offsets within packet header
    public struct Offsets {
        public static let flags = 11  // After version(1) + type(1) + ttl(1) + timestamp(8)
    }

    public static func headerSize(for version: UInt8) -> Int? {
        switch version {
        case 1: return v1HeaderSize
        case 2: return v2HeaderSize
        default: return nil
        }
    }

    public enum FrameLengthCheck: Equatable {
        case incomplete
        case invalid
        case length(Int)
    }

    /// Inspects a wire-format buffer prefix and computes the expected total
    /// unpadded frame length without decoding or decompressing the payload.
    public static func expectedFrameLength(for data: Data) -> FrameLengthCheck {
        // expected_frame_length never reads past byte 32 (v2 header 16 + sender 8 + recipient 8 + routeCount 1).
        let prefix = data.count <= 33 ? data : Data(data.prefix(33))
        switch BitChatCore.expectedFrameLength(data: prefix) {
        case .incomplete:
            return .incomplete
        case .invalid:
            return .invalid
        case .length(let totalBytes):
            guard let length = Int(exactly: totalBytes), length > 0 else {
                return .invalid
            }
            return .length(length)
        }
    }

    public struct Flags {
        public static let hasRecipient: UInt8 = 0x01
        public static let hasSignature: UInt8 = 0x02
        public static let isCompressed: UInt8 = 0x04
        public static let hasRoute: UInt8 = 0x08
        static let isRSR: UInt8 = 0x10
    }

    // Encode BitchatPacket to binary format
    static func encode(_ packet: BitchatPacket, padding: Bool = true) -> Data? {
        try? BitChatCore.encodePacket(packet: packet.toCorePacket(), padding: padding)
    }

    // Decode binary data to BitchatPacket
    public static func decode(_ data: Data) -> BitchatPacket? {
        do {
            let corePacket = try BitChatCore.decodePacket(data: data)
            return BitchatPacket(corePacket: corePacket)
        } catch let error as BitChatCore.WireError {
            switch error {
            case .PayloadTooLarge(let actual, let limit):
                SecureLogger.warning(
                    "🚫 Payload length \(actual) exceeds cap \(limit)",
                    category: .security
                )
            case .DecompressionRatioExceeded(let declared, let compressed, let maxRatio):
                SecureLogger.warning(
                    "🚫 Impossible compression ratio: \(declared) bytes from \(compressed) (max \(maxRatio)x)",
                    category: .security
                )
            default:
                break
            }
            return nil
        } catch {
            return nil
        }
    }
}
