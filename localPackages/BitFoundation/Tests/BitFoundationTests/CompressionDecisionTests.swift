//
// CompressionDecisionTests.swift
// BitFoundationTests
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import Foundation
import Testing
@testable import BitFoundation

/// Verifies compression heuristics and decompression safety enforced by
/// `BinaryProtocol` (backed by `BitChatCore`).
struct CompressionDecisionTests {

    private struct SeededBytes {
        var state: UInt64
        mutating func next() -> UInt8 {
            state ^= state << 13
            state ^= state >> 7
            state ^= state << 17
            return UInt8(truncatingIfNeeded: state >> 24)
        }
    }

    private static func encodedIsCompressed(_ payload: Data, type: MessageType) throws -> Bool {
        let packet = BitchatPacket(
            type: type.rawValue,
            senderID: Data(repeating: 0x5A, count: 8),
            recipientID: nil,
            timestamp: 1_764_460_800_000,
            payload: payload,
            signature: nil,
            ttl: 7,
            version: 2
        )
        let encoded = try #require(BinaryProtocol.encode(packet, padding: false))
        return encoded[BinaryProtocol.Offsets.flags] & BinaryProtocol.Flags.isCompressed != 0
    }

    @Test func headerTablesBeforeHighEntropyBodyAreNotCompressed() throws {
        // Like a JPEG: low-entropy tables up front, then a body with all 256 byte values.
        var headerThenBody = Data(repeating: 0, count: 320)
        headerThenBody.append(Data((0...255).map { UInt8($0) }))
        #expect(try !Self.encodedIsCompressed(headerThenBody, type: .message))
    }

    @Test func largePayloadLimitIs231UniqueBytes() throws {
        // Repeat structured patterns so DEFLATE shrinks when compression is attempted.
        let under = Data((0..<1200).map { UInt8($0 % 230) })
        let at = Data((0..<1200).map { UInt8($0 % 231) })
        #expect(try Self.encodedIsCompressed(under, type: .message))
        #expect(try !Self.encodedIsCompressed(at, type: .message))
    }

    @Test(arguments: [100, 128, 256, 400, 511, 600, 1000])
    func ciphertextIsNeverSentCompressed(size: Int) throws {
        var rng = SeededBytes(state: UInt64(size) &* 0x2545_F491)
        let ciphertextLike = Data((0..<size).map { _ in rng.next() })
        #expect(try !Self.encodedIsCompressed(ciphertextLike, type: .message))
    }

    @Test func decompressRejectsStreamsExceedingClaimedOriginalSize() throws {
        let plaintext = Data(repeating: 0x41, count: 1024)
        let packet = BitchatPacket(
            type: MessageType.message.rawValue,
            senderID: Data(repeating: 0x5A, count: 8),
            recipientID: nil,
            timestamp: 1_764_460_800_000,
            payload: plaintext,
            signature: nil,
            ttl: 7,
            version: 2
        )
        let encoded = try #require(BinaryProtocol.encode(packet, padding: false))
        #expect(encoded[BinaryProtocol.Offsets.flags] & BinaryProtocol.Flags.isCompressed != 0)
        #expect(BinaryProtocol.decode(encoded)?.payload == plaintext)

        // Offset of v2 4-byte originalSize preamble: 16B header + 8B senderID = 24.
        for badOriginalSize: UInt32 in [512, 1023] {
            var tampered = encoded
            var be = badOriginalSize.bigEndian
            withUnsafeBytes(of: &be) { raw in
                tampered.replaceSubrange(24..<28, with: raw)
            }
            #expect(BinaryProtocol.decode(tampered) == nil)
        }
    }
}
