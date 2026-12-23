//
// NostrEventCrypto.swift
// BitNostrCore
//
// Shared NIP-01 canonical JSON hashing, BIP-340 Schnorr verification,
// NIP-17 / legacy v2 layer decryption, hex utilities, and constant-time
// secret zeroization shared between the main app and the Notification
// Service Extension (cryptographic primitives delegated to `BitChatCore`).
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitChatCore
#if canImport(Darwin)
import Darwin
#endif
import Foundation

public enum NostrEventCrypto {
    private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)

    // MARK: - Memory Hygiene

    public static func zeroize(_ data: inout Data) {
        let count = data.count
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = memset_s(base, count, 0, count)
        }
    }

    // MARK: - Hex Encoding & Validation

    /// One ASCII hex digit. `nil` for anything that is not `0-9`, `a-f`, or `A-F`.
    @inline(__always)
    public static func hexNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57: return byte &- 48
        case 97...102: return byte &- 87
        case 65...70: return byte &- 55
        default: return nil
        }
    }

    public static func hexData(_ hex: String) -> Data? {
        let utf8 = hex.utf8
        guard utf8.count & 1 == 0 else { return nil }
        var out = Data()
        out.reserveCapacity(utf8.count / 2)
        var pending: UInt8?
        for byte in utf8 {
            guard let nibble = hexNibble(byte) else { return nil }
            if let high = pending {
                out.append(high &<< 4 | nibble)
                pending = nil
            } else {
                pending = nibble
            }
        }
        return out
    }

    public static func lowercaseHex(_ bytes: some Sequence<UInt8>) -> String {
        let source = Array(bytes)
        guard !source.isEmpty else { return "" }
        return String(unsafeUninitializedCapacity: source.count * 2) { buffer in
            var idx = 0
            for byte in source {
                buffer[idx] = hexDigits[Int(byte >> 4)]
                buffer[idx + 1] = hexDigits[Int(byte & 0x0F)]
                idx += 2
            }
            return idx
        }
    }

    /// Returns true iff every byte is lowercase ASCII hex (`0-9`, `a-f`).
    @inline(__always)
    public static func isLowercaseHex(_ value: String) -> Bool {
        for byte in value.utf8 {
            let isDigit = byte >= 0x30 && byte <= 0x39
            let isLowerAlpha = byte >= 0x61 && byte <= 0x66
            if !isDigit && !isLowerAlpha {
                return false
            }
        }
        return true
    }

    @inline(__always)
    public static func isLowercaseHex(_ value: String, expectedUTF8Count: Int) -> Bool {
        guard value.utf8.count == expectedUTF8Count else { return false }
        return isLowercaseHex(value)
    }

    // MARK: - Tag Bounds

    public static func isWithinInboundTagLimits(
        _ tags: [[String]],
        maxTags: Int,
        maxTagValues: Int,
        maxTagValueBytes: Int
    ) -> Bool {
        guard tags.count <= maxTags else { return false }
        for tag in tags {
            guard tag.count <= maxTagValues,
                  tag.allSatisfy({ $0.utf8.count <= maxTagValueBytes }) else {
                return false
            }
        }
        return true
    }

    // MARK: - NIP-01 Event ID Hashing & Schnorr Verification

    /// Computes the canonical NIP-01 SHA-256 event ID over
    /// `[0,<pubkey>,<created_at>,<kind>,<tags>,<content>]` via `BitChatCore`.
    public static func computeEventID(
        pubkey: String,
        createdAt: Int,
        kind: Int,
        tags: [[String]],
        content: String
    ) -> (idHex: String, digest: Data) {
        let coreEvent = BitChatCore.NostrEvent(
            id: "",
            pubkey: pubkey,
            createdAt: Int64(createdAt),
            kind: UInt32(clamping: kind),
            tags: tags,
            content: content,
            sig: nil
        )
        let idHex = (try? BitChatCore.nostrComputeEventId(event: coreEvent)) ?? ""
        return (idHex, hexData(idHex) ?? Data())
    }

    public static func verifyEventSignature(
        idHex: String,
        pubkeyHex: String,
        pubkeyData: Data,
        createdAt: Int,
        kind: Int,
        tags: [[String]],
        content: String,
        signatureData: Data
    ) -> Bool {
        guard let eventKind = UInt32(exactly: kind),
              isLowercaseHex(idHex, expectedUTF8Count: 64),
              isLowercaseHex(pubkeyHex, expectedUTF8Count: 64),
              let parsedPubkeyData = hexData(pubkeyHex),
              pubkeyData.count == 32,
              parsedPubkeyData == pubkeyData,
              signatureData.count == 64 else {
            return false
        }

        let coreEvent = BitChatCore.NostrEvent(
            id: idHex,
            pubkey: pubkeyHex,
            createdAt: Int64(createdAt),
            kind: eventKind,
            tags: tags,
            content: content,
            sig: lowercaseHex(signatureData)
        )
        return BitChatCore.nostrVerifyEventSignature(event: coreEvent)
    }

    // MARK: - NIP-17 / BitChat Legacy v2 Decryption

    public static func decryptNIP17Layer(
        ciphertext: String,
        recipientPrivateKey: Data,
        senderPubkeyData: Data
    ) -> String? {
        if ciphertext.hasPrefix("v2:") {
            return decryptBitChatLegacyV2(
                ciphertext: ciphertext,
                recipientPrivateKey: recipientPrivateKey,
                senderPubkeyData: senderPubkeyData
            )
        }
        guard var convKey = try? NIP44v2.conversationKey(
            privateKey: recipientPrivateKey,
            peerXOnlyPublicKey: senderPubkeyData
        ) else {
            return nil
        }
        defer { zeroize(&convKey) }
        return try? NIP44v2.decrypt(payload: ciphertext, conversationKey: convKey)
    }

    public static func decryptBitChatLegacyV2(
        ciphertext: String,
        recipientPrivateKey: Data,
        senderPubkeyData: Data
    ) -> String? {
        try? BitChatCore.nostrDecryptLegacyV2(
            ciphertext: ciphertext,
            recipientPrivateKey: recipientPrivateKey,
            senderXonlyPubkey: senderPubkeyData
        )
    }
}
