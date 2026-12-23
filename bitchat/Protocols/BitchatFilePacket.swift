//
// BitchatFilePacket.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitChatCore
import BitFoundation
import Foundation

/// TLV payload for Bluetooth mesh file transfers (voice notes, images, generic files).
/// Mirrors the Android client specification to ensure cross-platform interoperability.
struct BitchatFilePacket {
    var fileName: String?
    var fileSize: UInt64?
    var mimeType: String?
    var content: Data

    /// Zero-allocation preflight check matching `encode()` validation rules.
    var canEncode: Bool {
        let resolvedSize = fileSize ?? UInt64(content.count)
        guard resolvedSize <= UInt64(UInt32.max) else { return false }
        guard resolvedSize <= UInt64(FileTransferLimits.maxPayloadBytes) else { return false }
        guard content.count <= Int(UInt32.max) else { return false }
        return FileTransferLimits.isValidPayload(content.count)
    }

    /// Encodes the packet using v2 canonical TLVs via `BitChatCore`.
    /// Returns `nil` when fields exceed protocol limits.
    func encode() -> Data? {
        guard canEncode else { return nil }
        let core = BitChatCore.FilePacket(
            fileName: fileName,
            fileSize: fileSize,
            mimeType: mimeType,
            content: content
        )
        return try? BitChatCore.encodeFilePacket(packet: core)
    }

    /// Decodes TLV payloads via `BitChatCore`, tolerating legacy encodings
    /// (`FILE_SIZE` len=8, `CONTENT` len=2).
    static func decode(_ data: Data) -> BitchatFilePacket? {
        guard let decoded = try? BitChatCore.decodeFilePacket(data: data) else {
            return nil
        }
        return BitchatFilePacket(
            fileName: decoded.fileName,
            fileSize: decoded.fileSize ?? UInt64(decoded.content.count),
            mimeType: decoded.mimeType,
            content: decoded.content
        )
    }
}

/// Wire-compatible identity for private media exchanged by clients using the
/// current iOS entropy-bearing filenames, without extending the deployed file
/// TLV. Android clients reject unknown file tags, so eligible senders and
/// receivers derive the receipt key from fields already on the wire.
///
/// Locally-created image and voice-note filenames contain a UUID or live-voice
/// burst ID. Including the normalized direction keeps a reused filename
/// distinct across chats while allowing short and full Noise-key peer IDs to
/// converge. Android and older-iOS timestamp-only names remain ineligible and
/// retain their legacy random local IDs (transfer-compatible, no receipts).
enum PrivateMediaMessageIdentity {
    private static let domain = Data("bitchat-private-media-message-v1".utf8)
    private static let idPrefix = "media-"
    private static let digestHexLength = 32

    static func isStableID(_ candidate: String) -> Bool {
        guard candidate.hasPrefix(idPrefix) else { return false }
        let digest = candidate.dropFirst(idPrefix.count)
        guard digest.utf8.count == digestHexLength else { return false }
        return digest.utf8.allSatisfy { byte in
            (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
                || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(byte)
        }
    }

    static func stableID(
        senderPeerID: PeerID,
        recipientPeerID: PeerID,
        fileName: String?
    ) -> String? {
        guard let fileName, !fileName.isEmpty else { return nil }
        let leafName = (fileName as NSString).lastPathComponent
        guard leafName == fileName else { return nil }

        let path = leafName as NSString
        let stem = path.deletingPathExtension
        let fileExtension = path.pathExtension.lowercased()
        switch true {
        case stem.hasPrefix("img_"):
            guard fileExtension == "jpg" || fileExtension == "jpeg" else { return nil }
        case stem.hasPrefix("voice_"):
            guard fileExtension == "m4a" else { return nil }
        default:
            return nil
        }
        let entropyToken = stem.split(separator: "_").last.map(String.init)
        let hasUUIDEntropy = entropyToken.flatMap(UUID.init(uuidString:)) != nil
        let voiceBurstID = stem.hasPrefix("voice_")
            ? String(stem.dropFirst("voice_".count))
            : ""
        let hasBurstEntropy = voiceBurstID.count == 16
            && voiceBurstID.allSatisfy(\.isHexDigit)
        guard hasUUIDEntropy || hasBurstEntropy else {
            return nil
        }

        let fields = [
            Data(senderPeerID.toShort().bare.utf8),
            Data(recipientPeerID.toShort().bare.utf8),
            Data(leafName.utf8)
        ]
        var input = domain
        for field in fields {
            guard let length = UInt32(exactly: field.count) else { return nil }
            input.appendBigEndian(length)
            input.append(field)
        }

        return "\(idPrefix)\(input.sha256Hex().prefix(digestHexLength))"
    }

    static func stableID(
        for packet: BitchatFilePacket,
        senderPeerID: PeerID,
        recipientPeerID: PeerID
    ) -> String? {
        stableID(
            senderPeerID: senderPeerID,
            recipientPeerID: recipientPeerID,
            fileName: packet.fileName
        )
    }
}
