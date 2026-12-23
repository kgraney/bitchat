import BitChatCore
import BitFoundation
import Foundation

// MARK: - BitChat-over-Nostr Adapter

struct NostrEmbeddedBitChat {
    /// Build a `bitchat1:` base64url-encoded BitChat packet carrying a private message for Nostr DMs.
    static func encodePMForNostr(content: String, messageID: String, recipientPeerID: PeerID, senderPeerID: PeerID, timestamp: Date = Date()) -> String? {
        if recipientPeerID.isGeoDM {
            return encodePMForNostrNoRecipient(content: content, messageID: messageID, timestamp: timestamp)
        }
        guard !messageID.isEmpty,
              let milliseconds = UInt64(exactly: (timestamp.timeIntervalSince1970 * 1000).rounded(.down)) else {
            return nil
        }
        let allowExtended = PrivateMessagePacket.allowsExtendedEncodingOverNostr(content)
        let recipientID = normalizeRecipientPeerID(recipientPeerID)
        return try? BitChatCore.nostrEncodePmEmbedded(
            content: content,
            messageId: messageID,
            recipientPeerIdHex: recipientID.id,
            senderPeerIdHex: senderPeerID.id,
            timestampMillis: milliseconds,
            allowExtendedContent: allowExtended
        )
    }

    /// Build a `bitchat1:` base64url-encoded BitChat packet carrying a delivery/read ack for Nostr DMs.
    static func encodeAckForNostr(type: NoisePayloadType, messageID: String, recipientPeerID: PeerID, senderPeerID: PeerID) -> String? {
        if recipientPeerID.isGeoDM {
            return encodeAckForNostrNoRecipient(type: type, messageID: messageID)
        }
        guard type == .delivered || type == .readReceipt else { return nil }
        let recipientID = normalizeRecipientPeerID(recipientPeerID)
        return try? BitChatCore.nostrEncodeAckEmbedded(
            ackType: type.toCore(),
            messageId: messageID,
            recipientPeerIdHex: recipientID.id,
            senderPeerIdHex: senderPeerID.id,
            timestampMillis: UInt64(Date().timeIntervalSince1970 * 1000)
        )
    }

    /// Build a `bitchat1:` ACK (delivered/read) without an embedded recipient peer ID (geohash DMs).
    static func encodeAckForNostrNoRecipient(type: NoisePayloadType, messageID: String) -> String? {
        guard type == .delivered || type == .readReceipt else { return nil }
        return try? BitChatCore.nostrEncodeAckEmbeddedNoRecipient(
            ackType: type.toCore(),
            messageId: messageID,
            timestampMillis: UInt64(Date().timeIntervalSince1970 * 1000)
        )
    }

    /// Build a `bitchat1:` payload without an embedded recipient peer ID (used for geohash DMs).
    static func encodePMForNostrNoRecipient(content: String, messageID: String, timestamp: Date = Date()) -> String? {
        guard !messageID.isEmpty,
              let milliseconds = UInt64(exactly: (timestamp.timeIntervalSince1970 * 1000).rounded(.down)) else {
            return nil
        }
        let allowExtended = PrivateMessagePacket.allowsExtendedEncodingOverNostr(content)
        return try? BitChatCore.nostrEncodePmEmbeddedNoRecipient(
            content: content,
            messageId: messageID,
            timestampMillis: milliseconds,
            allowExtendedContent: allowExtended
        )
    }

    /// Build a `bitchat1:` base64url-encoded BitChat packet carrying a signed group
    /// invite or key-rotation state payload over Nostr DMs.
    static func encodeGroupStateForNostr(
        type: NoisePayloadType,
        payload rawPayload: Data,
        recipientPeerID: PeerID,
        senderPeerID: PeerID
    ) -> String? {
        guard type == .groupInvite || type == .groupKeyUpdate else { return nil }

        var payload = Data([type.rawValue])
        payload.append(rawPayload)

        let recipientID = normalizeRecipientPeerID(recipientPeerID)
        let packet = BitFoundation.BitchatPacket(
            type: MessageType.noiseEncrypted.rawValue,
            senderID: Data(hexString: senderPeerID.id) ?? Data(),
            recipientID: Data(hexString: recipientID.id),
            timestamp: UInt64(Date().timeIntervalSince1970 * 1000),
            payload: payload,
            signature: nil,
            ttl: 7
        )
        guard let data = packet.toBinaryData() else { return nil }
        return "bitchat1:" + Base64URLCoding.encode(data)
    }

    /// Build a `bitchat1:` base64url-encoded BitChat packet carrying an already-sealed
    /// ChaCha20-Poly1305 group message envelope (`MessageType.groupMessage`) over Nostr.
    static func encodeGroupMessageForNostr(
        payload: Data,
        recipientPeerID: PeerID,
        senderPeerID: PeerID
    ) -> String? {
        let recipientID = normalizeRecipientPeerID(recipientPeerID)
        let packet = BitFoundation.BitchatPacket(
            type: MessageType.groupMessage.rawValue,
            senderID: Data(hexString: senderPeerID.id) ?? Data(),
            recipientID: Data(hexString: recipientID.id),
            timestamp: UInt64(Date().timeIntervalSince1970 * 1000),
            payload: payload,
            signature: nil,
            ttl: 7
        )
        guard let data = packet.toBinaryData() else { return nil }
        return "bitchat1:" + Base64URLCoding.encode(data)
    }

    private static func normalizeRecipientPeerID(_ recipientPeerID: PeerID) -> PeerID {
        if let maybeData = Data(hexString: recipientPeerID.id) {
            if maybeData.count == 32 {
                // Treat as Noise static public key; derive peerID from fingerprint
                return PeerID(publicKey: maybeData)
            } else if maybeData.count == 8 {
                // Already an 8-byte peer ID
                return recipientPeerID
            }
        }
        // Fallback: return as-is (expecting 16 hex chars) – caller should pass a valid peer ID
        return recipientPeerID
    }
}
