import BitChatCore
import BitFoundation
import Foundation

// MARK: - Protocol TLV Packets

struct AnnouncementPacket {
    let nickname: String
    let noisePublicKey: Data            // Noise static public key (Curve25519.KeyAgreement)
    let signingPublicKey: Data          // Ed25519 public key for signing
    let directNeighbors: [Data]?        // 8-byte peer IDs
    let capabilities: PeerCapabilities? // advertised feature bits; nil when absent (old clients)
    /// Rendezvous geohash cell this peer bridges, when advertising `.bridge`.
    /// Coarse (cell-level) by design; lets mesh-only peers compose correctly
    /// tagged rendezvous events without their own location fix.
    let bridgeGeohash: String?

    init(
        nickname: String,
        noisePublicKey: Data,
        signingPublicKey: Data,
        directNeighbors: [Data]?,
        capabilities: PeerCapabilities? = nil,
        bridgeGeohash: String? = nil
    ) {
        self.nickname = nickname
        self.noisePublicKey = noisePublicKey
        self.signingPublicKey = signingPublicKey
        self.directNeighbors = directNeighbors
        self.capabilities = capabilities
        self.bridgeGeohash = bridgeGeohash
    }

    func toCoreAnnouncement() -> BitChatCore.AnnouncementPacket {
        BitChatCore.AnnouncementPacket(
            nickname: nickname,
            noisePublicKey: noisePublicKey,
            signingPublicKey: signingPublicKey,
            directNeighbors: directNeighbors,
            capabilitiesRaw: capabilities?.rawValue,
            bridgeGeohash: bridgeGeohash,
            unknownTlvs: []
        )
    }

    func encode() -> Data? {
        try? BitChatCore.encodeAnnouncement(packet: toCoreAnnouncement())
    }

    static func decode(from data: Data) -> AnnouncementPacket? {
        guard let decoded = try? BitChatCore.decodeAnnouncement(data: data) else {
            return nil
        }
        return AnnouncementPacket(
            nickname: decoded.nickname,
            noisePublicKey: decoded.noisePublicKey,
            signingPublicKey: decoded.signingPublicKey,
            directNeighbors: decoded.directNeighbors,
            capabilities: decoded.capabilitiesRaw.map(PeerCapabilities.init(rawValue:)),
            bridgeGeohash: decoded.bridgeGeohash
        )
    }
}

/// State that is authoritative only because it is carried inside an
/// established Noise session. Delegates wire TLV encoding/decoding to `BitChatCore`.
struct AuthenticatedPeerStatePacket: Equatable {
    static let currentVersion: UInt8 = 1
    static let signingPublicKeyLength = 32

    let capabilities: PeerCapabilities
    let signingPublicKey: Data

    func encode() -> Data? {
        let core = BitChatCore.AuthenticatedPeerStatePacket(
            capabilitiesRaw: capabilities.rawValue,
            signingPublicKey: signingPublicKey
        )
        return try? BitChatCore.encodeAuthenticatedPeerState(packet: core)
    }

    static func decode(from data: Data) -> AuthenticatedPeerStatePacket? {
        guard let decoded = try? BitChatCore.decodeAuthenticatedPeerState(data: data) else {
            return nil
        }
        return AuthenticatedPeerStatePacket(
            capabilities: PeerCapabilities(rawValue: decoded.capabilitiesRaw),
            signingPublicKey: decoded.signingPublicKey
        )
    }
}

struct PrivateMessagePacket {
    /// Legacy 1-byte content TLV limit (`TLVType.content = 0x01`). Enforced on
    /// BLE mesh and standard text DMs for full backward compatibility with older
    /// BitChat iOS and Android decoders that reject unknown TLV tags.
    static let maxContentUTF8Bytes = 255

    /// Maximum UTF-8 byte length supported by `TLVType.extendedContent` (`0x02`),
    /// used on decode and for Nostr (`bitchat1:`) encrypted remote media markers
    /// (`[bitchat-media:v1:...]`).
    static let maxExtendedContentUTF8Bytes = 16_000

    /// Returns `true` when `content` fits inside the legacy 1-byte `0x01` TLV
    /// supported by every BitChat iOS and Android client (including BLE mesh).
    static func contentFitsOnWire(_ content: String) -> Bool {
        content.utf8.count <= maxContentUTF8Bytes
    }

    /// Returns `true` when `content` is a structured Nostr-only payload eligible
    /// for `0x02` extended TLV encoding over Nostr (`bitchat1:`).
    static func allowsExtendedEncodingOverNostr(_ content: String) -> Bool {
        if EncryptedRemoteMedia.parseMarker(from: content) != nil {
            return true
        }
        return content.hasPrefix("[FAVORITED]:")
            && content.contains(":ed25519=")
            && FriendInvite.parseFavoriteAcceptancePayload(
                content,
                expectedSenderPubkeyHex: nil,
                nickname: ""
            ) != nil
    }

    /// Returns `true` when `content` can be encoded for Nostr (`bitchat1:`):
    /// either within the legacy 255-byte `0x01` limit or as a valid encrypted
    /// remote media marker within `maxExtendedContentUTF8Bytes`.
    static func contentFitsOnNostrWire(_ content: String) -> Bool {
        let byteCount = content.utf8.count
        if byteCount <= maxContentUTF8Bytes {
            return true
        }
        return allowsExtendedEncodingOverNostr(content)
            && byteCount <= maxExtendedContentUTF8Bytes
    }

    let messageID: String
    let content: String

    func encode(allowExtendedContent: Bool = false) -> Data? {
        guard !messageID.isEmpty else { return nil }
        let core = BitChatCore.PrivateMessagePacket(messageId: messageID, content: content)
        return try? BitChatCore.encodePrivateMessage(
            packet: core,
            allowExtendedContent: allowExtendedContent
        )
    }

    static func decode(from data: Data) -> PrivateMessagePacket? {
        guard let decoded = try? BitChatCore.decodePrivateMessage(data: data),
              !decoded.messageId.isEmpty else {
            return nil
        }
        return PrivateMessagePacket(messageID: decoded.messageId, content: decoded.content)
    }
}
