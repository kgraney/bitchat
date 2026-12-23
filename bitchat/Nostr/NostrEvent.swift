import BitChatCore
import BitNostrCore
import BitSecp256k1
import Foundation

/// Nostr Event structure
struct NostrEvent: Codable, Sendable {
    var id: String
    let pubkey: String
    let created_at: Int
    let kind: Int
    let tags: [[String]]
    let content: String
    var sig: String?
    
    init(
        pubkey: String,
        createdAt: Date,
        kind: NostrProtocol.EventKind,
        tags: [[String]],
        content: String
    ) {
        self.pubkey = pubkey
        self.created_at = Int(createdAt.timeIntervalSince1970)
        self.kind = kind.rawValue
        self.tags = tags
        self.content = content
        self.sig = nil
        self.id = "" // Will be set during signing
    }

    init(coreEvent: BitChatCore.NostrEvent) {
        self.id = coreEvent.id
        self.pubkey = coreEvent.pubkey
        self.created_at = Int(coreEvent.createdAt)
        self.kind = Int(coreEvent.kind)
        self.tags = coreEvent.tags
        self.content = coreEvent.content
        self.sig = coreEvent.sig
    }
    
    init(from dict: [String: Any]) throws {
        guard let pubkey = dict["pubkey"] as? String,
              let createdAt = dict["created_at"] as? Int,
              let kind = dict["kind"] as? Int,
              let tags = dict["tags"] as? [[String]],
              let content = dict["content"] as? String else {
            throw NostrError.invalidEvent
        }

        guard Self.isWithinInboundTagLimits(tags) else {
            throw NostrError.invalidEvent
        }
        
        self.id = dict["id"] as? String ?? ""
        self.pubkey = pubkey
        self.created_at = createdAt
        self.kind = kind
        self.tags = tags
        self.content = content
        self.sig = dict["sig"] as? String
    }

    /// Bounds untrusted relay tag arrays so attackers cannot force large
    /// allocations or expensive joins on the inbound hot path.
    static func isWithinInboundTagLimits(_ tags: [[String]]) -> Bool {
        NostrEventCrypto.isWithinInboundTagLimits(
            tags,
            maxTags: TransportConfig.nostrMaxEventTags,
            maxTagValues: TransportConfig.nostrMaxEventTagValues,
            maxTagValueBytes: TransportConfig.nostrMaxEventTagValueBytes
        )
    }
    
    /// Returns a copy with its NIP-01 `id` computed and `sig` cleared (used for unsigned NIP-17 rumors).
    func withComputedEventId() throws -> NostrEvent {
        guard let eventKind = UInt32(exactly: kind) else {
            throw NostrError.invalidEvent
        }
        let coreEvent = BitChatCore.NostrEvent(
            id: "",
            pubkey: pubkey,
            createdAt: Int64(created_at),
            kind: eventKind,
            tags: tags,
            content: content,
            sig: nil
        )
        let eventId: String
        do {
            eventId = try BitChatCore.nostrComputeEventId(event: coreEvent)
        } catch {
            throw NostrError.invalidEvent
        }
        var copy = self
        copy.id = eventId
        copy.sig = nil
        return copy
    }

    func sign(with key: BitSecp256k1.SchnorrPrivateKey) throws -> NostrEvent {
        guard let eventKind = UInt32(exactly: kind) else {
            throw NostrError.invalidEvent
        }
        var privateKeyData = key.dataRepresentation
        defer { NostrEventCrypto.zeroize(&privateKeyData) }
        let coreUnsigned = BitChatCore.NostrEvent(
            id: "",
            pubkey: pubkey,
            createdAt: Int64(created_at),
            kind: eventKind,
            tags: tags,
            content: content,
            sig: nil
        )
        let coreSigned: BitChatCore.NostrEvent
        do {
            coreSigned = try BitChatCore.nostrSignEvent(
                event: coreUnsigned,
                privateKeyHex: NostrEventCrypto.lowercaseHex(privateKeyData)
            )
        } catch {
            throw NostrError.cryptographicFailure
        }
        var signed = self
        signed.id = coreSigned.id
        signed.sig = coreSigned.sig
        return signed
    }

    /// Validate that the event ID and Schnorr signature match the content and pubkey.
    /// Returns false when the signature is missing, malformed, non-canonical hex,
    /// or does not verify.
    func isValidSignature() -> Bool {
        guard let sig = sig,
              NostrEventCrypto.isLowercaseHex(id, expectedUTF8Count: 64),
              NostrEventCrypto.isLowercaseHex(pubkey, expectedUTF8Count: 64),
              NostrEventCrypto.isLowercaseHex(sig, expectedUTF8Count: 128),
              let sigData = Data(hexString: sig),
              let pubData = Data(hexString: pubkey),
              sigData.count == 64,
              pubData.count == 32
        else {
            return false
        }

        return NostrEventCrypto.verifyEventSignature(
            idHex: id,
            pubkeyHex: pubkey,
            pubkeyData: pubData,
            createdAt: created_at,
            kind: kind,
            tags: tags,
            content: content,
            signatureData: sigData
        )
    }

    func jsonString() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let data = try encoder.encode(self)
        return String(data: data, encoding: .utf8) ?? ""
    }
}

enum NostrError: Error {
    case invalidPublicKey
    case invalidEvent
    case invalidCiphertext
    case cryptographicFailure
}
