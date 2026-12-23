import BitChatCore
import BitNostrCore
import BitSecp256k1
import Foundation

/// Manages the secp256k1 identity used by BitChat's Nostr relay features,
/// including the proprietary private-envelope transport.
struct NostrIdentity: Codable {
    let privateKey: Data
    let publicKey: Data
    let npub: String // Bech32-encoded public key
    /// Precomputed lowercase hex representation of `publicKey` (32-byte x-only),
    /// stored once at construction instead of re-encoding on every render/lookup.
    let publicKeyHex: String

    private enum CodingKeys: String, CodingKey {
        case privateKey
        case publicKey
        case npub
    }

    /// Memberwise initializer
    init(privateKey: Data, publicKey: Data, npub: String, createdAt _: Date) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.npub = npub
        self.publicKeyHex = publicKey.hexEncodedString()
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let privateKey = try container.decode(Data.self, forKey: .privateKey)
        let publicKey = try container.decode(Data.self, forKey: .publicKey)
        let npub = try container.decode(String.self, forKey: .npub)
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.npub = npub
        self.publicKeyHex = publicKey.hexEncodedString()
    }
    
    /// Generate a new Nostr identity
    static func generate() throws -> NostrIdentity {
        let kp = try BitChatCore.nostrGenerateKeypair()
        guard let privateKey = Data(hexString: kp.privateKeyHex),
              let xOnlyPubkey = Data(hexString: kp.publicKeyHex) else {
            throw NostrError.cryptographicFailure
        }
        let npub = try BitChatCore.nostrEncodeNpub(pubkeyBytes: xOnlyPubkey)

        return NostrIdentity(
            privateKey: privateKey,
            publicKey: xOnlyPubkey, // Store x-only public key
            npub: npub,
            createdAt: Date()
        )
    }

    /// Initialize from existing private key data
    init(privateKeyData: Data) throws {
        guard privateKeyData.count == 32 else {
            throw NostrError.cryptographicFailure
        }
        let pubkeyHex = try BitChatCore.nostrDerivePublicKeyHex(
            privateKeyHex: NostrEventCrypto.lowercaseHex(privateKeyData)
        )
        guard let xOnlyPubkey = Data(hexString: pubkeyHex) else {
            throw NostrError.cryptographicFailure
        }

        self.privateKey = privateKeyData
        self.publicKey = xOnlyPubkey
        self.npub = try BitChatCore.nostrEncodeNpub(pubkeyBytes: xOnlyPubkey)
        self.publicKeyHex = pubkeyHex
    }
    
    /// Get Schnorr signing key for Nostr event signatures
    func schnorrSigningKey() throws -> BitSecp256k1.SchnorrPrivateKey {
        try BitSecp256k1.SchnorrPrivateKey(dataRepresentation: privateKey)
    }
}
