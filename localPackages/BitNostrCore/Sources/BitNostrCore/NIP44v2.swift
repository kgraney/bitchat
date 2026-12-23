//
// NIP44v2.swift
// BitNostrCore
//
// Spec-compliant NIP-44 v2 authenticated encryption for Nostr interoperability
// (Damus, Amethyst, Primal, 0xchat, and standard NIP-17/NIP-59 clients),
// delegating cryptographic operations to `BitChatCore`.
//
// Reference: https://github.com/nostr-protocol/nips/blob/master/44.md
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitChatCore
import Foundation

public enum NIP44v2 {
    public enum Error: Swift.Error, Equatable, Sendable {
        case invalidKeyLength
        case invalidNonceLength
        case invalidPlaintextLength
        case unsupportedVersion(UInt8)
        case invalidPayload
        case invalidMAC
        case invalidPadding
        case invalidUTF8
        case randomGenerationFailed
    }

    public static let version: UInt8 = 2
    public static let minPlaintextSize = 1
    public static let maxPlaintextSize = 65_535
    public static let minPayloadLength = 99   // 1 version + 32 nonce + 2 len + 32 min pad + 32 mac
    public static let maxPayloadLength = 65_603 // 1 version + 32 nonce + 2 len + 65536 max pad + 32 mac
    public static let minBase64Length = 132
    public static let maxBase64Length = 87_472

    // MARK: - Key Schedule

    /// Derives the 32-byte NIP-44 v2 conversation key using secp256k1 ECDH (x-only)
    /// and `HKDF-Extract(salt: "nip44-v2", ikm: sharedX)`.
    public static func conversationKey(
        privateKey: Data,
        peerXOnlyPublicKey: Data
    ) throws -> Data {
        do {
            return try BitChatCore.nostrNip44ConversationKey(
                privateKey: privateKey,
                peerXonlyPubkey: peerXOnlyPublicKey
            )
        } catch let error as BitChatCore.NostrError {
            throw mapError(error)
        }
    }

    // MARK: - Padding (NIP-44 exact formula)

    public static func calcPaddedLength(_ unpaddedLength: Int) throws -> Int {
        guard unpaddedLength >= minPlaintextSize, unpaddedLength <= maxPlaintextSize else {
            throw Error.invalidPlaintextLength
        }
        if unpaddedLength <= 32 {
            return 32
        }
        let nextPower = 1 << (Int(floor(log2(Double(unpaddedLength - 1)))) + 1)
        let chunk = nextPower <= 256 ? 32 : nextPower / 8
        return chunk * (((unpaddedLength - 1) / chunk) + 1)
    }

    // MARK: - Encrypt & Decrypt

    public static func encrypt(
        plaintext: String,
        conversationKey: Data,
        nonce providedNonce: Data? = nil
    ) throws -> String {
        do {
            if let providedNonce {
                return try BitChatCore.nostrNip44EncryptWithNonce(
                    plaintext: plaintext,
                    conversationKey: conversationKey,
                    nonce: providedNonce
                )
            }
            return try BitChatCore.nostrNip44Encrypt(
                plaintext: plaintext,
                conversationKey: conversationKey
            )
        } catch let error as BitChatCore.NostrError {
            throw mapError(error)
        }
    }

    public static func decrypt(
        payload: String,
        conversationKey: Data
    ) throws -> String {
        do {
            return try BitChatCore.nostrNip44Decrypt(
                payload: payload,
                conversationKey: conversationKey
            )
        } catch let error as BitChatCore.NostrError {
            throw mapError(error)
        }
    }

    /// Cheap syntactic probe: returns true when `ciphertext` looks like a standard
    /// NIP-44 v2 Base64 payload (starts with version byte 0x02 → Base64 prefix 'A' + [g-v])
    /// and NOT a legacy BitChat `v2:` payload.
    public static func isLikelyNIP44v2Payload(_ ciphertext: String) -> Bool {
        guard !ciphertext.hasPrefix("v2:"),
              !ciphertext.hasPrefix("#"),
              ciphertext.utf8.count >= minBase64Length,
              ciphertext.utf8.count <= maxBase64Length else {
            return false
        }
        // First byte 0x02 -> top 6 bits are 000000 ('A'), next 2 bits are 10 (indices 32..47: 'g'..'v')
        var iter = ciphertext.utf8.makeIterator()
        guard let first = iter.next(), let second = iter.next() else { return false }
        return first == UInt8(ascii: "A") && (second >= UInt8(ascii: "g") && second <= UInt8(ascii: "v"))
    }

    private static func mapError(_ error: BitChatCore.NostrError) -> Error {
        switch error {
        case .InvalidPrivateKey, .InvalidPublicKey:
            return .invalidKeyLength
        case .InvalidNonceLength:
            return .invalidNonceLength
        case .InvalidPlaintextLength:
            return .invalidPlaintextLength
        case .UnsupportedNip44Version(let version):
            return .unsupportedVersion(version)
        case .InvalidMac:
            return .invalidMAC
        case .InvalidPadding:
            return .invalidPadding
        case .InvalidUtf8:
            return .invalidUTF8
        case .CryptographicFailure:
            return .randomGenerationFailed
        default:
            return .invalidPayload
        }
    }
}
