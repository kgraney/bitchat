import BitChatCore
import Foundation

/// Bech32 encoding for Nostr delegating to `BitChatCore`.
public enum Bech32 {
    public static func encode(hrp: String, data: Data) throws -> String {
        do {
            return try BitChatCore.nostrBech32Encode(hrp: hrp, data: data)
        } catch let error as BitChatCore.NostrError {
            throw mapError(error)
        }
    }

    public static func decode(_ bech32String: String) throws -> (hrp: String, data: Data) {
        do {
            let decoded = try BitChatCore.nostrBech32Decode(encoded: bech32String)
            return (hrp: decoded.hrp, data: decoded.data)
        } catch let error as BitChatCore.NostrError {
            throw mapError(error)
        }
    }

    public enum Bech32Error: Error, Sendable, Equatable {
        case invalidFormat
        case invalidCharacter
        case invalidChecksum
    }

    private static func mapError(_ error: BitChatCore.NostrError) -> Bech32Error {
        guard case .InvalidBech32(let reason) = error else {
            return .invalidFormat
        }
        if reason.contains("checksum") {
            return .invalidChecksum
        }
        if reason.contains("character") || reason.contains("ASCII") {
            return .invalidCharacter
        }
        return .invalidFormat
    }
}
