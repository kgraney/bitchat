//
// NoisePayload.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitChatCore
import Foundation

extension NoisePayloadType {
    func toCore() -> BitChatCore.NoisePayloadType {
        switch self {
        case .privateMessage: return .privateMessage
        case .readReceipt: return .readReceipt
        case .delivered: return .delivered
        case .groupInvite: return .groupInvite
        case .groupKeyUpdate: return .groupKeyUpdate
        case .voiceFrame: return .voiceFrame
        case .privateFile: return .privateFile
        case .authenticatedPeerState: return .authenticatedPeerState
        case .nostrRouteExchange: return .nostrRouteExchange
        case .uwbHandshake: return .uwbHandshake
        case .wifiBulkOffer: return .wifiBulkOffer
        case .wifiBulkAccept: return .wifiBulkAccept
        case .verifyChallenge: return .verifyChallenge
        case .verifyResponse: return .verifyResponse
        case .vouch: return .vouch
        }
    }

    init(core: BitChatCore.NoisePayloadType) {
        switch core {
        case .privateMessage: self = .privateMessage
        case .readReceipt: self = .readReceipt
        case .delivered: self = .delivered
        case .groupInvite: self = .groupInvite
        case .groupKeyUpdate: self = .groupKeyUpdate
        case .voiceFrame: self = .voiceFrame
        case .privateFile: self = .privateFile
        case .authenticatedPeerState: self = .authenticatedPeerState
        case .nostrRouteExchange: self = .nostrRouteExchange
        case .uwbHandshake: self = .uwbHandshake
        case .wifiBulkOffer: self = .wifiBulkOffer
        case .wifiBulkAccept: self = .wifiBulkAccept
        case .verifyChallenge: self = .verifyChallenge
        case .verifyResponse: self = .verifyResponse
        case .vouch: self = .vouch
        }
    }
}

/// Helper to create typed Noise payloads delegating wire encoding/decoding to `BitChatCore`.
struct NoisePayload {
    let type: NoisePayloadType
    let data: Data

    /// Encode payload with type prefix
    func encode() -> Data {
        BitChatCore.encodeNoisePayload(
            payload: BitChatCore.NoisePayload(payloadType: type.toCore(), data: data)
        )
    }

    /// Decode payload from data
    static func decode(_ data: Data) -> NoisePayload? {
        guard let decoded = try? BitChatCore.decodeNoisePayload(data: data) else {
            return nil
        }
        return NoisePayload(type: NoisePayloadType(core: decoded.payloadType), data: decoded.data)
    }
}
