//
// NoiseReplayWindowTests.swift
// bitchatTests
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import CryptoKit
import Foundation
import Testing

@testable import bitchat

/// Verifies the 1,024-packet RFC 6479 sliding replay window enforced by
/// `NoiseSession` (backed by `BitChatCore.NoiseSession`) across replays,
/// out-of-order late arrivals, window-edge evictions, and circular ring wraparound.
@Suite("Noise Replay Window Tests")
struct NoiseReplayWindowTests {
    private static let windowSize = 1024

    private func makeEstablishedPair() throws -> (sender: NoiseSession, receiver: NoiseSession) {
        let keychain = MockKeychain()
        let aliceKey = Curve25519.KeyAgreement.PrivateKey()
        let bobKey = Curve25519.KeyAgreement.PrivateKey()
        let sender = NoiseSession(
            peerID: PeerID(publicKey: bobKey.publicKey.rawRepresentation),
            role: .initiator,
            keychain: keychain,
            localStaticKey: aliceKey
        )
        let receiver = NoiseSession(
            peerID: PeerID(publicKey: aliceKey.publicKey.rawRepresentation),
            role: .responder,
            keychain: keychain,
            localStaticKey: bobKey
        )
        let m1 = try sender.startHandshake()
        let m2 = try #require(try receiver.processHandshakeMessage(m1))
        let m3 = try #require(try sender.processHandshakeMessage(m2))
        _ = try receiver.processHandshakeMessage(m3)
        return (sender, receiver)
    }

    private enum DeliveryResult: Equatable {
        case accepted(Data)
        case replay
        case otherError
    }

    private func deliver(_ ciphertext: Data, to receiver: NoiseSession) -> DeliveryResult {
        do {
            return .accepted(try receiver.decrypt(ciphertext))
        } catch NoiseError.replayDetected {
            return .replay
        } catch {
            return .otherError
        }
    }

    @Test("A replay of the previous nonce is rejected once the window has advanced")
    func replayOfPreviousNonceIsRejected() throws {
        let (sender, receiver) = try makeEstablishedPair()
        let first = try sender.encrypt(Data("msg-0".utf8))
        let second = try sender.encrypt(Data("msg-1".utf8))

        #expect(deliver(first, to: receiver) == .accepted(Data("msg-0".utf8)))
        #expect(deliver(second, to: receiver) == .accepted(Data("msg-1".utf8)))
        #expect(deliver(first, to: receiver) == .replay)
    }

    @Test("Every nonce is rejected on replay at every offset in the window")
    func replayIsRejectedAtEveryOffset() throws {
        let (sender, receiver) = try makeEstablishedPair()
        let total = 1100
        let payloads = try (0..<total).map { try sender.encrypt(Data("msg-\($0)".utf8)) }

        for (i, payload) in payloads.enumerated() {
            #expect(deliver(payload, to: receiver) == .accepted(Data("msg-\(i)".utf8)))
        }

        let acceptedAgain = payloads.indices.filter { deliver(payloads[$0], to: receiver) != .replay }
        #expect(acceptedAgain.isEmpty, "nonces accepted a second time: \(acceptedAgain)")
    }

    @Test(
        "A never-seen nonce that arrives late is accepted once, then rejected",
        arguments: Array(1...40) + [63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 1000, 1022, 1023]
    )
    func lateArrivalInsideWindowIsAcceptedOnce(offset: Int) throws {
        let (sender, receiver) = try makeEstablishedPair()
        let count = offset + 1
        let plaintexts = (0..<count).map { Data("late-\($0)".utf8) }
        let ciphertexts = try plaintexts.map { try sender.encrypt($0) }

        // Deliver the newest message first to advance the window, then deliver nonce 0 late.
        #expect(deliver(ciphertexts[offset], to: receiver) == .accepted(plaintexts[offset]))
        #expect(deliver(ciphertexts[0], to: receiver) == .accepted(plaintexts[0]))
        #expect(deliver(ciphertexts[0], to: receiver) == .replay)
    }

    @Test("A nonce at or beyond the 1024-packet window edge is rejected")
    func nonceAtWindowBoundaryIsRejected() throws {
        let (sender, receiver) = try makeEstablishedPair()
        let ciphertexts = try (0...Self.windowSize).map { try sender.encrypt(Data("edge-\($0)".utf8)) }

        // Deliver nonce 1024 first; nonce 0 is now 1024 behind (outside window), nonce 1 is 1023 behind (inside).
        #expect(deliver(ciphertexts[Self.windowSize], to: receiver) == .accepted(Data("edge-\(Self.windowSize)".utf8)))
        #expect(deliver(ciphertexts[0], to: receiver) == .replay)
        #expect(deliver(ciphertexts[1], to: receiver) == .accepted(Data("edge-1".utf8)))
        #expect(deliver(ciphertexts[1], to: receiver) == .replay)
    }

    @Test("Advancing across 2048-nonce ring wraparound clears stale slots cleanly")
    func ringWraparoundClearsStaleBits() throws {
        let (sender, receiver) = try makeEstablishedPair()
        let count = 2100
        let ciphertexts = try (0..<count).map { try sender.encrypt(Data("wrap-\($0)".utf8)) }

        #expect(deliver(ciphertexts[0], to: receiver) == .accepted(Data("wrap-0".utf8)))
        #expect(deliver(ciphertexts[2048], to: receiver) == .accepted(Data("wrap-2048".utf8)))
        #expect(deliver(ciphertexts[2048], to: receiver) == .replay)
        // Nonce 1025 is 1023 behind 2048 (unseen, inside window); nonce 1024 is outside window.
        #expect(deliver(ciphertexts[1024], to: receiver) == .replay)
        #expect(deliver(ciphertexts[1025], to: receiver) == .accepted(Data("wrap-1025".utf8)))
        #expect(deliver(ciphertexts[1025], to: receiver) == .replay)
    }
}
