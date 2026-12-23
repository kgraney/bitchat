//
// NoiseSession.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitChatCore
import BitFoundation
import BitLogger
import CryptoKit
import Foundation
import os

enum NoiseRole {
    case initiator
    case responder

    fileprivate func toCore() -> BitChatCore.NoiseRole {
        switch self {
        case .initiator: return .initiator
        case .responder: return .responder
        }
    }
}

enum NoiseError: Error {
    case uninitializedCipher
    case invalidCiphertext
    case handshakeComplete
    case handshakeNotComplete
    case missingLocalStaticKey
    case missingKeys
    case invalidMessage
    case authenticationFailure
    case invalidPublicKey
    case replayDetected
    case nonceExceeded
}

enum NoiseSessionState: Equatable {
    case uninitialized
    case handshaking
    case established
}

enum NoiseSessionError: Error, Equatable {
    case invalidState
    case notEstablished
    case sessionNotFound
    case alreadyEstablished
    case peerIdentityMismatch
}

/// The manager owns the exact attempt's one bounded recovery. Packet handling
/// must not launch its historical second, immediate restart for this failure.
struct NoiseManagedHandshakeFailure: Error {
    let underlying: Error
}

/// Thin Swift facade over `BitChatCore.NoiseSession` (`Noise_XX_25519_ChaChaPoly_SHA256`
/// with 4-byte BE extracted transport nonces and 1024-packet RFC 6479 replay protection).
class NoiseSession: @unchecked Sendable {
    let peerID: PeerID
    let role: NoiseRole
    private var state: NoiseSessionState = .uninitialized
    private var coreSession: BitChatCore.NoiseSession?

    // Lifecycle tracking
    private var sessionStartTime = Date()
    private var lastActivityTime = Date()
    #if DEBUG
    private var debugMessageCountOverride: UInt64?
    #endif

    // Keys
    private let localStaticKey: Curve25519.KeyAgreement.PrivateKey
    private var remoteStaticPublicKey: Curve25519.KeyAgreement.PublicKey?

    // Thread safety: OSAllocatedUnfairLock (~15ns vs ~250-500ns for DispatchQueue.sync(.barrier))
    private let sessionLock = OSAllocatedUnfairLock()

    init(
        peerID: PeerID,
        role: NoiseRole,
        keychain _: KeychainManagerProtocol,
        localStaticKey: Curve25519.KeyAgreement.PrivateKey,
        remoteStaticKey: Curve25519.KeyAgreement.PublicKey? = nil
    ) {
        self.peerID = peerID
        self.role = role
        self.localStaticKey = localStaticKey
        self.remoteStaticPublicKey = remoteStaticKey
    }

    private func makeCoreSession(nowMs: UInt64) throws -> BitChatCore.NoiseSession {
        do {
            return try BitChatCore.NoiseSession.newXx(
                role: role.toCore(),
                localStaticPrivateKey: localStaticKey.rawRepresentation,
                expectedRemotePeerId: nil,
                nowMs: nowMs
            )
        } catch let error as BitChatCore.CryptoError {
            throw Self.mapCryptoError(error)
        }
    }

    private static func nowMillis(for date: Date) -> UInt64 {
        UInt64(max(0, Int64((date.timeIntervalSince1970 * 1000.0).rounded())))
    }

    static func mapCryptoError(_ error: BitChatCore.CryptoError) -> Error {
        switch error {
        case .InvalidState:
            return NoiseSessionError.invalidState
        case .NotEstablished:
            return NoiseSessionError.notEstablished
        case .PeerIdentityMismatch:
            return NoiseSessionError.peerIdentityMismatch
        case .SessionExpired:
            return NoiseSecurityError.sessionExpired
        case .SessionExhausted:
            return NoiseSecurityError.sessionExhausted
        case .MessageTooLarge:
            return NoiseSecurityError.messageTooLarge
        case .ReplayDetected:
            return NoiseError.replayDetected
        case .InvalidCiphertext:
            return NoiseError.invalidCiphertext
        case .NonceExceeded:
            return NoiseError.nonceExceeded
        case .DecryptionFailed:
            return NoiseError.authenticationFailure
        case .WeakPublicKey, .InvalidKeyLength:
            return NoiseError.invalidPublicKey
        case .HandshakeFailed, .InvalidSignature, .CryptographicFailure:
            return NoiseError.invalidMessage
        }
    }

    // MARK: - Handshake

    func startHandshake() throws -> Data {
        try sessionLock.withLock {
            guard case .uninitialized = state else {
                throw NoiseSessionError.invalidState
            }

            let now = Date()
            let nowMs = Self.nowMillis(for: now)
            let core = try makeCoreSession(nowMs: nowMs)
            do {
                let message = try core.startHandshake(nowMs: nowMs)
                coreSession = core
                state = .handshaking
                sessionStartTime = now
                lastActivityTime = now
                return message
            } catch let error as BitChatCore.CryptoError {
                throw Self.mapCryptoError(error)
            }
        }
    }

    func processHandshakeMessage(_ message: Data) throws -> Data? {
        try sessionLock.withLock {
            SecureLogger.debug("NoiseSession[\(peerID)]: Processing handshake message, current state: \(state), role: \(role)")

            let now = Date()
            let nowMs = Self.nowMillis(for: now)

            if state == .uninitialized && role == .responder {
                let core = try makeCoreSession(nowMs: nowMs)
                coreSession = core
                state = .handshaking
                sessionStartTime = now
                lastActivityTime = now
                SecureLogger.debug("NoiseSession[\(peerID)]: Initialized handshake state for responder")
            }

            guard case .handshaking = state, let core = coreSession else {
                throw NoiseSessionError.invalidState
            }

            let response: Data?
            do {
                response = try core.processHandshakeMessage(message: message, nowMs: nowMs)
            } catch let error as BitChatCore.CryptoError {
                throw Self.mapCryptoError(error)
            }

            if core.isEstablished() {
                if let remoteBytes = core.remoteStaticPublicKey() {
                    remoteStaticPublicKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: remoteBytes)
                }
                state = .established
                sessionStartTime = now
                lastActivityTime = now
                SecureLogger.debug("NoiseSession[\(peerID)]: Handshake complete, transitioning to established")
                SecureLogger.info(.handshakeCompleted(peerID: peerID.id))
            }

            return response
        }
    }

    // MARK: - Transport

    func encrypt(_ plaintext: Data) throws -> Data {
        try sessionLock.withLock {
            let now = Date()
            if now.timeIntervalSince(sessionStartTime) > NoiseSecurityConstants.sessionTimeout {
                throw NoiseSecurityError.sessionExpired
            }
            #if DEBUG
            if let overrideCount = debugMessageCountOverride,
               overrideCount >= NoiseSecurityConstants.maxMessagesPerSession {
                throw NoiseSecurityError.sessionExhausted
            }
            #endif

            let isPrivateFile = NoisePayloadType.isPrivateFile(rawValue: plaintext.first)
                && NoiseSecurityValidator.validatePrivateFileMessageSize(plaintext)
            guard NoiseSecurityValidator.validateMessageSize(plaintext) || isPrivateFile else {
                throw NoiseSecurityError.messageTooLarge
            }

            guard case .established = state, let core = coreSession else {
                throw NoiseSessionError.notEstablished
            }

            let encrypted: Data
            do {
                encrypted = try core.encrypt(plaintext: plaintext, nowMs: Self.nowMillis(for: now))
            } catch let error as BitChatCore.CryptoError {
                throw Self.mapCryptoError(error)
            }

            #if DEBUG
            if let overrideCount = debugMessageCountOverride {
                debugMessageCountOverride = overrideCount &+ 1
            }
            #endif
            lastActivityTime = now
            return encrypted
        }
    }

    func decrypt(_ ciphertext: Data) throws -> Data {
        try sessionLock.withLock {
            let now = Date()
            if now.timeIntervalSince(sessionStartTime) > NoiseSecurityConstants.sessionTimeout {
                throw NoiseSecurityError.sessionExpired
            }

            guard NoiseSecurityValidator.validateCiphertextSize(ciphertext)
                    || NoiseSecurityValidator.validatePrivateFileCiphertextSize(ciphertext) else {
                throw NoiseSecurityError.messageTooLarge
            }

            guard case .established = state, let core = coreSession else {
                throw NoiseSessionError.notEstablished
            }

            let decrypted: Data
            do {
                decrypted = try core.decrypt(ciphertext: ciphertext, nowMs: Self.nowMillis(for: now))
            } catch let error as BitChatCore.CryptoError {
                throw Self.mapCryptoError(error)
            }

            lastActivityTime = now
            return decrypted
        }
    }

    func needsRenegotiation() -> Bool {
        sessionLock.withLock {
            let now = Date()
            #if DEBUG
            if let overrideCount = debugMessageCountOverride {
                let messageThreshold = UInt64(Double(NoiseSecurityConstants.maxMessagesPerSession) * 0.9)
                if overrideCount >= messageThreshold {
                    return true
                }
            }
            #endif

            if now.timeIntervalSince(lastActivityTime) > NoiseSecurityConstants.sessionTimeout {
                return true
            }
            if now.timeIntervalSince(sessionStartTime) > NoiseSecurityConstants.sessionTimeout * 0.9 {
                return true
            }
            return coreSession?.needsRenegotiation(nowMs: Self.nowMillis(for: now)) ?? false
        }
    }

    // MARK: - State Management

    func getState() -> NoiseSessionState {
        sessionLock.withLock { state }
    }

    func isEstablished() -> Bool {
        sessionLock.withLock {
            if case .established = state {
                return true
            }
            return false
        }
    }

    func getRemoteStaticPublicKey() -> Curve25519.KeyAgreement.PublicKey? {
        sessionLock.withLock { remoteStaticPublicKey }
    }

    func reset() {
        sessionLock.withLock {
            let wasEstablished = state == .established
            state = .uninitialized
            coreSession = nil
            let now = Date()
            sessionStartTime = now
            lastActivityTime = now
            #if DEBUG
            debugMessageCountOverride = nil
            #endif

            if wasEstablished {
                SecureLogger.info(.sessionExpired(peerID: peerID.id))
            }
        }
    }

    // MARK: - Testing Support
    #if DEBUG
    func setLastActivityTimeForTesting(_ date: Date) {
        sessionLock.withLock {
            lastActivityTime = date
        }
    }

    func setMessageCountForTesting(_ count: UInt64) {
        sessionLock.withLock {
            debugMessageCountOverride = count
        }
    }

    func setSessionStartTimeForTesting(_ date: Date) {
        sessionLock.withLock {
            sessionStartTime = date
        }
    }
    #endif
}
