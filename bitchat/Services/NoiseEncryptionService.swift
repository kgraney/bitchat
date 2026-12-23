//
// NoiseEncryptionService.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

///
/// # NoiseEncryptionService
///
/// High-level encryption service that manages Noise Protocol sessions for secure
/// peer-to-peer communication in BitChat. Acts as the bridge between the transport
/// layer (BLEService) and the cryptographic layer (NoiseProtocol).
///
/// ## Overview
/// This service provides a simplified API for establishing and managing encrypted
/// channels between peers. It handles:
/// - Static identity key management
/// - Session lifecycle (creation, maintenance, teardown)
/// - Message encryption/decryption
/// - Peer authentication and fingerprint tracking
/// - Automatic rekeying for forward secrecy
///
/// ## Architecture
/// The service operates at multiple levels:
/// 1. **Identity Management**: Persistent Curve25519 keys stored in Keychain
/// 2. **Session Management**: Per-peer Noise sessions with state tracking
/// 3. **Message Processing**: Encryption/decryption with proper framing
/// 4. **Security Features**: Rate limiting, fingerprint verification
///
/// ## Key Features
///
/// ### Identity Keys
/// - Static Curve25519 key pair for Noise XX pattern
/// - Ed25519 signing key pair for additional authentication
/// - Keys persisted securely in iOS/macOS Keychain
/// - Fingerprints derived from SHA256 of public keys
///
/// ### Session Management
/// - Lazy session creation (on-demand when sending messages)
/// - Automatic session recovery after disconnections
/// - Configurable rekey intervals for forward secrecy
/// - Graceful handling of simultaneous handshakes
///
/// ### Security Properties
/// - Forward secrecy via ephemeral keys in handshakes
/// - Mutual authentication via static key exchange
/// - Protection against replay attacks
/// - Rate limiting to prevent DoS attacks
///
/// ## Encryption Flow
/// ```
/// 1. Message arrives for encryption
/// 2. Check if session exists for peer
/// 3. If not, initiate Noise handshake
/// 4. Once established, encrypt message
/// 5. Add message type header for protocol handling
/// 6. Return encrypted payload for transmission
/// ```
///
/// ## Integration Points
/// - **BLEService**: Calls this service for all private messages
/// - **ChatViewModel**: Monitors encryption status for UI indicators
/// - **KeychainManager**: Secure storage for identity keys
///
/// ## Thread Safety
/// - Concurrent read access via reader-writer queue
/// - Session operations protected by per-peer queues
/// - Atomic updates for critical state changes
///
/// ## Error Handling
/// - Graceful fallback for encryption failures
/// - Clear error messages for debugging
/// - Automatic retry with exponential backoff
/// - User notification for critical failures
///
/// ## Performance Considerations
/// - Sessions cached in memory for fast access
/// - Minimal allocations in hot paths
/// - Efficient binary message format
/// - Background queue for CPU-intensive operations
///

import BitChatCore
import BitLogger
import BitFoundation
import Foundation
import CryptoKit

// MARK: - Noise Encryption Service

/// Manages end-to-end encryption for BitChat using the Noise Protocol Framework.
/// Provides a high-level API for establishing secure channels between peers,
/// handling all cryptographic operations transparently.
/// - Important: This service maintains the device's cryptographic identity
final class NoiseEncryptionService: @unchecked Sendable {
    // Static identity key (persistent across sessions)
    private let staticIdentityKey: Curve25519.KeyAgreement.PrivateKey
    private let staticIdentityPublicKeyData: Data
    let usesEphemeralStaticIdentityKey: Bool

    // Ed25519 signing key (persistent across sessions, backed by BitChatCore)
    private let signingSeed: Data
    private let signingPublicKeyData: Data
    let usesEphemeralSigningKey: Bool
    
    // Session manager
    private let sessionManager: NoiseSessionManager
    
    // Peer fingerprints (SHA256 hash of static public key)
    private var peerFingerprints: [PeerID: String] = [:]
    // Thread safety
    private let serviceQueue = DispatchQueue(label: "chat.bitchat.noise.service", attributes: .concurrent)
    
    // Security components
    private let rateLimiter = NoiseRateLimiter()
    private let keychain: KeychainManagerProtocol

    // One-time prekeys for forward-secret courier sealing (lazy generation
    // inside the store; the batch is minted on first bundle build).
    private let localPrekeys: LocalPrekeyStore
    
    // Session maintenance (DispatchSourceTimer works regardless of constructing thread)
    private var rekeyTimer: DispatchSourceTimer?
    private let rekeyTimerQueue = DispatchQueue(label: "chat.bitchat.noise.rekey-timer", qos: .utility)
    private let rekeyCheckInterval: TimeInterval = 60.0 // Check every minute
    
    // Callbacks
    private let callbackLock = NSLock()
    private var onPeerAuthenticatedHandlers: [((PeerID, String) -> Void)] = [] // Array of handlers for peer authentication
    private var onPeerAuthenticatedWithGenerationHandlers: [((PeerID, String, UUID) -> Void)] = []
    private var _onHandshakeRequired: ((PeerID) -> Void)?
    private var _onRekeyHandshakeReady:
        ((_ peerID: PeerID, _ initiation: NoiseHandshakeInitiation) -> Void)?
    private var _onHandshakeRecoveryRequired:
        ((_ request: NoiseHandshakeRecoveryRequest) -> Void)?
    private var _onSessionRestoredWithGeneration:
        ((_ peerID: PeerID, _ generation: UUID, _ reason: NoiseSessionRestoreReason) -> Void)?

    var onHandshakeRequired: ((PeerID) -> Void)? { // peerID needs handshake
        get { callbackLock.withLock { _onHandshakeRequired } }
        set { setCallback(\._onHandshakeRequired, to: newValue) }
    }
    /// Automatic rekey prepared XX message 1. The transport must claim the
    /// exact attempt at its actual BLE handoff; a crossed inbound initiation
    /// can invalidate the token before that point.
    var onRekeyHandshakeReady:
        ((_ peerID: PeerID, _ initiation: NoiseHandshakeInitiation) -> Void)? {
        get { callbackLock.withLock { _onRekeyHandshakeReady } }
        set { setCallback(\._onRekeyHandshakeReady, to: newValue) }
    }
    var onHandshakeRecoveryRequired:
        ((_ request: NoiseHandshakeRecoveryRequest) -> Void)? {
        get { callbackLock.withLock { _onHandshakeRecoveryRequired } }
        set { setCallback(\._onHandshakeRecoveryRequired, to: newValue) }
    }
    /// An unauthenticated reconnect attempt failed or timed out and the
    /// receive-only rollback session became the active transport again.
    /// Transport queues may only be drained for this exact restored
    /// generation when the reason is terminal; a restore that owns a pending
    /// convergence retry must keep them parked until the retry concludes.
    var onSessionRestoredWithGeneration:
        ((_ peerID: PeerID, _ generation: UUID, _ reason: NoiseSessionRestoreReason) -> Void)? {
        get { callbackLock.withLock { _onSessionRestoredWithGeneration } }
        set { setCallback(\._onSessionRestoredWithGeneration, to: newValue) }
    }

    private func setCallback<T>(
        _ keyPath: ReferenceWritableKeyPath<NoiseEncryptionService, T>,
        to newValue: T
    ) {
        let previous = callbackLock.withLock {
            let old = self[keyPath: keyPath]
            self[keyPath: keyPath] = newValue
            return old
        }
        withExtendedLifetime(previous) {}
    }
    
    // Add a handler for peer authentication
    func addOnPeerAuthenticatedHandler(_ handler: @escaping (PeerID, String) -> Void) {
        serviceQueue.sync(flags: .barrier) {
            onPeerAuthenticatedHandlers.append(handler)
        }
    }
    
    // Legacy support - setting this will add to the handlers array
    var onPeerAuthenticated: ((PeerID, String) -> Void)? {
        get { nil } // Always return nil for backward compatibility
        set {
            if let handler = newValue {
                addOnPeerAuthenticatedHandler(handler)
            }
        }
    }

    /// Generation-aware authentication notifications are used by protocols
    /// whose state must be bound to one exact Noise transport session.
    var onPeerAuthenticatedWithGeneration: ((PeerID, String, UUID) -> Void)? {
        get { nil }
        set {
            guard let handler = newValue else { return }
            serviceQueue.sync(flags: .barrier) {
                onPeerAuthenticatedWithGenerationHandlers.append(handler)
            }
        }
    }
    
    init(
        keychain: KeychainManagerProtocol,
        ordinaryHandshakeTimeout: TimeInterval =
            NoiseSecurityConstants.ordinaryHandshakeTimeout,
        ordinaryResponderHandshakeTimeout: TimeInterval =
            NoiseSecurityConstants.ordinaryResponderHandshakeTimeout,
        recentInitiatorCompletionGracePeriod: TimeInterval =
            NoiseSecurityConstants.recentInitiatorCompletionGracePeriod,
        ordinaryReconnectRollbackCooldown: TimeInterval =
            NoiseSecurityConstants.ordinaryReconnectRollbackCooldown
    ) {
        self.keychain = keychain
        self.localPrekeys = LocalPrekeyStore(keychain: keychain)

        // BCH-01-009: Load or create static identity and Ed25519 signing keys
        // with proper keychain error classification.
        let loadedStatic = Self.loadOrCreateIdentityKey(
            keychain: keychain,
            keyName: "noiseStaticKey",
            label: "identity",
            decode: { try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: $0) },
            generate: {
                if let kp = try? BitChatCore.cryptoGenerateX25519Keypair(),
                   let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: kp.privateKey) {
                    return key
                }
                return Curve25519.KeyAgreement.PrivateKey()
            },
            rawBytes: { $0.rawRepresentation }
        )
        self.staticIdentityKey = loadedStatic.key
        self.staticIdentityPublicKeyData = (try? BitChatCore.cryptoX25519DerivePublicKey(
            privateKey: loadedStatic.key.rawRepresentation
        )) ?? loadedStatic.key.publicKey.rawRepresentation
        self.usesEphemeralStaticIdentityKey = loadedStatic.isEphemeral

        let loadedSigning = Self.loadOrCreateIdentityKey(
            keychain: keychain,
            keyName: "ed25519SigningKey",
            label: "signing key",
            decode: { seed in
                let pub = try BitChatCore.cryptoEd25519DerivePublicKey(seed: seed)
                return (seed: seed, publicKey: pub)
            },
            generate: {
                if let kp = try? BitChatCore.cryptoGenerateEd25519Keypair() {
                    return (seed: kp.privateKey, publicKey: kp.publicKey)
                }
                let fallback = Curve25519.Signing.PrivateKey()
                return (seed: fallback.rawRepresentation, publicKey: fallback.publicKey.rawRepresentation)
            },
            rawBytes: { $0.seed }
        )
        self.signingSeed = loadedSigning.key.seed
        self.signingPublicKeyData = loadedSigning.key.publicKey
        self.usesEphemeralSigningKey = loadedSigning.isEphemeral

        // Initialize session manager
        self.sessionManager = NoiseSessionManager(
            localStaticKey: staticIdentityKey,
            keychain: keychain,
            ordinaryHandshakeTimeout: ordinaryHandshakeTimeout,
            ordinaryResponderHandshakeTimeout:
                ordinaryResponderHandshakeTimeout,
            recentInitiatorCompletionGracePeriod:
                recentInitiatorCompletionGracePeriod,
            ordinaryReconnectRollbackCooldown:
                ordinaryReconnectRollbackCooldown
        )

        // Set up session callbacks
        sessionManager.onSessionEstablished = { [weak self] peerID, remoteStaticKey, generation in
            self?.handleSessionEstablished(
                peerID: peerID,
                remoteStaticKey: remoteStaticKey,
                sessionGeneration: generation
            )
        }
        sessionManager.onSessionRestored = { [weak self] peerID, generation, reason in
            self?.onSessionRestoredWithGeneration?(peerID, generation, reason)
        }
        sessionManager.onHandshakeRecoveryRequired = { [weak self] request in
            self?.onHandshakeRecoveryRequired?(request)
        }

        // Start session maintenance timer
        startRekeyTimer()
    }

    // MARK: - BCH-01-009: Key Generation Helpers with Save Verification

    private static func loadOrCreateIdentityKey<Key>(
        keychain: KeychainManagerProtocol,
        keyName: String,
        label: String,
        decode: (Data) throws -> Key,
        generate: () -> Key,
        rawBytes: (Key) -> Data
    ) -> (key: Key, isEphemeral: Bool) {
        switch keychain.getIdentityKeyWithResult(forKey: keyName) {
        case .success(let data):
            if let key = try? decode(data) {
                SecureLogger.logKeyOperation(.load, keyType: keyName, success: true)
                return (key, false)
            }
            SecureLogger.warning("\(keyName) data corrupted, regenerating", category: .keychain)
            return generateAndSaveKey(
                keychain: keychain,
                keyName: keyName,
                label: label,
                generate: generate,
                rawBytes: rawBytes
            )

        case .itemNotFound:
            return generateAndSaveKey(
                keychain: keychain,
                keyName: keyName,
                label: label,
                generate: generate,
                rawBytes: rawBytes
            )

        case .accessDenied:
            SecureLogger.error(
                NSError(domain: "Keychain", code: -1),
                context: "Keychain access denied - using ephemeral \(label)",
                category: .keychain
            )
            return (generate(), true)

        case .deviceLocked, .authenticationFailed:
            SecureLogger.warning(
                "Device locked or auth failed - using ephemeral \(label) until unlocked",
                category: .keychain
            )
            return (generate(), true)

        case .otherError(let status):
            SecureLogger.error(
                NSError(domain: "Keychain", code: Int(status)),
                context: "Unexpected keychain error - using ephemeral \(label)",
                category: .keychain
            )
            return (generate(), true)
        }
    }

    private static func generateAndSaveKey<Key>(
        keychain: KeychainManagerProtocol,
        keyName: String,
        label: String,
        generate: () -> Key,
        rawBytes: (Key) -> Data
    ) -> (key: Key, isEphemeral: Bool) {
        let newKey = generate()
        switch keychain.saveIdentityKeyWithResult(rawBytes(newKey), forKey: keyName) {
        case .success:
            SecureLogger.logKeyOperation(.create, keyType: keyName, success: true)
            return (newKey, false)
        case .duplicateItem:
            SecureLogger.warning("\(keyName) already exists (race condition?)", category: .keychain)
            return (newKey, true)
        default:
            SecureLogger.error(
                NSError(domain: "Keychain", code: -1),
                context: "Failed to persist \(label) - identity will be lost on restart",
                category: .keychain
            )
            return (newKey, true)
        }
    }
    
    // MARK: - Public Interface
    
    /// Get our static public key for sharing
    func getStaticPublicKeyData() -> Data {
        staticIdentityPublicKeyData
    }

    /// Get our signing public key for sharing
    func getSigningPublicKeyData() -> Data {
        signingPublicKeyData
    }

    /// Get our identity fingerprint
    func getIdentityFingerprint() -> String {
        BitChatCore.publicKeyFingerprintHex(publicKey: staticIdentityPublicKeyData)
    }

    /// Get peer's public key data
    func getPeerPublicKeyData(_ peerID: PeerID) -> Data? {
        sessionManager.getRemoteStaticKey(for: peerID.toShort())?.rawRepresentation
    }

    // MARK: - Courier Envelopes (one-way Noise X)

    /// Domain separation for courier envelopes so X-pattern transcripts can
    /// never be confused with interactive XX handshakes.
    private static let courierPrologue = Data("bitchat-courier-v1".utf8)

    /// Encrypt a payload to a peer's known static key without an interactive
    /// handshake (Noise X pattern). Used for store-and-forward envelopes
    /// carried by couriers while the recipient is offline.
    func sealCourierPayload(_ payload: Data, recipientStaticKey: Data) throws -> Data {
        guard BitChatCore.cryptoValidateX25519PublicKey(publicKey: recipientStaticKey) else {
            throw NoiseError.invalidPublicKey
        }
        do {
            return try BitChatCore.cryptoNoiseSealOneWayX(
                senderStaticPrivateKey: staticIdentityKey.rawRepresentation,
                recipientStaticPublicKey: recipientStaticKey,
                prologue: Self.courierPrologue,
                plaintext: payload
            )
        } catch let error as BitChatCore.CryptoError {
            throw NoiseSession.mapCryptoError(error)
        }
    }

    /// Decrypt a courier envelope addressed to our static key. Returns the
    /// payload and the sender's authenticated static public key.
    func openCourierPayload(_ envelopeCiphertext: Data) throws -> (payload: Data, senderStaticKey: Data) {
        do {
            let opened = try BitChatCore.cryptoNoiseOpenOneWayX(
                recipientStaticPrivateKey: staticIdentityKey.rawRepresentation,
                prologue: Self.courierPrologue,
                ciphertext: envelopeCiphertext
            )
            return (payload: opened.plaintext, senderStaticKey: opened.senderStaticPublicKey)
        } catch let error as BitChatCore.CryptoError {
            throw NoiseSession.mapCryptoError(error)
        }
    }

    // MARK: - One-Time Prekey Envelopes (forward-secret Noise X)

    private static let prekeyProloguePrefix = Data("bitchat-prekey-v2".utf8)

    private static func prekeyPrologue(for prekeyID: UInt32, recipientStaticKey: Data) -> Data {
        var prologue = prekeyProloguePrefix
        var big = prekeyID.bigEndian
        withUnsafeBytes(of: &big) { prologue.append(contentsOf: $0) }
        prologue.append(recipientStaticKey)
        return prologue
    }

    func sealPrekeyPayload(
        _ payload: Data,
        recipientPrekey: PrekeyBundle.Prekey,
        recipientStaticKey: Data
    ) throws -> Data {
        guard BitChatCore.cryptoValidateX25519PublicKey(publicKey: recipientPrekey.publicKey),
              BitChatCore.cryptoValidateX25519PublicKey(publicKey: recipientStaticKey) else {
            throw NoiseError.invalidPublicKey
        }
        do {
            return try BitChatCore.cryptoNoiseSealOneWayX(
                senderStaticPrivateKey: staticIdentityKey.rawRepresentation,
                recipientStaticPublicKey: recipientPrekey.publicKey,
                prologue: Self.prekeyPrologue(for: recipientPrekey.id, recipientStaticKey: recipientStaticKey),
                plaintext: payload
            )
        } catch let error as BitChatCore.CryptoError {
            throw NoiseSession.mapCryptoError(error)
        }
    }

    func openPrekeyPayload(
        _ envelopeCiphertext: Data,
        prekeyID: UInt32,
        shouldConsume: (Data) -> Bool = { _ in true }
    ) throws -> (payload: Data, senderStaticKey: Data, consumedPrekey: Bool) {
        guard let prekeyPrivate = localPrekeys.privateKey(for: prekeyID) else {
            throw NoiseEncryptionError.unknownPrekey
        }
        let opened: BitChatCore.OpenedOneWayMessage
        do {
            opened = try BitChatCore.cryptoNoiseOpenOneWayX(
                recipientStaticPrivateKey: prekeyPrivate.rawRepresentation,
                prologue: Self.prekeyPrologue(
                    for: prekeyID,
                    recipientStaticKey: staticIdentityPublicKeyData
                ),
                ciphertext: envelopeCiphertext
            )
        } catch let error as BitChatCore.CryptoError {
            throw NoiseSession.mapCryptoError(error)
        }
        let senderStaticKey = opened.senderStaticPublicKey
        let consumedPrekey = shouldConsume(senderStaticKey)
            ? localPrekeys.markConsumed(prekeyID)
            : false
        return (payload: opened.plaintext, senderStaticKey: senderStaticKey, consumedPrekey: consumedPrekey)
    }

    /// Current signed prekey bundle for gossip, minting the initial batch on
    /// first use. Nil only when signing fails.
    func currentPrekeyBundle() -> PrekeyBundle? {
        let (prekeys, generatedAt) = localPrekeys.currentBundlePrekeys()
        guard !prekeys.isEmpty else { return nil }
        let unsigned = PrekeyBundle(
            noiseStaticPublicKey: getStaticPublicKeyData(),
            prekeys: prekeys,
            generatedAt: generatedAt,
            signature: Data(count: PrekeyBundle.signatureLength)
        )
        guard let signature = signData(unsigned.signableBytes()) else { return nil }
        return PrekeyBundle(
            noiseStaticPublicKey: unsigned.noiseStaticPublicKey,
            prekeys: prekeys,
            generatedAt: generatedAt,
            signature: signature
        )
    }

    /// Verify a peer's bundle signature against their Noise-authenticated
    /// Ed25519 signing key.
    func verifyPrekeyBundleSignature(_ bundle: PrekeyBundle, signingPublicKey: Data) -> Bool {
        verifySignature(bundle.signature, for: bundle.signableBytes(), publicKey: signingPublicKey)
    }

    /// Prune dead prekeys and top the batch back up when consumption runs it
    /// low. Returns true when the published bundle changed and should be
    /// re-gossiped.
    @discardableResult
    func replenishPrekeysIfNeeded() -> Bool {
        localPrekeys.replenishIfNeeded()
    }

    /// Clear persistent identity (for panic mode)
    func clearPersistentIdentity() {
        // Clear from keychain
        let deletedStatic = keychain.deleteIdentityKey(forKey: "noiseStaticKey")
        let deletedSigning = keychain.deleteIdentityKey(forKey: "ed25519SigningKey")
        SecureLogger.logKeyOperation(.delete, keyType: "identity keys", success: deletedStatic && deletedSigning)
        // One-time prekey privates go with the identity they were bound to.
        localPrekeys.wipe()
        SecureLogger.warning("Panic mode activated - identity cleared", category: .security)
        // Stop rekey timer
        stopRekeyTimer()
    }
    
    /// Sign data with our Ed25519 signing key
    func signData(_ data: Data) -> Data? {
        do {
            return try BitChatCore.cryptoEd25519Sign(seed: signingSeed, message: data)
        } catch {
            SecureLogger.error(error, context: "Failed to sign data")
            return nil
        }
    }

    /// Verify signature with a peer's Ed25519 public key
    func verifySignature(_ signature: Data, for data: Data, publicKey: Data) -> Bool {
        BitChatCore.cryptoEd25519Verify(publicKey: publicKey, message: data, signature: signature)
    }

    // MARK: - Packet Signing/Verification

    /// Sign a BitchatPacket using the Ed25519 signing key via `BitChatCore`
    func signPacket(_ packet: BitFoundation.BitchatPacket) -> BitFoundation.BitchatPacket? {
        guard let coreSigned = try? BitChatCore.cryptoSignPacket(
            packet: packet.toCorePacket(),
            ed25519Seed: signingSeed
        ) else {
            return nil
        }
        var signedPacket = packet
        signedPacket.signature = coreSigned.signature
        return signedPacket
    }

    /// Verify a BitchatPacket signature using the provided Ed25519 public key via `BitChatCore`
    func verifyPacketSignature(_ packet: BitFoundation.BitchatPacket, publicKey: Data) -> Bool {
        BitChatCore.cryptoVerifyPacketSignature(
            packet: packet.toCorePacket(),
            ed25519PublicKey: publicKey
        )
    }

    
    // MARK: - Handshake Management

    private func validatePeerID(_ peerID: PeerID) throws {
        guard peerID.isValid else {
            SecureLogger.warning(.authenticationFailed(peerID: peerID.id))
            throw NoiseSecurityError.invalidPeerID
        }
    }

    private func authorizeHandshake(for peerID: PeerID) throws {
        guard rateLimiter.allowHandshake(from: peerID) else {
            SecureLogger.warning(.authenticationFailed(peerID: "Rate limited: \(peerID)"))
            throw NoiseSecurityError.rateLimitExceeded
        }
    }

    /// Initiate a Noise handshake with a peer
    func initiateHandshake(with peerID: PeerID) throws -> Data {
        try validatePeerID(peerID)
        let normalizedPeerID = peerID.toShort()
        try authorizeHandshake(for: normalizedPeerID)
        SecureLogger.info(.handshakeStarted(peerID: normalizedPeerID.id))
        return try sessionManager.initiateHandshake(with: normalizedPeerID)
    }

    /// Atomically admits and prepares one initial ordinary handshake. Returns
    /// nil when another discovery callback already created a session.
    func initiateHandshakeIfNeeded(
        with peerID: PeerID,
        retryOnTimeout: Bool = false
    ) throws -> NoiseHandshakeInitiation? {
        try validatePeerID(peerID)
        let normalizedPeerID = peerID.toShort()

        guard let initiation = try sessionManager.initiateHandshakeIfAbsent(
            with: normalizedPeerID,
            notifyOnTimeout: retryOnTimeout,
            authorize: { [self] in try authorizeHandshake(for: normalizedPeerID) }
        ) else {
            return nil
        }
        SecureLogger.info(.handshakeStarted(peerID: normalizedPeerID.id))
        return initiation
    }

    /// Atomically prepares an ordinary reconnect for a peer whose cached
    /// transport belongs to an earlier physical link. Failed authorization or
    /// handshake setup preserves the established session.
    func initiateReconnectHandshake(
        with peerID: PeerID,
        retryOnTimeout: Bool = false
    ) throws -> NoiseHandshakeInitiation {
        try validatePeerID(peerID)
        let normalizedPeerID = peerID.toShort()

        return try sessionManager.initiateReconnectHandshake(
            with: normalizedPeerID,
            notifyOnTimeout: retryOnTimeout,
            authorize: { [self] in try authorizeHandshake(for: normalizedPeerID) }
        )
    }

    func prepareHandshakeRecovery(
        _ request: NoiseHandshakeRecoveryRequest
    ) throws -> NoiseHandshakeRecoveryPreparation? {
        let normalizedPeerID = request.peerID.toShort()
        return try sessionManager.prepareHandshakeRecovery(
            request,
            authorizeAttempt: { [self] in try authorizeHandshake(for: normalizedPeerID) }
        )
    }

    func cancelHandshakeRecovery(_ request: NoiseHandshakeRecoveryRequest) {
        sessionManager.cancelHandshakeRecovery(request)
    }

    func claimHandshakeInitiation(
        _ initiation: NoiseHandshakeInitiation,
        for peerID: PeerID
    ) -> Data? {
        sessionManager.claimHandshakeInitiation(initiation, for: peerID.toShort())
    }
    
    /// Process an incoming handshake message
    func processHandshakeMessage(from peerID: PeerID, message: Data) throws -> Data? {
        try processHandshakeMessageWithResult(
            from: peerID,
            message: message
        ).response
    }

    /// Process an incoming handshake message and report whether the exact
    /// session that consumed it completed authenticated establishment.
    func processHandshakeMessageWithResult(
        from peerID: PeerID,
        message: Data
    ) throws -> NoiseHandshakeProcessingResult {
        try validatePeerID(peerID)
        
        guard NoiseSecurityValidator.validateHandshakeMessageSize(message) else {
            SecureLogger.warning(.handshakeFailed(peerID: peerID.id, error: "Message too large"))
            throw NoiseSecurityError.messageTooLarge
        }
        
        try authorizeHandshake(for: peerID.toShort())
        
        return try sessionManager.handleIncomingHandshakeWithResult(
            from: peerID,
            message: message
        )
    }
    
    /// Check if we have an established session with a peer
    func hasEstablishedSession(with peerID: PeerID) -> Bool {
        return sessionManager.getSession(for: peerID.toShort())?.isEstablished() ?? false
    }
    
    /// Check if we have a session (established or handshaking) with a peer
    func hasSession(with peerID: PeerID) -> Bool {
        return sessionManager.getSession(for: peerID.toShort()) != nil
    }

    /// True while an inbound ordinary XX responder is waiting for message 3.
    /// A small amount of immediately-following ciphertext may arrive first
    /// over BLE and must be retried only after responder promotion.
    func isAwaitingResponderHandshakeCompletion(with peerID: PeerID) -> Bool {
        sessionManager.isAwaitingResponderHandshakeCompletion(for: peerID.toShort())
    }
    
    // MARK: - Encryption/Decryption
    
    /// Encrypt data for a specific peer
    func encrypt(_ data: Data, for peerID: PeerID) throws -> Data {
        let normalizedPeerID = peerID.toShort()
        // Validate message size
        guard NoiseSecurityValidator.validateMessageSize(data) else {
            throw NoiseSecurityError.messageTooLarge
        }
        
        // Check rate limit
        guard rateLimiter.allowMessage(from: normalizedPeerID) else {
            throw NoiseSecurityError.rateLimitExceeded
        }
        
        // Check if we have an established session
        guard hasEstablishedSession(with: normalizedPeerID) else {
            // Signal that handshake is needed
            onHandshakeRequired?(normalizedPeerID)
            throw NoiseEncryptionError.handshakeRequired
        }
        
        return try sessionManager.encrypt(data, for: normalizedPeerID)
    }

    /// Encrypts a finalized private-media packet. Ordinary Noise application
    /// messages retain the 64 KiB ceiling; this purpose-specific path permits
    /// the bounded `BitchatFilePacket` envelope and refuses every other typed
    /// payload so the larger allocation budget cannot become a generic bypass.
    func encryptPrivateFilePayload(
        _ data: Data,
        for peerID: PeerID,
        sessionGeneration: UUID? = nil
    ) throws -> Data {
        let normalizedPeerID = peerID.toShort()
        guard NoisePayloadType.isPrivateFile(rawValue: data.first),
              NoiseSecurityValidator.validatePrivateFileMessageSize(data) else {
            throw NoiseSecurityError.messageTooLarge
        }

        guard rateLimiter.allowMessage(from: normalizedPeerID) else {
            throw NoiseSecurityError.rateLimitExceeded
        }

        guard hasEstablishedSession(with: normalizedPeerID) else {
            onHandshakeRequired?(normalizedPeerID)
            throw NoiseEncryptionError.handshakeRequired
        }

        // `maxPrivateFilePlaintextSize` already subtracts the cipher's fixed
        // nonce/tag overhead, so the result is bounded without a second copy.
        if let sessionGeneration {
            return try sessionManager.encrypt(
                data,
                for: normalizedPeerID,
                expectedSessionGeneration: sessionGeneration
            )
        }
        return try sessionManager.encrypt(data, for: normalizedPeerID)
    }

    /// Decrypt data from a specific peer
    func decrypt(_ data: Data, from peerID: PeerID) throws -> Data {
        try decryptWithSessionGeneration(data, from: peerID).plaintext
    }

    func decryptWithSessionGeneration(
        _ data: Data,
        from peerID: PeerID,
        establishedGenerationIsReady: (UUID) -> Bool = { _ in true }
    ) throws -> (plaintext: Data, sessionGeneration: UUID) {
        let normalizedPeerID = peerID.toShort()
        // Standard transport ciphertext has 20 bytes of nonce/tag overhead.
        // A larger ciphertext is admitted only up to the framed-file ceiling;
        // after authenticated decryption it must prove it is `.privateFile`.
        let isStandardCiphertext = NoiseSecurityValidator.validateCiphertextSize(data)
        let isAdmittedCiphertext = isStandardCiphertext
            || NoiseSecurityValidator.validatePrivateFileCiphertextSize(data)

        // A quarantined transport is deliberately unavailable for outbound
        // state, but remains receive-only until the responder proves identity
        // or the bounded rollback restores it.
        guard sessionManager.hasReceiveSession(for: normalizedPeerID) else {
            throw NoiseEncryptionError.sessionNotEstablished
        }
        
        let result = try sessionManager.decryptWithSessionGeneration(
            data,
            from: normalizedPeerID,
            establishedGenerationIsReady:
                establishedGenerationIsReady,
            authorizeDecrypt: { [rateLimiter] in
                guard isAdmittedCiphertext else {
                    throw NoiseSecurityError.messageTooLarge
                }
                guard rateLimiter.allowMessage(from: normalizedPeerID) else {
                    throw NoiseSecurityError.rateLimitExceeded
                }
            }
        )
        if !isStandardCiphertext {
            guard NoisePayloadType.isPrivateFile(rawValue: result.plaintext.first),
                  NoiseSecurityValidator.validatePrivateFileMessageSize(result.plaintext) else {
                throw NoiseSecurityError.messageTooLarge
            }
        }
        return result
    }
    
    // MARK: - Peer Management
    
    /// Get fingerprint for a peer
    func getPeerFingerprint(_ peerID: PeerID) -> String? {
        let normalizedPeerID = peerID.toShort()
        return serviceQueue.sync {
            return peerFingerprints[normalizedPeerID]
        }
    }

    func sessionGeneration(for peerID: PeerID) -> UUID? {
        sessionManager.sessionGeneration(for: peerID.toShort())
    }

    /// Runs `body` while holding a read lease on the exact session generation.
    /// Session insertion, replacement, and removal use the same manager
    /// barrier, so they cannot interleave with an authenticated-state commit.
    func withCurrentSessionGeneration<Result>(
        for peerID: PeerID,
        expected: UUID,
        _ body: () -> Result
    ) -> Result? {
        sessionManager.withCurrentSessionGeneration(
            for: peerID.toShort(),
            expected: expected,
            body
        )
    }

    func clearEphemeralStateForPanic() {
        sessionManager.removeAllSessions()
        serviceQueue.sync(flags: .barrier) {
            peerFingerprints.removeAll()
        }
        rateLimiter.resetAll()
    }

    /// Clear session for a specific peer (e.g., on decryption failure to allow re-handshake)
    func clearSession(for peerID: PeerID) {
        let normalizedPeerID = peerID.toShort()
        sessionManager.removeSession(for: normalizedPeerID)
        serviceQueue.sync(flags: .barrier) {
            _ = peerFingerprints.removeValue(forKey: normalizedPeerID)
        }
        SecureLogger.debug("🔓 Cleared Noise session for \(normalizedPeerID)", category: .session)
    }
    
    // MARK: - Private Helpers
    
    private func handleSessionEstablished(
        peerID: PeerID,
        remoteStaticKey: Curve25519.KeyAgreement.PublicKey,
        sessionGeneration: UUID
    ) {
        let normalizedPeerID = peerID.toShort()
        // Calculate fingerprint
        let fingerprint = remoteStaticKey.rawRepresentation.sha256Fingerprint()
        
        // Registering handlers is synchronous, and this barrier snapshots them
        // with the fingerprint update. Invoke the snapshot outside the queue:
        // parallel Swift Testing workers must not block behind queued callback
        // registration or allow a handler to re-enter serviceQueue.
        let handlers: (
            generationAware: [(PeerID, String, UUID) -> Void],
            legacy: [(PeerID, String) -> Void]
        ) = serviceQueue.sync(flags: .barrier) {
            peerFingerprints[normalizedPeerID] = fingerprint
            return (onPeerAuthenticatedWithGenerationHandlers, onPeerAuthenticatedHandlers)
        }
        
        // Log security event
        SecureLogger.info(.handshakeCompleted(peerID: normalizedPeerID.id))
        
        // Notify all handlers about authentication.
        handlers.generationAware.forEach { handler in
            handler(normalizedPeerID, fingerprint, sessionGeneration)
        }
        handlers.legacy.forEach { handler in
            handler(normalizedPeerID, fingerprint)
        }
    }
        
    // MARK: - Session Maintenance
    
    private func startRekeyTimer() {
        serviceQueue.sync(flags: .barrier) {
            rekeyTimer?.cancel()
            let timer = DispatchSource.makeTimerSource(queue: rekeyTimerQueue)
            let leeway = DispatchTimeInterval.milliseconds(Int(min(15.0, rekeyCheckInterval * 0.25) * 1000))
            timer.schedule(deadline: .now() + rekeyCheckInterval, repeating: rekeyCheckInterval, leeway: leeway)
            timer.setEventHandler { [weak self] in
                self?.checkSessionsForRekey()
            }
            rekeyTimer = timer
            timer.resume()
        }
    }
    
    private func stopRekeyTimer() {
        serviceQueue.sync(flags: .barrier) {
            rekeyTimer?.cancel()
            rekeyTimer = nil
        }
    }
    
    private func checkSessionsForRekey() {
        let sessionsNeedingRekey = sessionManager.getSessionsNeedingRekey()
        
        for (peerID, needsRekey) in sessionsNeedingRekey where needsRekey {
            do {
                try initiateAutomaticRekey(for: peerID)
            } catch {
                SecureLogger.error(error, context: "Failed to initiate rekey for peer: \(peerID)", category: .session)
            }
        }
    }

    private func initiateAutomaticRekey(for peerID: PeerID) throws {
        let initiation = try sessionManager.initiateRekey(for: peerID)
        SecureLogger.debug("Key rotation initiated for peer: \(peerID)", category: .security)
        onRekeyHandshakeReady?(peerID, initiation)
        onHandshakeRequired?(peerID)
    }

    #if DEBUG
    func _test_initiateAutomaticRekey(for peerID: PeerID) throws {
        try initiateAutomaticRekey(for: peerID)
    }

    func _test_fireSuppressedInitiationRecovery(for peerID: PeerID) {
        sessionManager._test_fireSuppressedInitiationRecovery(for: peerID)
    }

    func _test_fireOrdinaryInitiatorTimeout(for peerID: PeerID) -> Bool {
        sessionManager._test_fireOrdinaryInitiatorTimeout(for: peerID)
    }

    func _test_fireOrdinaryResponderTimeout(for peerID: PeerID) -> Bool {
        sessionManager._test_fireOrdinaryResponderTimeout(for: peerID)
    }

    func _test_ordinaryResponderDeadline(for peerID: PeerID) -> DispatchTime? {
        sessionManager._test_ordinaryResponderDeadline(for: peerID)
    }

    func _test_hasPendingHandshakeRecovery(for peerID: PeerID) -> Bool {
        sessionManager._test_hasPendingHandshakeRecovery(for: peerID)
    }
    #endif
    
    deinit {
        stopRekeyTimer()
    }
}

// MARK: - Errors

enum NoiseEncryptionError: Error {
    case handshakeRequired
    case sessionNotEstablished
    /// Manager keys are established or restored, but BLE has not installed
    /// generation-bound transport state. No receive nonce was consumed.
    case transportGenerationNotReady
    /// Envelope references a prekey ID we don't hold (never ours, already
    /// deleted after its grace window, or wiped in a panic).
    case unknownPrekey
}
