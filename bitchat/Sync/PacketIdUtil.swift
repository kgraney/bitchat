import BitChatCore
import struct BitFoundation.BitchatPacket
import Foundation

// Deterministic packet ID used for gossip sync membership (delegated to `BitChatCore`).
// ID = first 16 bytes of SHA-256 over: [type | senderID | timestamp | payload]
enum PacketIdUtil {
    static func computeId(_ packet: BitFoundation.BitchatPacket) -> Data {
        // Only type, senderId, timestamp, and payload affect packet ID; omit optional
        // fields so FFI doesn't copy signatures, routes, or preserved compressed bytes.
        let minimal = BitChatCore.BitchatPacket(
            version: packet.version,
            packetType: packet.type,
            senderId: packet.senderID,
            recipientId: nil,
            timestamp: packet.timestamp,
            payload: packet.payload,
            signature: nil,
            ttl: 0,
            route: nil,
            isRsr: false,
            wirePayload: nil
        )
        return BitChatCore.computePacketId(packet: minimal)
    }
}
