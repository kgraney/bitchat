//
// PacketPayloadLimits.swift
// BitFoundation
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

private import BitChatCore

/// Receive-side ceilings on how large a packet's payload or frame may be, per type.
/// Delegates directly to `BitChatCore`'s shared admission-limit table.
public enum PacketPayloadLimits {
    // periphery:ignore - exercised directly by BitFoundationTests and BLEFragmentHandlerTests
    /// Largest decoded payload accepted for a packet of `type`, whether it
    /// arrived compressed or not.
    static func maxPayloadBytes(forType type: UInt8) -> Int {
        Int(BitChatCore.maxPayloadBytesForType(packetType: type))
    }

    /// Largest encoded frame, padding included, that can still decode as a
    /// packet of `type`. Fragment reassembly holds an assembly to this for
    /// the type its fragments claim, so it never buffers more than the
    /// reassembled packet would be allowed to decode to.
    public static func maxFrameBytes(forType type: UInt8) -> Int {
        Int(BitChatCore.maxFrameBytesForType(packetType: type))
    }
}
