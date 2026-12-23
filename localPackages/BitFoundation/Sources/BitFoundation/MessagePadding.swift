//
// MessagePadding.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import struct Foundation.Data
private import BitChatCore

// periphery:ignore - exercised directly by BitFoundationTests
/// Thin facade delegating PKCS#7 padding and block-size schedules to `BitChatCore`.
struct MessagePadding {
    static let blockSizes = [256, 512, 768, 1024, 1280, 1536, 1792, 2048]

    static func padInPlace(_ data: inout Data, toSize targetSize: Int) {
        data = pad(data, toSize: targetSize)
    }

    static func pad(_ data: Data, toSize targetSize: Int) -> Data {
        guard targetSize >= 0 else { return data }
        return BitChatCore.padPkcs7(data: data, targetSize: UInt64(targetSize))
    }

    static func unpad(_ data: Data) -> Data {
        BitChatCore.unpadPkcs7(data: data)
    }

    static func optimalBlockSize(for dataSize: Int) -> Int {
        guard dataSize >= 0 else { return 256 }
        return Int(BitChatCore.optimalWireBlockSize(dataSize: UInt64(dataSize)))
    }

    static func signingBlockSize(for dataSize: Int) -> Int {
        guard dataSize >= 0 else { return 256 }
        return Int(BitChatCore.signingBlockSize(dataSize: UInt64(dataSize)))
    }
}
