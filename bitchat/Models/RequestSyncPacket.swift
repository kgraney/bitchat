import BitChatCore
import Foundation

// REQUEST_SYNC payload TLV (type, length16, value) delegating wire codec to `BitChatCore`.
struct RequestSyncPacket {
    /// Maximum fragment IDs one 0x06 filter may carry. Each ID encodes as
    /// 16 hex chars plus a comma separator, so the largest encoded value is
    /// 60 * 17 - 1 = 1019 bytes, which fits the 1024-byte decoder cap.
    static let maxFragmentIdFilterCount = 60

    let p: Int
    let m: UInt32
    let data: Data
    let types: SyncTypeFlags?
    let sinceTimestamp: UInt64?
    let fragmentIdFilter: String?

    /// Encodes 8-byte fragment stream IDs as the 0x06 filter string,
    /// dropping malformed IDs and capping at `maxFragmentIdFilterCount`.
    static func encodeFragmentIdFilter(_ fragmentIDs: [Data]) -> String? {
        BitChatCore.encodeFragmentIdFilter(fragmentIds: fragmentIDs)
    }

    /// Decodes a 0x06 filter string back into 8-byte fragment stream IDs,
    /// ignoring malformed tokens and capping at `maxFragmentIdFilterCount`.
    static func decodeFragmentIdFilter(_ filter: String?) -> Set<Data>? {
        guard let filter else { return nil }
        let ids = BitChatCore.decodeFragmentIdFilter(filter: filter)
        return ids.isEmpty ? nil : Set(ids)
    }

    init(p: Int, m: UInt32, data: Data, types: SyncTypeFlags? = nil, sinceTimestamp: UInt64? = nil, fragmentIdFilter: String? = nil) {
        self.p = p
        self.m = m
        self.data = data
        self.types = types
        self.sinceTimestamp = sinceTimestamp
        self.fragmentIdFilter = fragmentIdFilter
    }

    func encode() -> Data {
        let nonEmptyTypes = types.flatMap { $0.rawValue != 0 ? $0.rawValue : nil }
        let corePacket = BitChatCore.RequestSyncPacket(
            p: UInt8(p & 0xFF),
            m: m,
            data: data,
            typesRaw: nonEmptyTypes,
            sinceTimestamp: sinceTimestamp,
            fragmentIdFilter: fragmentIdFilter
        )
        return (try? BitChatCore.encodeRequestSync(packet: corePacket)) ?? Data()
    }

    static func decode(from data: Data, maxAcceptBytes: Int = 1024) -> RequestSyncPacket? {
        guard let decoded = try? BitChatCore.decodeRequestSync(data: data) else {
            return nil
        }
        guard decoded.data.count <= maxAcceptBytes else {
            return nil
        }
        let filteredFragmentIDs: String?
        if let fid = decoded.fragmentIdFilter, fid.utf8.count <= maxAcceptBytes {
            filteredFragmentIDs = fid
        } else {
            filteredFragmentIDs = nil
        }
        return RequestSyncPacket(
            p: Int(decoded.p),
            m: decoded.m,
            data: decoded.data,
            types: decoded.typesRaw.map(SyncTypeFlags.init(rawValue:)),
            sinceTimestamp: decoded.sinceTimestamp,
            fragmentIdFilter: filteredFragmentIDs
        )
    }
}
