import Foundation

/// Reads big-endian fields from a range of bytes.
struct ByteReader {
    let bytes: [UInt8]
    private(set) var offset: Int
    let end: Int

    init(_ bytes: [UInt8], range: Range<Int>? = nil) {
        self.bytes = bytes
        offset = range?.lowerBound ?? 0
        end = range?.upperBound ?? bytes.count
    }

    var remaining: Int { end - offset }
    var isAtEnd: Bool { offset >= end }

    mutating func readUInt8() throws -> UInt8 {
        guard offset < end else {
            throw PgpError.truncated
        }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func readUInt16() throws -> UInt16 {
        guard remaining >= 2 else {
            throw PgpError.truncated
        }
        defer { offset += 2 }
        return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }

    mutating func readUInt32() throws -> UInt32 {
        guard remaining >= 4 else {
            throw PgpError.truncated
        }
        defer { offset += 4 }
        return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16 | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    mutating func readRange(_ count: Int) throws -> Range<Int> {
        guard count >= 0, remaining >= count else {
            throw PgpError.truncated
        }
        defer { offset += count }
        return offset..<offset + count
    }

    mutating func readData(_ count: Int) throws -> Data {
        return Data(bytes[try readRange(count)])
    }

    mutating func readRest() -> Data {
        defer { offset = end }
        return Data(bytes[offset..<end])
    }

    /// [RFC 9580] 3.2 A multiprecision integer: a two-octet count of bits, then the bytes of the number. The value is
    /// returned without leading zero bytes.
    mutating func readMPI() throws -> Data {
        let bits = Int(try readUInt16())
        let range = try readRange((bits + 7) / 8)
        return Data(bytes[range].drop { $0 == 0 })
    }
}

extension Data {
    /// The bytes as upper-case hexadecimal.
    var hex: String {
        let digits = Array("0123456789ABCDEF".utf8)
        var result = [UInt8]()
        result.reserveCapacity(count * 2)
        for byte in self {
            result.append(digits[Int(byte >> 4)])
            result.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: result, as: UTF8.self)
    }
}

func bigEndian(_ value: UInt32) -> [UInt8] {
    return [UInt8(value >> 24), UInt8(value >> 16 & 0xFF), UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)]
}
