import Foundation

/// An armour header line, such as `Hash: SHA256` or `Comment: …`.
public struct PgpArmorHeader: Hashable, Sendable {
    public let name: String
    public let value: String
}

/// [RFC 9580] 6.2 One block of ASCII armour: binary OpenPGP data in base64 between `-----BEGIN PGP …-----` and
/// `-----END PGP …-----` lines.
public struct PgpArmor: Hashable, Sendable {
    /// The words after `BEGIN`, such as "PGP SIGNATURE", "PGP PUBLIC KEY BLOCK" or "PGP MESSAGE".
    public let label: String
    public let headers: [PgpArmorHeader]
    /// The decoded binary data.
    public let data: Data
    /// Whether the CRC-24 checksum line matches the data. Nil if the block has no checksum. [RFC 9580] 6.1 says a reader
    /// must not reject data because the checksum is missing or wrong, so this is for information.
    public let checksumMatches: Bool?
    /// Where the block is in the text it was read from, from the start of its `BEGIN` line to the end of its `END` line.
    public let range: Range<Int>

    init(label: String, headers: [PgpArmorHeader], data: Data, checksumMatches: Bool?, range: Range<Int>) {
        self.label = label
        self.headers = headers
        self.data = data
        self.checksumMatches = checksumMatches
        self.range = range
    }

    /// Reads the first armour block in the text.
    public init(text: Data) throws {
        guard let block = try PgpArmor.blocks(in: text).first else {
            throw PgpError.noArmor
        }
        self = block
    }

    /// Reads every armour block in the text. Text outside the blocks is skipped.
    public static func blocks(in text: Data) throws -> [PgpArmor] {
        let lines = Lines([UInt8](text))
        var blocks: [PgpArmor] = []
        var index = 0
        while index < lines.count {
            if let label = lines.armorLabel(index, kind: "BEGIN") {
                let (block, next) = try read(lines, from: index, label: label)
                blocks.append(block)
                index = next
            } else {
                index += 1
            }
        }
        return blocks
    }

    /// Reads one block from its `BEGIN` line. Returns the block and the index of the line after its `END` line.
    static func read(_ lines: Lines, from begin: Int, label: String) throws -> (PgpArmor, Int) {
        var index = begin + 1
        var headers: [PgpArmorHeader] = []
        // Armour headers run to a blank line. A writer that leaves out both the headers and the blank line goes straight to
        // the base64.
        var cursor = index
        while cursor < lines.count, !lines.isBlank(cursor), let header = lines.header(cursor) {
            headers.append(header)
            cursor += 1
        }
        if cursor < lines.count, lines.isBlank(cursor) {
            index = cursor + 1
        } else {
            headers = []
        }

        var base64: [UInt8] = []
        var checksum: [UInt8]?
        while true {
            guard index < lines.count else {
                throw PgpError.noArmor
            }
            if lines.armorLabel(index, kind: "END") != nil {
                break
            }
            let line = lines.trimmed(index)
            if line.first == UInt8(ascii: "="), line.count == 5 {
                checksum = Array(line.dropFirst())
            } else {
                base64.append(contentsOf: line)
            }
            index += 1
        }

        guard let data = Data(base64Encoded: Data(base64), options: .ignoreUnknownCharacters) else {
            throw PgpError.invalidBase64
        }
        let checksumMatches = checksum.map { checksum -> Bool in
            guard let expected = Data(base64Encoded: Data(checksum)), expected.count == 3 else {
                return false
            }
            return expected.reduce(0) { $0 << 8 | UInt32($1) } == crc24(data)
        }
        let block = PgpArmor(label: label, headers: headers, data: data, checksumMatches: checksumMatches,
                             range: lines.ranges[begin].lowerBound..<lines.ranges[index].upperBound)
        return (block, index + 1)
    }

    /// [RFC 9580] 6.1 The CRC-24 of the data.
    static func crc24(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xB704CE
        for byte in data {
            crc ^= UInt32(byte) << 16
            for _ in 0..<8 {
                crc <<= 1
                if crc & 0x1000000 != 0 {
                    crc ^= 0x1864CFB
                }
            }
        }
        return crc & 0xFFFFFF
    }

    /// The binary OpenPGP data in data that is either binary or armoured. Each armour block gives one item.
    static func binary(_ data: Data) throws -> [[UInt8]] {
        // Binary OpenPGP data starts with a packet header, whose first bit is set. Armour is text.
        if let first = data.first(where: { !($0 == 0x20 || $0 == 0x09 || $0 == 0x0D || $0 == 0x0A) }), first & 0x80 != 0 {
            return [[UInt8](data)]
        }
        return try blocks(in: data).map { [UInt8]($0.data) }
    }
}

/// The lines of a text, without their line endings. A line ends at LF, and a CR before it is dropped.
struct Lines {
    let bytes: [UInt8]
    /// Each line's range, without its line ending.
    let ranges: [Range<Int>]

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
        var ranges: [Range<Int>] = []
        var start = 0
        bytes.withUnsafeBufferPointer { buffer in
            for index in 0..<buffer.count where buffer[index] == 0x0A {
                let end = index > start && buffer[index - 1] == 0x0D ? index - 1 : index
                ranges.append(start..<end)
                start = index + 1
            }
        }
        if start < bytes.count {
            ranges.append(start..<bytes.count)
        }
        self.ranges = ranges
    }

    var count: Int { ranges.count }

    subscript(index: Int) -> ArraySlice<UInt8> {
        return bytes[ranges[index]]
    }

    /// The line without spaces and tabs at either end.
    func trimmed(_ index: Int) -> ArraySlice<UInt8> {
        var line = self[index]
        while let first = line.first, first == 0x20 || first == 0x09 {
            line = line.dropFirst()
        }
        while let last = line.last, last == 0x20 || last == 0x09 {
            line = line.dropLast()
        }
        return line
    }

    func isBlank(_ index: Int) -> Bool {
        return trimmed(index).isEmpty
    }

    /// For a line such as `-----BEGIN PGP SIGNATURE-----`, the label after the kind ("PGP SIGNATURE").
    func armorLabel(_ index: Int, kind: String) -> String? {
        let line = trimmed(index)
        let prefix = Array("-----\(kind) ".utf8)
        let suffix = Array("-----".utf8)
        guard line.count > prefix.count + suffix.count, line.starts(with: prefix), line.suffix(5).elementsEqual(suffix) else {
            return nil
        }
        let label = line.dropFirst(prefix.count).dropLast(suffix.count)
        guard label.starts(with: Array("PGP".utf8)) else {
            return nil
        }
        return String(decoding: label, as: UTF8.self)
    }

    /// An armour header line, `Name: value`.
    func header(_ index: Int) -> PgpArmorHeader? {
        let line = self[index]
        guard let colon = line.firstIndex(of: UInt8(ascii: ":")), colon > line.startIndex,
              colon + 1 < line.endIndex, line[colon + 1] == 0x20,
              line[line.startIndex..<colon].allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else {
            return nil
        }
        let name = String(decoding: line[line.startIndex..<colon], as: UTF8.self)
        let value = String(decoding: line[(colon + 2)...], as: UTF8.self)
        return PgpArmorHeader(name: name, value: value.trimmingCharacters(in: .whitespaces))
    }
}
