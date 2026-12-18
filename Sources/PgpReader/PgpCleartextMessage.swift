import Foundation

/// [RFC 9580] 7 A cleartext signed message: text between `-----BEGIN PGP SIGNED MESSAGE-----` and an armoured signature,
/// which mail programs send as "inline PGP".
public struct PgpCleartextMessage: Hashable, Sendable {
    /// The hash algorithms the `Hash` armour headers name, which [RFC 9580] says a reader must ignore.
    public let hashAlgorithms: [String]
    /// The signed text with dash-escaping undone, and its lines joined with LF.
    public let text: String
    /// The bytes the signatures are over: the text's lines without spaces and tabs at their ends, joined with CR LF, and
    /// without a line ending after the last line.
    public let signedText: Data
    public let signatures: [PgpSignature]
    /// Where the message is in the text it was read from, from the start of its first line to the end of its
    /// signature's `END` line.
    public let range: Range<Int>

    /// Reads the first cleartext signed message in the text.
    public init(text: Data) throws {
        let lines = Lines([UInt8](text))
        guard let begin = (0..<lines.count).first(where: { lines.armorLabel($0, kind: "BEGIN") == "PGP SIGNED MESSAGE" }) else {
            throw PgpError.noArmor
        }

        // [RFC 9580] 7.1 Only Hash headers may come before the blank line.
        var index = begin + 1
        var hashAlgorithms: [String] = []
        while index < lines.count, !lines.isBlank(index) {
            guard let header = lines.header(index), header.name == "Hash" else {
                throw PgpError.unexpectedArmorHeader(String(decoding: lines[index], as: UTF8.self))
            }
            hashAlgorithms += header.value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            index += 1
        }
        index += 1

        var shown: [String] = []
        var signed: [UInt8] = []
        var first = true
        while true {
            guard index < lines.count else {
                throw PgpError.noArmor
            }
            if lines.armorLabel(index, kind: "BEGIN") == "PGP SIGNATURE" {
                break
            }
            // [RFC 9580] 7.2 Undo dash-escaping.
            var line = lines[index]
            if line.starts(with: [0x2D, 0x20]) {
                line = line.dropFirst(2)
            }
            shown.append(String(decoding: line, as: UTF8.self))
            while let last = line.last, last == 0x20 || last == 0x09 {
                line = line.dropLast()
            }
            if !first {
                signed.append(contentsOf: [0x0D, 0x0A])
            }
            signed.append(contentsOf: line)
            first = false
            index += 1
        }

        let (armor, _) = try PgpArmor.read(lines, from: index, label: "PGP SIGNATURE")
        self.hashAlgorithms = hashAlgorithms
        self.text = shown.joined(separator: "\n")
        signedText = Data(signed)
        signatures = try PgpPacket.packets(in: [UInt8](armor.data)).filter { $0.tag == .signature }.compactMap { packet in
            do {
                return try PgpSignature(packet: packet)
            } catch PgpError.unsupportedVersion {
                return nil
            }
        }
        range = lines.ranges[begin].lowerBound..<armor.range.upperBound
    }

    /// Whether the text has a cleartext signed message in it. This looks for the first line only, so it's quick enough to
    /// call on every message.
    public static func isSigned(_ text: Data) -> Bool {
        return text.range(of: Data("-----BEGIN PGP SIGNED MESSAGE-----".utf8)) != nil
    }
}
