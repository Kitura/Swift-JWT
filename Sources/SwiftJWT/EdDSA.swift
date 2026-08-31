/**
 * Copyright IBM Corporation and the Kitura project authors 2026
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **/

#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(Crypto)
import Crypto
#endif

#if canImport(CryptoKit) || canImport(Crypto)
import LoggerAPI
import Foundation

// Class for EdDSA (Ed25519) signing as defined by RFC 8037
@available(OSX 10.15, iOS 13.0, tvOS 13.0, watchOS 6.0, *)
class EdDSASigner: SignerAlgorithm {
    let name: String = "EdDSA"

    private let key: Data

    // Initialize a signer using a .utf8 encoded PKCS#8 PEM private key ("BEGIN PRIVATE KEY").
    init(key: Data) {
        self.key = key
    }

    // Sign the header and claims to produce a signed JWT String
    func sign(header: String, claims: String) throws -> String {
        let unsignedJWT = header + "." + claims
        guard let unsignedData = unsignedJWT.data(using: .utf8) else {
            throw JWTError.invalidJWTString
        }
        let signature = try sign(unsignedData)
        let signatureString = JWTEncoder.base64urlEncodedString(data: signature)
        return header + "." + claims + "." + signatureString
    }

    // Sign the utf8 encoded `header.claims` using Ed25519
    private func sign(_ data: Data) throws -> Data {
        let privateKey: Curve25519.Signing.PrivateKey
        do {
            let rawKey = try Ed25519PEM.privateKey(from: key)
            privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: rawKey)
        } catch Ed25519PEM.Error.missingPEMHeaders {
            throw JWTError.missingPEMHeaders
        } catch {
            Log.error("Invalid Ed25519 private key: \(error)")
            throw JWTError.invalidPrivateKey
        }
        return try privateKey.signature(for: data)
    }
}

// Class for EdDSA (Ed25519) verifying as defined by RFC 8037
@available(OSX 10.15, iOS 13.0, tvOS 13.0, watchOS 6.0, *)
class EdDSAVerifier: VerifierAlgorithm {

    let name: String = "EdDSA"

    private let key: Data

    // Initialize a verifier using a .utf8 encoded PEM public key ("BEGIN PUBLIC KEY").
    init(key: Data) {
        self.key = key
    }

    // Verify a signed JWT String
    func verify(jwt: String) -> Bool {
        let components = jwt.components(separatedBy: ".")
        if components.count == 3 {
            guard let signature = JWTDecoder.data(base64urlEncoded: components[2]),
                let jwtData = (components[0] + "." + components[1]).data(using: .utf8)
                else {
                    return false
            }
            return self.verify(signature: signature, for: jwtData)
        } else {
            return false
        }
    }

    // Verify the signature against the utf8 encoded `header.claims` using Ed25519
    private func verify(signature: Data, for data: Data) -> Bool {
        do {
            let rawKey = try Ed25519PEM.publicKey(from: key)
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: rawKey)
            return publicKey.isValidSignature(signature, for: data)
        } catch {
            Log.error("Verification failed: \(error)")
            return false
        }
    }
}

// MARK: Ed25519 PEM decoding

// Decodes PEM encoded Ed25519 keys, as defined by RFC 8410, down to the raw 32 byte keys.
// CryptoKit and Swift Crypto only accept the raw representation of Curve25519 keys, so the
// PEM armour and the ASN.1 wrappers are unpacked here.
enum Ed25519PEM {

    enum Error: Swift.Error {
        /// The data is not a PEM with the expected "-----BEGIN ...-----" and "-----END ...-----" delimiters.
        case missingPEMHeaders
        /// The PEM body is not valid base64.
        case invalidBase64
        /// The DER structure inside the PEM is not the expected key structure.
        case malformedKey
        /// The key belongs to an algorithm other than Ed25519.
        case unsupportedAlgorithm
        /// The raw key is not 32 bytes long.
        case invalidKeyLength
    }

    /// The length of raw Ed25519 private and public keys (RFC 8032).
    private static let keyLength = 32

    /// id-Ed25519 OBJECT IDENTIFIER ::= { 1 3 101 112 } (RFC 8410 section 3), DER encoded.
    private static let ed25519ObjectIdentifier: [UInt8] = [0x2b, 0x65, 0x70]

    /// Extract the raw private key from a PKCS#8 "BEGIN PRIVATE KEY" PEM (RFC 8410 section 7):
    ///
    ///     OneAsymmetricKey ::= SEQUENCE {
    ///         version                   Version,
    ///         privateKeyAlgorithm       AlgorithmIdentifier,
    ///         privateKey                OCTET STRING, -- containing CurvePrivateKey ::= OCTET STRING
    ///         attributes            [0] IMPLICIT Attributes OPTIONAL,
    ///         publicKey             [1] IMPLICIT BIT STRING OPTIONAL
    ///     }
    static func privateKey(from pem: Data) throws -> Data {
        var reader = DERReader(try der(from: pem, label: "PRIVATE KEY"))
        var oneAsymmetricKey = try reader.read(.sequence)
        _ = try oneAsymmetricKey.read(.integer)
        try readEd25519AlgorithmIdentifier(from: &oneAsymmetricKey)
        var curvePrivateKey = try oneAsymmetricKey.read(.octetString)
        let rawKey = try curvePrivateKey.read(.octetString).content
        // Any trailing optional attributes and public key are not needed.
        guard rawKey.count == keyLength else {
            throw Error.invalidKeyLength
        }
        return Data(rawKey)
    }

    /// Extract the raw public key from a "BEGIN PUBLIC KEY" PEM (RFC 8410 section 4):
    ///
    ///     SubjectPublicKeyInfo ::= SEQUENCE {
    ///         algorithm         AlgorithmIdentifier,
    ///         subjectPublicKey  BIT STRING
    ///     }
    static func publicKey(from pem: Data) throws -> Data {
        var reader = DERReader(try der(from: pem, label: "PUBLIC KEY"))
        var subjectPublicKeyInfo = try reader.read(.sequence)
        try readEd25519AlgorithmIdentifier(from: &subjectPublicKeyInfo)
        let subjectPublicKey = try subjectPublicKeyInfo.read(.bitString).content
        // The first byte of a BIT STRING is the number of unused bits, which is 0 for whole key bytes.
        guard subjectPublicKey.first == 0 else {
            throw Error.malformedKey
        }
        let rawKey = subjectPublicKey.dropFirst()
        guard rawKey.count == keyLength else {
            throw Error.invalidKeyLength
        }
        return Data(rawKey)
    }

    /// Read an AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }
    /// and require the algorithm to be id-Ed25519. RFC 8410 forbids parameters, but some encoders emit an
    /// explicit NULL, so anything after the identifier is ignored.
    private static func readEd25519AlgorithmIdentifier(from reader: inout DERReader) throws {
        var algorithmIdentifier = try reader.read(.sequence)
        let algorithm = try algorithmIdentifier.read(.objectIdentifier).content
        guard Array(algorithm) == ed25519ObjectIdentifier else {
            throw Error.unsupportedAlgorithm
        }
    }

    /// Strip the PEM armour with the given label and base64 decode the body to DER.
    private static func der(from pem: Data, label: String) throws -> Data {
        let header = "-----BEGIN \(label)-----"
        let footer = "-----END \(label)-----"
        guard let pemString = String(data: pem, encoding: .utf8),
            let headerRange = pemString.range(of: header),
            let footerRange = pemString.range(of: footer, range: headerRange.upperBound ..< pemString.endIndex)
            else {
                throw Error.missingPEMHeaders
        }
        let body = pemString[headerRange.upperBound ..< footerRange.lowerBound].filter { !$0.isWhitespace }
        guard let der = Data(base64Encoded: String(body)) else {
            throw Error.invalidBase64
        }
        return der
    }
}

// A minimal DER reader, sufficient for walking the fixed key structures of RFC 8410.
private struct DERReader {

    enum Tag: UInt8 {
        case integer = 0x02
        case bitString = 0x03
        case octetString = 0x04
        case objectIdentifier = 0x06
        case sequence = 0x30
    }

    /// The bytes being read; for a nested reader, the content of a single element.
    private let bytes: ArraySlice<UInt8>
    private var position: Int

    init(_ data: Data) {
        self.init(Array(data)[...])
    }

    private init(_ bytes: ArraySlice<UInt8>) {
        self.bytes = bytes
        self.position = bytes.startIndex
    }

    /// The bytes not yet read; for a nested reader over a primitive element, its whole content.
    var content: ArraySlice<UInt8> {
        return bytes[position...]
    }

    /// Read the next element, which must carry the given tag, returning a reader over its content.
    mutating func read(_ tag: Tag) throws -> DERReader {
        guard position < bytes.endIndex, bytes[position] == tag.rawValue else {
            throw Ed25519PEM.Error.malformedKey
        }
        position += 1
        let length = try readLength()
        guard length <= bytes.endIndex - position else {
            throw Ed25519PEM.Error.malformedKey
        }
        let elementContent = bytes[position ..< position + length]
        position += length
        return DERReader(elementContent)
    }

    /// Read a DER length: either a single byte below 0x80, or 0x80 | n followed by n big endian length bytes.
    private mutating func readLength() throws -> Int {
        guard position < bytes.endIndex else {
            throw Ed25519PEM.Error.malformedKey
        }
        let first = bytes[position]
        position += 1
        if first < 0x80 {
            return Int(first)
        }
        // 0x80 (indefinite length) is not valid in DER, and keys never need more than 4 length bytes.
        let count = Int(first & 0x7f)
        guard count >= 1, count <= 4, count <= bytes.endIndex - position else {
            throw Ed25519PEM.Error.malformedKey
        }
        var length: UInt32 = 0
        for _ in 0 ..< count {
            length = length << 8 | UInt32(bytes[position])
            position += 1
        }
        guard let value = Int(exactly: length) else {
            throw Ed25519PEM.Error.malformedKey
        }
        return value
    }
}
#endif
