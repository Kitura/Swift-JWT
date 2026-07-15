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

    // Initialize a signer using the raw 32 byte Ed25519 private key.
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
            privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: key)
        } catch {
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

    // Initialize a verifier using the raw 32 byte Ed25519 public key.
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
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: key)
            return publicKey.isValidSignature(signature, for: data)
        } catch {
            Log.error("Verification failed: \(error)")
            return false
        }
    }
}
#endif
