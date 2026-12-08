//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2022 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import CBOR
import Crypto
import _CryptoExtras

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

protocol PublicKey: Sendable {
    var algorithm: COSEAlgorithmIdentifier { get }
    /// Verify a signature was signed with the private key corresponding to the public key.
    func verify(signature: some DataProtocol, data: some DataProtocol) throws
}

enum CredentialPublicKey: Sendable {
    case okp(OKPPublicKey)
    case ec2(EC2PublicKey)
    case rsa(RSAPublicKeyData)
    case akp(AKPPublicKey)

    var key: any PublicKey {
        switch self {
        case .okp(let key):
            return key
        case .ec2(let key):
            return key
        case .rsa(let key):
            return key
        case .akp(let key):
            return key
        }
    }

    init(publicKeyBytes: [UInt8]) throws {
        let publicKeyObject: CBOR
        do {
            publicKeyObject = try CBOR.decode(publicKeyBytes, options: CBORDecodingOptions(maximumDepth: 16))
        } catch {
            throw WebAuthnError.badPublicKeyBytes
        }

        // The credential public key is always a COSE_Key (WebAuthn §6.5.1),
        // U2F authenticators included: the client converts their raw key. The
        // raw 0x04 || x || y form only exists when a relying party builds it
        // from this COSE_Key to verify a `fido-u2f` attestation (§8.6).
        // There used to be a branch here treating a leading 0x04 as a raw U2F
        // key. A real one never reached it (65 raw bytes are not one CBOR item,
        // so the decode above throws), but a one-byte key of 0x04 decodes as the
        // integer 4, and slicing 65 bytes out of it crashed the relying party.

        guard let keyTypeRaw = publicKeyObject[COSEKey.kty.cbor],
            case .unsignedInt(let keyTypeInt) = keyTypeRaw,
            let keyType = COSEKeyType(rawValue: keyTypeInt)
        else {
            throw WebAuthnError.invalidKeyType
        }

        guard let algorithmRaw = publicKeyObject[COSEKey.alg.cbor],
            case .negativeInt(let algorithmNegative) = algorithmRaw
        else {
            throw WebAuthnError.invalidAlgorithm
        }
        // CBOR stores a negative integer as its distance below -1: `.negativeInt(n)` is -1 - n.
        // The argument is a `UInt64`, so convert it with a failable initializer: a value above `Int.max` is not
        // an algorithm this library knows, and must be rejected like any other. `-1 - offset` cannot overflow.
        guard let offset = Int(exactly: algorithmNegative),
            let algorithm = COSEAlgorithmIdentifier(rawValue: -1 - offset)
        else {
            throw WebAuthnError.unsupportedCOSEAlgorithm
        }

        // The key type and the algorithm must agree. Otherwise a key could declare an algorithm it can never be
        // verified with, and a classical key that declared ML-DSA would be reported as quantum-resistant.
        switch keyType {
        case .ellipticKey:
            guard algorithm.keyType == keyType else { throw WebAuthnError.unsupportedCOSEAlgorithmForEC2PublicKey }
            self = try .ec2(EC2PublicKey(publicKeyObject: publicKeyObject, algorithm: algorithm))
        case .rsaKey:
            guard algorithm.keyType == keyType else { throw WebAuthnError.unsupportedCOSEAlgorithmForRSAPublicKey }
            self = try .rsa(RSAPublicKeyData(publicKeyObject: publicKeyObject, algorithm: algorithm))
        case .algorithmKeyPair:
            guard algorithm.keyType == keyType else { throw WebAuthnError.unsupportedCOSEAlgorithmForAKPPublicKey }
            self = try .akp(AKPPublicKey(publicKeyObject: publicKeyObject, algorithm: algorithm))
        case .octetKey:
            // self = try .okp(OKPPublicKey(publicKeyObject: publicKeyObject, algorithm: algorithm))
            throw WebAuthnError.unsupported
        }
    }

    /// Verify a signature was signed with the private key corresponding to the provided public key.
    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        try key.verify(signature: signature, data: data)
    }
}

struct EC2PublicKey: PublicKey, Sendable {
    let algorithm: COSEAlgorithmIdentifier
    /// The curve on which we derive the signature from.
    let curve: COSECurve
    /// A byte string 32 bytes in length that holds the x coordinate of the key.
    let xCoordinate: [UInt8]
    /// A byte string 32 bytes in length that holds the y coordinate of the key.
    let yCoordinate: [UInt8]

    var rawRepresentation: [UInt8] { xCoordinate + yCoordinate }

    init(algorithm: COSEAlgorithmIdentifier, curve: COSECurve, xCoordinate: [UInt8], yCoordinate: [UInt8]) {
        self.algorithm = algorithm
        self.curve = curve
        self.xCoordinate = xCoordinate
        self.yCoordinate = yCoordinate
    }

    init(publicKeyObject: CBOR, algorithm: COSEAlgorithmIdentifier) throws(WebAuthnError) {
        self.algorithm = algorithm

        // Curve is key -1, X Coordinate is key -2 and Y Coordinate is key -3, which CBOR stores
        // as `.negativeInt(0)`, `.negativeInt(1)` and `.negativeInt(2)`.
        guard let curveRaw = publicKeyObject[COSEKey.crv.cbor],
            case .unsignedInt(let curve) = curveRaw,
            let coseCurve = COSECurve(rawValue: curve)
        else {
            throw .invalidCurve
        }
        self.curve = coseCurve

        guard let xCoordRaw = publicKeyObject[COSEKey.x.cbor],
            case .byteString(let xCoordinateBytes) = xCoordRaw
        else {
            throw .invalidXCoordinate
        }
        xCoordinate = xCoordinateBytes
        guard let yCoordRaw = publicKeyObject[COSEKey.y.cbor],
            case .byteString(let yCoordinateBytes) = yCoordRaw
        else {
            throw .invalidYCoordinate
        }
        yCoordinate = yCoordinateBytes
    }

    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        switch algorithm {
        case .algES256:
            let ecdsaSignature = try P256.Signing.ECDSASignature(derRepresentation: signature)
            guard
                try P256.Signing.PublicKey(rawRepresentation: rawRepresentation)
                    .isValidSignature(ecdsaSignature, for: data)
            else {
                throw WebAuthnError.invalidSignature
            }
        case .algES384:
            let ecdsaSignature = try P384.Signing.ECDSASignature(derRepresentation: signature)
            guard
                try P384.Signing.PublicKey(rawRepresentation: rawRepresentation)
                    .isValidSignature(ecdsaSignature, for: data)
            else {
                throw WebAuthnError.invalidSignature
            }
        case .algES512:
            let ecdsaSignature = try P521.Signing.ECDSASignature(derRepresentation: signature)
            guard
                try P521.Signing.PublicKey(rawRepresentation: rawRepresentation)
                    .isValidSignature(ecdsaSignature, for: data)
            else {
                throw WebAuthnError.invalidSignature
            }
        default:
            throw WebAuthnError.unsupportedCredentialPublicKeyAlgorithm
        }
    }
}

struct RSAPublicKeyData: PublicKey, Sendable {
    let algorithm: COSEAlgorithmIdentifier
    // swiftlint:disable:next identifier_name
    let n: [UInt8]
    // swiftlint:disable:next identifier_name
    let e: [UInt8]

    var rawRepresentation: [UInt8] { n + e }

    /// The shortest modulus accepted, in bits.
    ///
    /// NIST SP 800-131A disallows generating signatures with a shorter RSA key. The check is made here, when the key
    /// is parsed, so that it covers registration as well as authentication, and does not depend on which version of
    /// swift-crypto is in use: before 4.5.2 it accepts a modulus as short as 512 bits.
    static let minimumModulusBitCount = 2048

    init(publicKeyObject: CBOR, algorithm: COSEAlgorithmIdentifier) throws(WebAuthnError) {
        self.algorithm = algorithm

        guard let nRaw = publicKeyObject[COSEKey.n.cbor],
            case .byteString(let nBytes) = nRaw
        else {
            throw .invalidModulus
        }
        guard Self.significantBitCount(of: nBytes) >= Self.minimumModulusBitCount else {
            throw .rsaModulusTooSmall
        }
        n = nBytes

        guard let eRaw = publicKeyObject[COSEKey.e.cbor],
            case .byteString(let eBytes) = eRaw
        else {
            throw .invalidExponent
        }
        e = eBytes
    }

    /// The length in bits of a big-endian unsigned integer, not counting leading zeros.
    static func significantBitCount(of bigEndianBytes: [UInt8]) -> Int {
        guard let firstNonZero = bigEndianBytes.firstIndex(where: { $0 != 0 }) else { return 0 }
        return (bigEndianBytes.count - firstNonZero) * 8 - bigEndianBytes[firstNonZero].leadingZeroBitCount
    }

    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        let rsaSignature = _RSA.Signing.RSASignature(rawRepresentation: signature)

        // Each algorithm names its own digest, so hash here and verify the digest. The overloads of
        // `isValidSignature` that take the message always hash it with SHA-256, whatever the padding.
        func isValid(_ digest: some Digest, padding: _RSA.Signing.Padding) throws -> Bool {
            try _RSA.Signing.PublicKey(n: n, e: e).isValidSignature(rsaSignature, for: digest, padding: padding)
        }

        // With `.PSS`, swift-crypto uses the digest's hash function for MGF1 too, and a salt as long as the digest.
        // RFC 8230 §2 requires exactly that of PS256, PS384 and PS512.
        //
        // Deliberately exhaustive: adding a case should force a decision here.
        let signatureIsValid: Bool
        switch algorithm {
        case .algRS1:
            signatureIsValid = try isValid(Insecure.SHA1.hash(data: data), padding: .insecurePKCS1v1_5)
        case .algRS256:
            signatureIsValid = try isValid(SHA256.hash(data: data), padding: .insecurePKCS1v1_5)
        case .algRS384:
            signatureIsValid = try isValid(SHA384.hash(data: data), padding: .insecurePKCS1v1_5)
        case .algRS512:
            signatureIsValid = try isValid(SHA512.hash(data: data), padding: .insecurePKCS1v1_5)
        case .algPS256:
            signatureIsValid = try isValid(SHA256.hash(data: data), padding: .PSS)
        case .algPS384:
            signatureIsValid = try isValid(SHA384.hash(data: data), padding: .PSS)
        case .algPS512:
            signatureIsValid = try isValid(SHA512.hash(data: data), padding: .PSS)
        case .algES256, .algES384, .algES512, .algMLDSA65, .algMLDSA87:
            throw WebAuthnError.unsupportedCOSEAlgorithmForRSAPublicKey
        }

        guard signatureIsValid else { throw WebAuthnError.invalidSignature }
    }
}

/// An Algorithm Key Pair (AKP) public key: the COSE key type of ML-DSA (RFC 9964), whose format is defined by the
/// algorithm alone.
struct AKPPublicKey: PublicKey, Sendable {
    let algorithm: COSEAlgorithmIdentifier
    /// The public key in the encoding its algorithm defines. For ML-DSA that is the FIPS 204 `pk`.
    let publicKey: [UInt8]

    /// Whether this operating system version can verify ML-DSA signatures.
    ///
    /// On Apple platforms swift-crypto's ML-DSA is CryptoKit's, which needs the 26 releases. Elsewhere swift-crypto
    /// brings its own implementation.
    static var isMLDSAAvailable: Bool {
        if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, macCatalyst 26.0, visionOS 26.0, *) {
            return true
        }
        return false
    }

    init(publicKeyObject: CBOR, algorithm: COSEAlgorithmIdentifier) throws(WebAuthnError) {
        self.algorithm = algorithm

        // The lengths are FIPS 204's, table 2. Deliberately exhaustive: adding a case should force a decision here.
        let publicKeyLength: Int
        switch algorithm {
        case .algMLDSA65:
            publicKeyLength = 1952
        case .algMLDSA87:
            publicKeyLength = 2592
        case .algES256, .algES384, .algES512,
            .algRS1, .algRS256, .algRS384, .algRS512,
            .algPS256, .algPS384, .algPS512:
            throw .unsupportedCOSEAlgorithmForAKPPublicKey
        }

        guard let publicKeyRaw = publicKeyObject[COSEKey.pub.cbor],
            case .byteString(let publicKeyBytes) = publicKeyRaw,
            publicKeyBytes.count == publicKeyLength
        else {
            throw .invalidAKPPublicKey
        }
        publicKey = publicKeyBytes

        // Refuse the key where it could not be verified, so that it can't be registered there either.
        guard Self.isMLDSAAvailable else { throw .algorithmUnavailableOnThisPlatform }
    }

    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw WebAuthnError.algorithmUnavailableOnThisPlatform
        }

        // WebAuthn signs `authenticatorData || SHA-256(clientDataJSON)` with pure ML-DSA and an empty context
        // (RFC 9964 §2), which is what `isValidSignature(_:for:)` verifies.
        let signatureIsValid: Bool
        switch algorithm {
        case .algMLDSA65:
            signatureIsValid = try MLDSA65.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: data)
        case .algMLDSA87:
            signatureIsValid = try MLDSA87.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: data)
        case .algES256, .algES384, .algES512,
            .algRS1, .algRS256, .algRS384, .algRS512,
            .algPS256, .algPS384, .algPS512:
            throw WebAuthnError.unsupportedCOSEAlgorithmForAKPPublicKey
        }

        guard signatureIsValid else { throw WebAuthnError.invalidSignature }
    }
}

/// Currently not in use
struct OKPPublicKey: PublicKey, Sendable {
    let algorithm: COSEAlgorithmIdentifier
    let curve: UInt64
    let xCoordinate: [UInt8]

    init(publicKeyObject: CBOR, algorithm: COSEAlgorithmIdentifier) throws(WebAuthnError) {
        self.algorithm = algorithm
        // Curve is key -1, stored as `.negativeInt(0)`.
        guard let curveRaw = publicKeyObject[.negativeInt(0)], case .unsignedInt(let curve) = curveRaw else {
            throw .invalidCurve
        }
        self.curve = curve
        // X Coordinate is key -2, stored as `.negativeInt(1)`.
        guard let xCoordRaw = publicKeyObject[.negativeInt(1)],
            case .byteString(let xCoordinateBytes) = xCoordRaw
        else {
            throw .invalidXCoordinate
        }
        xCoordinate = xCoordinateBytes
    }

    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        throw WebAuthnError.unsupported
    }
}
