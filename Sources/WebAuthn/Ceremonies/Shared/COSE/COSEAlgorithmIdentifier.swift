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

import Crypto

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// COSEAlgorithmIdentifier From §5.10.5. A number identifying a cryptographic algorithm. The algorithm
/// identifiers SHOULD be values registered in the IANA COSE Algorithms registry
/// [https://www.w3.org/TR/webauthn/#biblio-iana-cose-algs-reg], for instance, -7 for "ES256" and -257 for "RS256".
@nonexhaustive
public enum COSEAlgorithmIdentifier: Int, RawRepresentable, CaseIterable, Codable, Sendable {
    /// AlgES256 ECDSA with SHA-256
    case algES256 = -7
    /// AlgES384 ECDSA with SHA-384
    case algES384 = -35
    /// AlgES512 ECDSA with SHA-512
    case algES512 = -36

    /// AlgRS1 RSASSA-PKCS1-v1_5 with SHA-1
    case algRS1 = -65535
    /// AlgRS256 RSASSA-PKCS1-v1_5 with SHA-256
    case algRS256 = -257
    /// AlgRS384 RSASSA-PKCS1-v1_5 with SHA-384
    case algRS384 = -258
    /// AlgRS512 RSASSA-PKCS1-v1_5 with SHA-512
    case algRS512 = -259
    /// AlgPS256 RSASSA-PSS with SHA-256
    case algPS256 = -37
    /// AlgPS384 RSASSA-PSS with SHA-384
    case algPS384 = -38
    /// AlgPS512 RSASSA-PSS with SHA-512
    case algPS512 = -39
    // /// AlgEdDSA EdDSA
    // case algEdDSA = -8

    /// AlgMLDSA65 ML-DSA-65 (FIPS 204), as registered for COSE by RFC 9964
    ///
    /// A post-quantum signature algorithm. Its keys and signatures are much larger than the classical ones: the
    /// public key is 1,952 bytes and a signature 3,309 bytes, where a P-256 public key is 64 bytes. Before
    /// accepting it, check that your credential store and your request size limits have room.
    ///
    /// It is not in `[PublicKeyCredentialParameters].supported`, so a Relying Party has to ask for it, both at
    /// registration and in the `allowedAlgorithms` of authentication. On Apple platforms it needs macOS 26, iOS 26,
    /// tvOS 26, watchOS 26 or visionOS 26; on anything older a credential that uses it is refused with
    /// ``WebAuthnError/algorithmUnavailableOnThisPlatform``.
    case algMLDSA65 = -49
    /// AlgMLDSA87 ML-DSA-87 (FIPS 204), as registered for COSE by RFC 9964
    ///
    /// As ``algMLDSA65``, at a higher security level: the public key is 2,592 bytes and a signature 4,627 bytes.
    case algMLDSA87 = -50

    func hashAndCompare(data: Data, to compareHash: Data) -> Bool {
        switch self {
        case .algES256, .algRS256, .algPS256:
            return SHA256.hash(data: data) == compareHash
        case .algES384, .algRS384, .algPS384:
            return SHA384.hash(data: data) == compareHash
        case .algES512, .algRS512, .algPS512:
            return SHA512.hash(data: data) == compareHash
        case .algRS1:
            return Insecure.SHA1.hash(data: data) == compareHash
        case .algMLDSA65, .algMLDSA87:
            // ML-DSA signs the message itself, so no digest belongs to the algorithm.
            return false
        }
    }

    /// The COSE key type a credential public key must have to use this algorithm.
    var keyType: COSEKeyType {
        // Deliberately exhaustive: adding a case should force a decision here.
        switch self {
        case .algES256, .algES384, .algES512:
            return .ellipticKey
        case .algRS1, .algRS256, .algRS384, .algRS512, .algPS256, .algPS384, .algPS512:
            return .rsaKey
        case .algMLDSA65, .algMLDSA87:
            return .algorithmKeyPair
        }
    }
}
