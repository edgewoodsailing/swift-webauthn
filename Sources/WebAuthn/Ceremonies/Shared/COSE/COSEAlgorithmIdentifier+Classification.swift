//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2026 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

extension COSEAlgorithmIdentifier {
    /// Whether the algorithm is believed to resist attack by a cryptographically relevant quantum computer.
    ///
    /// ECDSA, EdDSA and RSA are quantum-vulnerable: NIST IR 8547 deprecates them after 2030 and disallows them after
    /// 2035. Post-quantum signature algorithms such as ML-DSA (FIPS 204) are quantum-resistant.
    ///
    /// ``algMLDSA65`` and ``algMLDSA87`` are the quantum-resistant algorithms Swift WebAuthn verifies.
    public var isQuantumResistant: Bool {
        // Deliberately exhaustive: adding a case should force a decision here.
        switch self {
        case .algES256, .algES384, .algES512,
            .algRS1, .algRS256, .algRS384, .algRS512,
            .algPS256, .algPS384, .algPS512:
            return false
        case .algMLDSA65, .algMLDSA87:
            return true
        }
    }

    /// Whether the algorithm relies on a component that a standards body has deprecated, independent of the move to
    /// post-quantum cryptography.
    ///
    /// ``algRS1`` is deprecated because it uses SHA-1. Quantum-vulnerable algorithms that are still acceptable today,
    /// such as ``algES256``, are not marked as deprecated; use ``isQuantumResistant`` for that distinction.
    public var isDeprecated: Bool {
        // Deliberately exhaustive: adding a case should force a decision here.
        switch self {
        case .algRS1:
            return true
        case .algES256, .algES384, .algES512,
            .algRS256, .algRS384, .algRS512,
            .algPS256, .algPS384, .algPS512,
            .algMLDSA65, .algMLDSA87:
            return false
        }
    }
}

extension Set where Element == COSEAlgorithmIdentifier {
    /// The algorithms in `[PublicKeyCredentialParameters].supported`, as a set.
    ///
    /// This is the default `allowedAlgorithms` policy for
    /// ``WebAuthnManager/finishAuthentication(credential:expectedChallenge:credentialPublicKey:credentialCurrentSignCount:requireUserVerification:allowedAlgorithms:)``,
    /// so credentials whose algorithm the library no longer recommends, such as ``COSEAlgorithmIdentifier/algRS1``,
    /// are refused at authentication as well as at registration.
    public static var supported: Self {
        Set([PublicKeyCredentialParameters].supported.map(\.alg))
    }

    /// The algorithms in `[PublicKeyCredentialParameters].postQuantumPreferred`, as a set: ``supported`` and the
    /// post-quantum algorithms this platform can verify.
    ///
    /// Pass it as `allowedAlgorithms` to
    /// ``WebAuthnManager/finishAuthentication(credential:expectedChallenge:credentialPublicKey:credentialCurrentSignCount:requireUserVerification:allowedAlgorithms:)``
    /// when you register credentials with that list.
    public static var postQuantumPreferred: Self {
        Set([PublicKeyCredentialParameters].postQuantumPreferred.map(\.alg))
    }

    /// Every algorithm Swift WebAuthn can verify that is quantum-resistant.
    ///
    /// Membership only grows, as the library adds post-quantum algorithms, so a policy built on this set never loses
    /// an algorithm on upgrade. For the same reason, an algorithm stays in this set even if it is later deprecated:
    /// build policies as `.quantumResistant.subtracting(.deprecated)` so that deprecation takes effect.
    ///
    /// - Important: No authenticator in general use creates ML-DSA credentials yet, so a policy that accepts only
    ///   `.quantumResistant` rejects practically every credential today. Combine it with the classical algorithms you
    ///   still accept, for example `.quantumResistant.union([.algES256])`.
    public static var quantumResistant: Self {
        Set(COSEAlgorithmIdentifier.allCases.filter(\.isQuantumResistant))
    }

    /// Every algorithm Swift WebAuthn can verify that relies on a deprecated component, such as SHA-1.
    ///
    /// Membership grows only when a standards body deprecates something. Subtract it from a policy to make sure
    /// deprecated algorithms are never accepted, for example `myAlgorithms.subtracting(.deprecated)`.
    public static var deprecated: Self {
        Set(COSEAlgorithmIdentifier.allCases.filter(\.isDeprecated))
    }
}
