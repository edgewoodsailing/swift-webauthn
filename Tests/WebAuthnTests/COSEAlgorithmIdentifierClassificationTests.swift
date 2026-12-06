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

import Testing
import WebAuthn

struct COSEAlgorithmIdentifierClassificationTests {
    @Test
    func noCurrentAlgorithmIsQuantumResistant() {
        // ECDSA, RSA and RSA-PSS are all quantum-vulnerable. Update this when ML-DSA is added.
        #expect(COSEAlgorithmIdentifier.allCases.allSatisfy { !$0.isQuantumResistant })
        #expect(Set<COSEAlgorithmIdentifier>.quantumResistant.isEmpty)
    }

    @Test
    func onlyRS1IsDeprecated() {
        #expect(Set<COSEAlgorithmIdentifier>.deprecated == [.algRS1])
        #expect(COSEAlgorithmIdentifier.algRS1.isDeprecated)
        #expect(!COSEAlgorithmIdentifier.algES256.isDeprecated)
    }

    @Test(arguments: COSEAlgorithmIdentifier.allCases)
    func setsAgreeWithProperties(algorithm: COSEAlgorithmIdentifier) {
        #expect(Set<COSEAlgorithmIdentifier>.quantumResistant.contains(algorithm) == algorithm.isQuantumResistant)
        #expect(Set<COSEAlgorithmIdentifier>.deprecated.contains(algorithm) == algorithm.isDeprecated)
    }

    @Test
    func supportedContainsNoDeprecatedAlgorithm() {
        let supported = Set([PublicKeyCredentialParameters].supported.map(\.alg))
        #expect(supported.isDisjoint(with: .deprecated))
    }

    @Test
    func setsCompose() {
        let policy = Set<COSEAlgorithmIdentifier>.quantumResistant.union([.algES256, .algRS1])
            .subtracting(.deprecated)
        #expect(policy == [.algES256])
    }
}
