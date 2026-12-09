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

import Testing

@testable import WebAuthn

struct CredentialPublicKeyTests {
    // Every input of up to two bytes, which is where a short-input indexing bug
    // like the old U2F branch (a one-byte 0x04 key sliced as if it were 65 bytes)
    // lives. None is a valid COSE key, so each must throw; a trap instead takes
    // the whole test run down, which is the point.
    @Test
    func shortInputsAreRejectedWithoutTrapping() {
        var accepted: [[UInt8]] = []
        func check(_ input: [UInt8]) {
            if (try? CredentialPublicKey(publicKeyBytes: input)) != nil { accepted.append(input) }
        }
        check([])
        for first in UInt8.min...UInt8.max {
            check([first])
            for second in UInt8.min...UInt8.max {
                check([first, second])
            }
        }
        #expect(accepted.isEmpty, "accepted as keys: \(accepted.prefix(5))")
    }

    // The `alg` label is a CBOR negative integer, whose argument can be any `UInt64`. Every value that is not a
    // known algorithm must throw, including those that don't fit in an `Int`.
    @Test(arguments: [UInt64(Int.max) - 1, UInt64(Int.max), UInt64(Int.max) + 1, UInt64.max])
    func algorithmLabelsOutsideTheKnownRangeAreRejected(argument: UInt64) {
        #expect(throws: WebAuthnError.unsupportedCOSEAlgorithm) {
            _ = try CredentialPublicKey(publicKeyBytes: Self.ec2Key(algorithmArgument: argument))
        }
    }

    /// A COSE key map holding only `kty` (EC2) and an `alg` of `-1 - algorithmArgument`.
    static func ec2Key(algorithmArgument: UInt64) -> [UInt8] {
        let argumentBytes = (0..<8).reversed().map { UInt8(truncatingIfNeeded: algorithmArgument >> ($0 * 8)) }
        return [0xa2, 0x01, 0x02, 0x03, 0x3b] + argumentBytes
    }

    // MARK: - RSA modulus size

    // The size is checked when the key is parsed, so these need no real key: any integer of the right length will do.

    @Test(arguments: [0, 1, 511, 512, 1024, 2040, 2047])
    func rsaModulusShorterThan2048BitsIsRejected(bitCount: Int) {
        #expect(throws: WebAuthnError.rsaModulusTooSmall) {
            _ = try CredentialPublicKey(publicKeyBytes: Self.rsaKey(modulus: Self.integer(bitCount: bitCount)))
        }
    }

    @Test(arguments: [2048, 2049, 3072, 4096])
    func rsaModulusOfAtLeast2048BitsIsAccepted(bitCount: Int) {
        #expect(throws: Never.self) {
            _ = try CredentialPublicKey(publicKeyBytes: Self.rsaKey(modulus: Self.integer(bitCount: bitCount)))
        }
    }

    /// Leading zero bytes add length but no strength, so a short modulus can't be padded past the check.
    @Test
    func leadingZerosDoNotCountTowardsTheRSAModulusSize() {
        let paddedTo2048Bits = [UInt8](repeating: 0, count: 128) + Self.integer(bitCount: 1024)
        #expect(paddedTo2048Bits.count * 8 == 2048)
        #expect(throws: WebAuthnError.rsaModulusTooSmall) {
            _ = try CredentialPublicKey(publicKeyBytes: Self.rsaKey(modulus: paddedTo2048Bits))
        }
        #expect(throws: Never.self) {
            _ = try CredentialPublicKey(publicKeyBytes: Self.rsaKey(modulus: [0] + Self.integer(bitCount: 2048)))
        }
    }

    @Test(
        arguments: [
            ([], 0), ([0], 0), ([0, 0], 0), ([1], 1), ([0x7f], 7), ([0x80], 8),
            ([0, 1, 0], 9), ([0xff, 0], 16), ([0, 0, 0x40, 0, 0], 23),
        ] as [([UInt8], Int)])
    func significantBitCountIgnoresLeadingZeros(bytes: [UInt8], expected: Int) {
        #expect(RSAPublicKeyData.significantBitCount(of: bytes) == expected)
    }

    @Test
    func minimumRSAModulusSizeIsPinned() {
        // A literal, so that changing the minimum is a deliberate edit here too.
        #expect(RSAPublicKeyData.minimumModulusBitCount == 2048)
    }

    /// An RS256 COSE key with the given modulus and a public exponent of 65537.
    static func rsaKey(modulus: [UInt8]) -> [UInt8] {
        TestCredentialPublicKeyBuilder()
            .kty(.rsaKey)
            .alg(.algRS256)
            .nCoordinate(modulus)
            .eCoordiante([0x01, 0x00, 0x01])
            .buildAsByteArray()
    }

    /// A big-endian odd integer exactly `bitCount` bits long, in as few bytes as hold it.
    static func integer(bitCount: Int) -> [UInt8] {
        guard bitCount > 0 else { return [] }
        var bytes = [UInt8](repeating: 0, count: (bitCount + 7) / 8)
        bytes[0] = 1 << UInt8((bitCount - 1) % 8)
        bytes[bytes.count - 1] |= 1
        return bytes
    }

    /// The modulus of a real 1024-bit RSA key, made with `openssl genrsa 1024`.
    static let realRSAModulusOf1024Bits: [UInt8] =
        """
        de3974ee2a9a3f07b52487ff4f8e954e6a2cc92e9169f1593742e0e7e7fbfa3e546265ab9e32a259b4e6edb2071b4bbc
        373ffa1777e96f5ea901d79a68d9b55a921aa53569f940b2fef6a99dc54a7309785eff5c9e7e6087484a45fe13b35344
        f07493d60cec68dac5805ddba615794903bfcf66106cbe283fd0808e3068244d
        """
        .filter { !$0.isWhitespace }.hexadecimal!
}
