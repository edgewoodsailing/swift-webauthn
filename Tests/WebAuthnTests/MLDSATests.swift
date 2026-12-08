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

import CBOR
import Crypto
import Testing

@testable import WebAuthn

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// ML-DSA credential public keys (RFC 9964): parsing the AKP key type, and verifying against signatures made by
/// another implementation.
///
/// On Apple platforms ML-DSA needs the 26 releases, so the tests that build or verify a key are skipped on anything
/// older, and `algorithmIsUnavailableOnOlderApplePlatforms` runs there in their place.
struct MLDSATests {
    static let algorithms: [COSEAlgorithmIdentifier] = [.algMLDSA65, .algMLDSA87]

    static func vector(for algorithm: COSEAlgorithmIdentifier) -> (publicKey: [UInt8], signature: [UInt8]) {
        algorithm == .algMLDSA87
            ? (MLDSATestVectors.mldsa87PublicKey, MLDSATestVectors.mldsa87Signature)
            : (MLDSATestVectors.mldsa65PublicKey, MLDSATestVectors.mldsa65Signature)
    }

    static func coseKey(_ algorithm: COSEAlgorithmIdentifier, publicKey: [UInt8]? = nil) -> [UInt8] {
        TestCredentialPublicKeyBuilder()
            .akp(algorithm, publicKey: publicKey ?? vector(for: algorithm).publicKey)
            .buildAsByteArray()
    }

    // MARK: - Verification

    @Test(.enabled(if: AKPPublicKey.isMLDSAAvailable), arguments: algorithms)
    func verifiesAnIndependentSignature(algorithm: COSEAlgorithmIdentifier) throws {
        let key = try CredentialPublicKey(publicKeyBytes: Self.coseKey(algorithm))
        #expect(key.key.algorithm == algorithm)
        try key.verify(signature: Self.vector(for: algorithm).signature, data: MLDSATestVectors.message)
    }

    @Test(.enabled(if: AKPPublicKey.isMLDSAAvailable), arguments: algorithms)
    func rejectsASignatureOverOtherData(algorithm: COSEAlgorithmIdentifier) throws {
        let key = try CredentialPublicKey(publicKeyBytes: Self.coseKey(algorithm))
        #expect(throws: WebAuthnError.invalidSignature) {
            try key.verify(signature: Self.vector(for: algorithm).signature, data: MLDSATestVectors.message + [0])
        }
    }

    @Test(.enabled(if: AKPPublicKey.isMLDSAAvailable), arguments: algorithms)
    func rejectsAnAlteredSignature(algorithm: COSEAlgorithmIdentifier) throws {
        let key = try CredentialPublicKey(publicKeyBytes: Self.coseKey(algorithm))
        var signature = Self.vector(for: algorithm).signature
        signature[signature.count / 2] ^= 0x01
        #expect(throws: WebAuthnError.invalidSignature) {
            try key.verify(signature: signature, data: MLDSATestVectors.message)
        }
        #expect(throws: WebAuthnError.invalidSignature) {
            try key.verify(signature: [UInt8](), data: MLDSATestVectors.message)
        }
    }

    @Test(.enabled(if: AKPPublicKey.isMLDSAAvailable), arguments: algorithms)
    func rejectsASignatureFromAnotherKey(algorithm: COSEAlgorithmIdentifier) throws {
        var otherPublicKey = Self.vector(for: algorithm).publicKey
        otherPublicKey[otherPublicKey.count / 2] ^= 0x01
        let key = try CredentialPublicKey(publicKeyBytes: Self.coseKey(algorithm, publicKey: otherPublicKey))
        #expect(throws: WebAuthnError.invalidSignature) {
            try key.verify(signature: Self.vector(for: algorithm).signature, data: MLDSATestVectors.message)
        }
    }

    // MARK: - Parsing

    @Test(.enabled(if: !AKPPublicKey.isMLDSAAvailable), arguments: algorithms)
    func algorithmIsUnavailableOnOlderApplePlatforms(algorithm: COSEAlgorithmIdentifier) {
        #expect(throws: WebAuthnError.algorithmUnavailableOnThisPlatform) {
            _ = try CredentialPublicKey(publicKeyBytes: Self.coseKey(algorithm))
        }
    }

    /// The public key must be exactly as long as FIPS 204 says, so ML-DSA-65 and ML-DSA-87 keys can't be swapped.
    @Test(arguments: [
        (COSEAlgorithmIdentifier.algMLDSA65, 0), (.algMLDSA65, 1951), (.algMLDSA65, 1953), (.algMLDSA65, 2592),
        (.algMLDSA87, 0), (.algMLDSA87, 1952), (.algMLDSA87, 2591), (.algMLDSA87, 2593),
    ])
    func publicKeyOfTheWrongLengthIsRejected(algorithm: COSEAlgorithmIdentifier, length: Int) {
        let key = Self.coseKey(algorithm, publicKey: [UInt8](repeating: 0x5a, count: length))
        #expect(throws: WebAuthnError.invalidAKPPublicKey) {
            _ = try CredentialPublicKey(publicKeyBytes: key)
        }
    }

    @Test(arguments: algorithms)
    func akpKeyWithoutAPublicKeyIsRejected(algorithm: COSEAlgorithmIdentifier) {
        let key = TestCredentialPublicKeyBuilder().kty(.algorithmKeyPair).alg(algorithm).buildAsByteArray()
        #expect(throws: WebAuthnError.invalidAKPPublicKey) {
            _ = try CredentialPublicKey(publicKeyBytes: key)
        }
    }

    /// An AKP key can't declare a classical algorithm.
    @Test(arguments: [COSEAlgorithmIdentifier.algES256, .algRS256, .algPS256, .algRS1])
    func classicalAlgorithmOnAnAKPKeyIsRejected(algorithm: COSEAlgorithmIdentifier) {
        let key = Self.coseKey(algorithm, publicKey: MLDSATestVectors.mldsa65PublicKey)
        #expect(throws: WebAuthnError.unsupportedCOSEAlgorithmForAKPPublicKey) {
            _ = try CredentialPublicKey(publicKeyBytes: key)
        }
    }

    /// A classical key can't declare ML-DSA. If it could, the credential would be reported as quantum-resistant.
    @Test(arguments: algorithms)
    func mlDSAOnAnEllipticCurveKeyIsRejected(algorithm: COSEAlgorithmIdentifier) {
        let key = TestCredentialPublicKeyBuilder().validMockECDSA().alg(algorithm).buildAsByteArray()
        #expect(throws: WebAuthnError.unsupportedCOSEAlgorithmForEC2PublicKey) {
            _ = try CredentialPublicKey(publicKeyBytes: key)
        }
    }

    /// ML-DSA-44 (-48) is registered by RFC 9964, but swift-crypto does not provide it, so it is an unknown
    /// algorithm here.
    @Test
    func mlDSA44IsNotSupported() {
        #expect(COSEAlgorithmIdentifier(rawValue: -48) == nil)
        var key = TestCredentialPublicKey()
        key.kty = .unsignedInt(COSEKeyType.algorithmKeyPair.rawValue)
        key.alg = .negativeInt(47)
        key.pub = .byteString([UInt8](repeating: 0x5a, count: 1312))
        #expect(throws: WebAuthnError.unsupportedCOSEAlgorithm) {
            _ = try CredentialPublicKey(publicKeyBytes: key.byteArrayRepresentation)
        }
    }

    // MARK: - Ceremonies

    /// A whole registration and authentication with an ML-DSA credential, signing as an authenticator would. The
    /// defaults refuse ML-DSA at both ceremonies until the Relying Party asks for it.
    @Test(.enabled(if: AKPPublicKey.isMLDSAAvailable), arguments: algorithms)
    func registersAndAuthenticates(algorithm: COSEAlgorithmIdentifier) async throws {
        guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            return
        }
        let signer = try Signer(algorithm)
        let coseKey = Self.coseKey(algorithm, publicKey: signer.publicKey)

        // Registration
        let attestationObject = TestKeyConfiguration.ecdsa.attestationObjectBuilder
            .authData(TestKeyConfiguration.ecdsa.authDataBuilder.attestedCredData(credentialPublicKey: coseKey).noExtensionData())
            .build()
            .cborEncoded
        await #expect(throws: WebAuthnError.unsupportedCredentialPublicKeyAlgorithm) {
            try await finishRegistration(attestationObject: attestationObject, algorithms: .supported)
        }
        let credential = try await finishRegistration(attestationObject: attestationObject, algorithms: .postQuantumPreferred)
        #expect(credential.publicKey == coseKey)
        #expect(credential.algorithm == algorithm)
        #expect(credential.algorithm.isQuantumResistant)

        // Authentication
        let authenticatorData = TestAuthDataBuilder().validAuthenticationMock().counter([0, 0, 0, 1]).build().byteArrayRepresentation
        // Encode the client data once: re-encoding can reorder keys and invalidate the signature.
        let clientData = TestClientDataJSON(type: "webauthn.get").jsonBytes
        let signature = try signer.sign(authenticatorData + SHA256.hash(data: clientData))

        #expect(throws: WebAuthnError.credentialAlgorithmNotAllowed) {
            try finishAuthentication(clientData, authenticatorData, signature, key: credential.publicKey, allowed: .supported)
        }
        let verified = try finishAuthentication(
            clientData, authenticatorData, signature, key: credential.publicKey,
            allowed: .postQuantumPreferred)
        #expect(verified.algorithm == algorithm)
        #expect(verified.newSignCount == 1)

        var alteredSignature = signature
        alteredSignature[0] ^= 0x01
        #expect(throws: WebAuthnError.invalidSignature) {
            try finishAuthentication(
                clientData, authenticatorData, alteredSignature, key: credential.publicKey, allowed: .quantumResistant)
        }
    }

    /// A policy of `.quantumResistant` turns away a classical credential, even with a valid signature.
    @Test
    func quantumResistantPolicyRejectsAClassicalCredential() throws {
        let authenticatorData = TestAuthDataBuilder().validAuthenticationMock().counter([0, 0, 0, 1]).build().byteArrayRepresentation
        let clientData = TestClientDataJSON(type: "webauthn.get").jsonBytes
        let signature = try TestECCKeyPair.sign(data: Data(authenticatorData) + SHA256.hash(data: clientData))
        let key = TestKeyConfiguration.ecdsa.credentialPublicKey
        _ = try finishAuthentication(clientData, authenticatorData, signature, key: key, allowed: [.algES256])
        #expect(throws: WebAuthnError.credentialAlgorithmNotAllowed) {
            try finishAuthentication(clientData, authenticatorData, signature, key: key, allowed: .quantumResistant)
        }
    }

    /// Signs with a new ML-DSA private key, as an authenticator would.
    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    private enum Signer {
        case mldsa65(MLDSA65.PrivateKey)
        case mldsa87(MLDSA87.PrivateKey)

        init(_ algorithm: COSEAlgorithmIdentifier) throws {
            self = algorithm == .algMLDSA87 ? .mldsa87(try MLDSA87.PrivateKey()) : .mldsa65(try MLDSA65.PrivateKey())
        }

        var publicKey: [UInt8] {
            switch self {
            case .mldsa65(let key): [UInt8](key.publicKey.rawRepresentation)
            case .mldsa87(let key): [UInt8](key.publicKey.rawRepresentation)
            }
        }

        func sign(_ data: [UInt8]) throws -> [UInt8] {
            switch self {
            case .mldsa65(let key): [UInt8](try key.signature(for: data))
            case .mldsa87(let key): [UInt8](try key.signature(for: data))
            }
        }
    }

    private var webAuthnManager: WebAuthnManager {
        WebAuthnManager(
            configuration: .init(
                relyingPartyID: "example.com",
                relyingPartyName: "Testy test",
                relyingPartyOrigin: "https://example.com"
            ),
            challengeGenerator: .mock(generate: [1, 0, 1])
        )
    }

    private func finishRegistration(
        attestationObject: [UInt8],
        algorithms: [PublicKeyCredentialParameters]
    ) async throws -> Credential {
        let rawID: [UInt8] = [0, 1, 0, 1, 0, 1]
        return try await webAuthnManager.finishRegistration(
            challenge: TestConstants.mockChallenge,
            credentialCreationData: RegistrationCredential(
                id: rawID.base64URLEncodedString(),
                type: .publicKey,
                rawID: rawID,
                attestationResponse: AuthenticatorAttestationResponse(
                    clientDataJSON: TestClientDataJSON().jsonBytes,
                    attestationObject: attestationObject
                )
            ),
            supportedPublicKeyAlgorithms: algorithms,
            confirmCredentialIDNotRegisteredYet: { _ in true }
        )
    }

    @discardableResult
    private func finishAuthentication(
        _ clientDataJSON: [UInt8],
        _ authenticatorData: [UInt8],
        _ signature: [UInt8],
        key credentialPublicKey: [UInt8],
        allowed allowedAlgorithms: Set<COSEAlgorithmIdentifier>
    ) throws -> VerifiedAuthentication {
        try webAuthnManager.finishAuthentication(
            credential: AuthenticationCredential(
                id: TestConstants.mockCredentialID.base64URLEncodedString(),
                rawID: TestConstants.mockCredentialID,
                response: AuthenticatorAssertionResponse(
                    clientDataJSON: clientDataJSON,
                    authenticatorData: authenticatorData,
                    signature: signature,
                    userHandle: nil,
                    attestationObject: nil
                ),
                authenticatorAttachment: .platform,
                type: .publicKey
            ),
            expectedChallenge: TestConstants.mockChallenge,
            credentialPublicKey: credentialPublicKey,
            credentialCurrentSignCount: 0,
            allowedAlgorithms: allowedAlgorithms
        )
    }

    // MARK: - Opting in

    @Test
    func postQuantumPreferredListIsPinned() {
        // Literals, so that changing what the list offers, or in which order, is a deliberate edit here too.
        let classical: [COSEAlgorithmIdentifier] = [
            .algES256, .algES384, .algES512,
            .algRS256, .algRS384, .algRS512,
            .algPS256, .algPS384, .algPS512,
        ]
        let postQuantum: [COSEAlgorithmIdentifier] = AKPPublicKey.isMLDSAAvailable ? [.algMLDSA65, .algMLDSA87] : []
        let list = [PublicKeyCredentialParameters].postQuantumPreferred
        #expect(list.map(\.alg) == postQuantum + classical)
        #expect(list.allSatisfy { $0.type == .publicKey })
        #expect(!list.map(\.alg).contains(.algRS1))
        #expect(Set<COSEAlgorithmIdentifier>.postQuantumPreferred == Set(postQuantum + classical))
    }

    /// The list goes out in the registration options in its own order, which is the Relying Party's preference.
    @Test
    func beginRegistrationOffersThePostQuantumPreferredListInOrder() {
        let options = webAuthnManager.beginRegistration(
            user: .init(id: [1, 2, 3], name: "name", displayName: "display name"),
            publicKeyCredentialParameters: .postQuantumPreferred
        )
        #expect(options.publicKeyCredentialParameters == .postQuantumPreferred)
    }

    @Test
    func coseIdentifiersMatchRFC9964() {
        #expect(COSEAlgorithmIdentifier.algMLDSA65.rawValue == -49)
        #expect(COSEAlgorithmIdentifier.algMLDSA87.rawValue == -50)
        #expect(COSEKeyType.algorithmKeyPair.rawValue == 7)
        #expect(COSEKey.pub.cbor == .negativeInt(0))
    }
}
