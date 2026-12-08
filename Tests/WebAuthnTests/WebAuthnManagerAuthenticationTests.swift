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
import Testing

@testable import WebAuthn

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

struct WebAuthnManagerAuthenticationTests {
    var webAuthnManager: WebAuthnManager!

    let challenge: [UInt8] = [1, 0, 1]
    let relyingPartyID = "example.com"
    let relyingPartyName = "Testy test"
    let relyingPartyOrigin = "https://example.com"

    init() {
        let configuration = WebAuthnManager.Configuration(
            relyingPartyID: relyingPartyID,
            relyingPartyName: relyingPartyName,
            relyingPartyOrigin: relyingPartyOrigin
        )
        webAuthnManager = .init(configuration: configuration, challengeGenerator: .mock(generate: challenge))
    }

    @Test
    func beginAuthentication() async throws {
        let allowCredentials: [PublicKeyCredentialDescriptor] = [.init(type: .publicKey, id: [1, 0, 2, 30])]
        let options = webAuthnManager.beginAuthentication(
            timeout: .seconds(1234),
            allowCredentials: allowCredentials,
            userVerification: .preferred
        )

        #expect(options.challenge == challenge)
        #expect(options.timeout == .seconds(1234))
        #expect(options.relyingPartyID == relyingPartyID)
        #expect(options.allowCredentials == allowCredentials)
        #expect(options.userVerification == .preferred)
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
    ])
    func finishAuthenticationFailsIfCredentialTypeIsInvalid(keyConfiguration: TestKeyConfiguration) throws {
        #expect(throws: WebAuthnError.invalidAssertionCredentialType) {
            try finishAuthentication(
                signature: keyConfiguration.signer.signature,
                type: "invalid",
                credentialPublicKey: keyConfiguration.credentialPublicKey
            )
        }
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
    ])
    func finishAuthenticationFailsIfClientDataJSONDecodingFails(keyConfiguration: TestKeyConfiguration) throws {
        #expect(throws: DecodingError.self) {
            try finishAuthentication(
                clientDataJSON: [0],
                signature: keyConfiguration.signer.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey
            )
        }
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
    ])
    func finishAuthenticationFailsIfCeremonyTypeDoesNotMatch(keyConfiguration: TestKeyConfiguration) throws {
        var clientDataJSON = TestClientDataJSON()
        clientDataJSON.type = "webauthn.create"
        #expect(throws: CollectedClientData.CollectedClientDataVerifyError.ceremonyTypeDoesNotMatch) {
            try finishAuthentication(
                clientDataJSON: clientDataJSON.jsonBytes,
                signature: keyConfiguration.signer.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey
            )
        }
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
    ])
    func finishAuthenticationFailsIfRelyingPartyIDHashDoesNotMatch(keyConfiguration: TestKeyConfiguration) throws {
        #expect(throws: WebAuthnError.relyingPartyIDHashDoesNotMatch) {
            try finishAuthentication(
                authenticatorData: TestAuthDataBuilder()
                    .validAuthenticationMock()
                    .relyingPartyIDHash(fromRelyingPartyID: "wrong-id.org")
                    .build()
                    .byteArrayRepresentation,
                signature: keyConfiguration.signer.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey
            )
        }
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
    ])
    func finishAuthenticationFailsIfUserPresentFlagIsNotSet(keyConfiguration: TestKeyConfiguration) throws {
        #expect(throws: WebAuthnError.userPresentFlagNotSet) {
            try finishAuthentication(
                authenticatorData: TestAuthDataBuilder()
                    .validAuthenticationMock()
                    .flags(0b10000000)
                    .build()
                    .byteArrayRepresentation,
                signature: keyConfiguration.signer.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey
            )
        }
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
    ])
    func finishAuthenticationFailsIfUserIsNotVerified(keyConfiguration: TestKeyConfiguration) throws {
        #expect(throws: WebAuthnError.userVerifiedFlagNotSet) {
            try finishAuthentication(
                authenticatorData: TestAuthDataBuilder()
                    .validAuthenticationMock()
                    .flags(0b10000001)
                    .build()
                    .byteArrayRepresentation,
                signature: keyConfiguration.signer.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey,
                requireUserVerification: true
            )
        }
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
    ])
    func finishAuthenticationFailsIfCredentialCounterIsNotUpToDate(keyConfiguration: TestKeyConfiguration) throws {
        #expect(throws: WebAuthnError.potentialReplayAttack) {
            try finishAuthentication(
                authenticatorData: TestAuthDataBuilder()
                    .validAuthenticationMock()
                    .counter([0, 0, 0, 1])  // signCount = 1
                    .build()
                    .byteArrayRepresentation,
                signature: keyConfiguration.signer.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey,
                credentialCurrentSignCount: 2
            )
        }
    }

    @Test(
        arguments: zip(
            [TestKeyConfiguration.ecdsa, TestKeyConfiguration.rsa],
            [COSEAlgorithmIdentifier.algES256, COSEAlgorithmIdentifier.algRS256]
        )
    )
    func finishAuthenticationSucceeds(
        keyConfiguration: TestKeyConfiguration,
        expectedAlgorithm: COSEAlgorithmIdentifier
    ) throws {
        let credentialID = TestConstants.mockCredentialID
        let oldSignCount: UInt32 = 0

        let authenticatorData = TestAuthDataBuilder()
            .validAuthenticationMock()
            .counter([0, 0, 0, 1])
            .build()
            .byteArrayRepresentation

        // Create a signature. This part is usually performed by the authenticator

        // ATTENTION: It is very important that we encode `TestClientDataJSON` only once!!! Subsequent calls to
        // `jsonBytes` will result in different json (and thus the signature verification will fail)
        // This has already cost me hours of troubleshooting twice
        let clientData = TestClientDataJSON(type: "webauthn.get").jsonBytes
        let clientDataHash = SHA256.hash(data: clientData)
        let signatureBase = Data(authenticatorData) + clientDataHash
        let signature = try keyConfiguration.signer.sign(data: signatureBase)

        let verifiedAuthentication = try finishAuthentication(
            credentialID: credentialID,
            clientDataJSON: clientData,
            authenticatorData: authenticatorData,
            signature: [UInt8](signature),
            credentialPublicKey: keyConfiguration.credentialPublicKey,
            credentialCurrentSignCount: oldSignCount
        )

        #expect(verifiedAuthentication.credentialID == credentialID.base64URLEncodedString())
        #expect(verifiedAuthentication.newSignCount == oldSignCount + 1)
        #expect(verifiedAuthentication.algorithm == expectedAlgorithm)
    }

    // MARK: - Allowed algorithms

    @Test(
        arguments: zip(
            [TestKeyConfiguration.ecdsa, TestKeyConfiguration.rsa],
            [COSEAlgorithmIdentifier.algES256, COSEAlgorithmIdentifier.algRS256]
        )
    )
    func finishAuthenticationSucceedsWhenAlgorithmIsAllowed(
        keyConfiguration: TestKeyConfiguration,
        algorithm: COSEAlgorithmIdentifier
    ) throws {
        let assertion = try signedAssertion(keyConfiguration: keyConfiguration)
        let verified = try finishAuthentication(
            clientDataJSON: assertion.clientData,
            authenticatorData: assertion.authenticatorData,
            signature: assertion.signature,
            credentialPublicKey: keyConfiguration.credentialPublicKey,
            allowedAlgorithms: [algorithm]
        )
        #expect(verified.algorithm == algorithm)
    }

    @Test(arguments: [TestKeyConfiguration.ecdsa, TestKeyConfiguration.rsa])
    func finishAuthenticationRejectsAlgorithmNotInAllowedSet(keyConfiguration: TestKeyConfiguration) throws {
        // The signature is valid, so the only reason to fail is the policy.
        let assertion = try signedAssertion(keyConfiguration: keyConfiguration)
        #expect(throws: WebAuthnError.credentialAlgorithmNotAllowed) {
            try finishAuthentication(
                clientDataJSON: assertion.clientData,
                authenticatorData: assertion.authenticatorData,
                signature: assertion.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey,
                allowedAlgorithms: [.algPS512]
            )
        }
    }

    @Test(arguments: [TestKeyConfiguration.ecdsa, TestKeyConfiguration.rsa])
    func finishAuthenticationWithEmptyAllowedSetRejectsEverything(keyConfiguration: TestKeyConfiguration) throws {
        let assertion = try signedAssertion(keyConfiguration: keyConfiguration)
        #expect(throws: WebAuthnError.credentialAlgorithmNotAllowed) {
            try finishAuthentication(
                clientDataJSON: assertion.clientData,
                authenticatorData: assertion.authenticatorData,
                signature: assertion.signature,
                credentialPublicKey: keyConfiguration.credentialPublicKey,
                allowedAlgorithms: []
            )
        }
    }

    @Test
    func finishAuthenticationRejectsRS1ByDefault() throws {
        let rs1PublicKey = TestCredentialPublicKeyBuilder().validMockRSA().alg(.algRS1).buildAsByteArray()
        let assertion = try signedAssertion(keyConfiguration: .rsa)
        #expect(throws: WebAuthnError.credentialAlgorithmNotAllowed) {
            try finishAuthentication(
                clientDataJSON: assertion.clientData,
                authenticatorData: assertion.authenticatorData,
                signature: assertion.signature,
                credentialPublicKey: rs1PublicKey
            )
        }
    }

    // MARK: - RSA digests

    static let rsaAlgorithms: [COSEAlgorithmIdentifier] = [
        .algRS1, .algRS256, .algRS384, .algRS512,
        .algPS256, .algPS384, .algPS512,
    ]

    /// Each RSA algorithm authenticates when the authenticator signs with that algorithm's own digest. This covers
    /// RS1 too, which is refused by default and so has to be allowed explicitly.
    @Test(arguments: rsaAlgorithms)
    func finishAuthenticationSucceedsForEveryRSAAlgorithm(algorithm: COSEAlgorithmIdentifier) throws {
        let assertion = try signedAssertion(rsaSigningAlgorithm: algorithm)
        let verified = try finishAuthentication(
            clientDataJSON: assertion.clientData,
            authenticatorData: assertion.authenticatorData,
            signature: assertion.signature,
            credentialPublicKey: TestCredentialPublicKeyBuilder().validMockRSA().alg(algorithm).buildAsByteArray(),
            allowedAlgorithms: [algorithm]
        )
        #expect(verified.algorithm == algorithm)
    }

    /// The digest comes from the credential's algorithm, not from the signature: a signature made with another
    /// algorithm's digest or padding is invalid, although the RSA key is the same.
    @Test(arguments: rsaAlgorithms, rsaAlgorithms)
    func finishAuthenticationRejectsASignatureMadeWithAnotherRSAAlgorithm(
        declared: COSEAlgorithmIdentifier,
        signedWith: COSEAlgorithmIdentifier
    ) throws {
        guard declared != signedWith else { return }
        let assertion = try signedAssertion(rsaSigningAlgorithm: signedWith)
        #expect(throws: WebAuthnError.invalidSignature) {
            try finishAuthentication(
                clientDataJSON: assertion.clientData,
                authenticatorData: assertion.authenticatorData,
                signature: assertion.signature,
                credentialPublicKey: TestCredentialPublicKeyBuilder().validMockRSA().alg(declared).buildAsByteArray(),
                allowedAlgorithms: [declared]
            )
        }
    }

    /// A stored RSA key under 2048 bits is refused by this library, with its own error, whatever swift-crypto would
    /// have made of the key. The signature is never looked at, so any bytes will do.
    @Test
    func finishAuthenticationRejectsAnRSAKeyShorterThan2048Bits() throws {
        let assertion = try signedAssertion(keyConfiguration: .rsa)
        #expect(throws: WebAuthnError.rsaModulusTooSmall) {
            try finishAuthentication(
                clientDataJSON: assertion.clientData,
                authenticatorData: assertion.authenticatorData,
                signature: assertion.signature,
                credentialPublicKey: CredentialPublicKeyTests.rsaKey(
                    modulus: CredentialPublicKeyTests.realRSAModulusOf1024Bits
                )
            )
        }
    }

    @Test(arguments: [TestKeyConfiguration.ecdsa, TestKeyConfiguration.rsa])
    func finishAuthenticationFailsIfSignatureIsInvalid(keyConfiguration: TestKeyConfiguration) throws {
        let assertion = try signedAssertion(keyConfiguration: keyConfiguration)
        // Well-formed, but over different data.
        let wrongSignature = [UInt8](try keyConfiguration.signer.sign(data: Data("other data".utf8)))
        #expect(throws: WebAuthnError.invalidSignature) {
            try finishAuthentication(
                clientDataJSON: assertion.clientData,
                authenticatorData: assertion.authenticatorData,
                signature: wrongSignature,
                credentialPublicKey: keyConfiguration.credentialPublicKey
            )
        }
    }

    /// The policy is applied before the signature is verified, so `credentialAlgorithmNotAllowed` is reported even
    /// when the signature is invalid. The error is therefore no evidence that the caller holds the private key.
    @Test(arguments: [TestKeyConfiguration.ecdsa, TestKeyConfiguration.rsa])
    func finishAuthenticationChecksPolicyBeforeSignature(keyConfiguration: TestKeyConfiguration) throws {
        let assertion = try signedAssertion(keyConfiguration: keyConfiguration)
        let wrongSignature = [UInt8](try keyConfiguration.signer.sign(data: Data("other data".utf8)))
        #expect(throws: WebAuthnError.credentialAlgorithmNotAllowed) {
            try finishAuthentication(
                clientDataJSON: assertion.clientData,
                authenticatorData: assertion.authenticatorData,
                signature: wrongSignature,
                credentialPublicKey: keyConfiguration.credentialPublicKey,
                allowedAlgorithms: [.algPS512]
            )
        }
    }

    @Test
    func supportedAlgorithmSetIsPinned() {
        // A literal, so that changing what authentication accepts by default is a deliberate edit here too.
        let expected: Set<COSEAlgorithmIdentifier> = [
            .algES256, .algES384, .algES512,
            .algRS256, .algRS384, .algRS512,
            .algPS256, .algPS384, .algPS512,
        ]
        #expect(Set<COSEAlgorithmIdentifier>.supported == expected)
        #expect(Set<COSEAlgorithmIdentifier>.supported == Set([PublicKeyCredentialParameters].supported.map(\.alg)))
    }

    /// A valid assertion signed by `keyConfiguration`'s private key, with a sign count of 1.
    private func signedAssertion(
        keyConfiguration: TestKeyConfiguration
    ) throws -> (authenticatorData: [UInt8], clientData: [UInt8], signature: [UInt8]) {
        let authenticatorData = TestAuthDataBuilder()
            .validAuthenticationMock()
            .counter([0, 0, 0, 1])
            .build()
            .byteArrayRepresentation
        // Encode the client data once: re-encoding can reorder keys and invalidate the signature.
        let clientData = TestClientDataJSON(type: "webauthn.get").jsonBytes
        let signatureBase = Data(authenticatorData) + SHA256.hash(data: clientData)
        let signature = try keyConfiguration.signer.sign(data: signatureBase)
        return (authenticatorData, clientData, [UInt8](signature))
    }

    /// A valid assertion signed by the test RSA key as an authenticator using `algorithm` would sign it.
    private func signedAssertion(
        rsaSigningAlgorithm algorithm: COSEAlgorithmIdentifier
    ) throws -> (authenticatorData: [UInt8], clientData: [UInt8], signature: [UInt8]) {
        let authenticatorData = TestAuthDataBuilder()
            .validAuthenticationMock()
            .counter([0, 0, 0, 1])
            .build()
            .byteArrayRepresentation
        // Encode the client data once: re-encoding can reorder keys and invalidate the signature.
        let clientData = TestClientDataJSON(type: "webauthn.get").jsonBytes
        // The client data hash is always SHA-256 (WebAuthn §7.2); only the signature's own digest varies.
        let signatureBase = Data(authenticatorData) + SHA256.hash(data: clientData)
        let signature = try TestRSAKeyPair.sign(data: signatureBase, algorithm: algorithm)
        return (authenticatorData, clientData, signature)
    }

    /// Using the default parameters `finishAuthentication` should succeed.
    private func finishAuthentication(
        credentialID: [UInt8] = TestConstants.mockCredentialID,
        clientDataJSON: [UInt8] = TestClientDataJSON(type: "webauthn.get").jsonBytes,
        authenticatorData: [UInt8] = TestAuthDataBuilder().validAuthenticationMock().build().byteArrayRepresentation,
        signature: [UInt8],
        userHandle: [UInt8]? = "36323638424436452d303831452d344331312d413743332d334444304146333345433134".hexadecimal!,
        attestationObject: [UInt8]? = nil,
        authenticatorAttachment: AuthenticatorAttachment? = .platform,
        type: CredentialType = .publicKey,
        expectedChallenge: [UInt8] = TestConstants.mockChallenge,
        credentialPublicKey: [UInt8],
        credentialCurrentSignCount: UInt32 = 0,
        requireUserVerification: Bool = false,
        allowedAlgorithms: Set<COSEAlgorithmIdentifier> = .supported
    ) throws -> VerifiedAuthentication {
        try webAuthnManager.finishAuthentication(
            credential: AuthenticationCredential(
                id: credentialID.base64URLEncodedString(),
                rawID: credentialID,
                response: AuthenticatorAssertionResponse(
                    clientDataJSON: clientDataJSON,
                    authenticatorData: authenticatorData,
                    signature: signature,
                    userHandle: userHandle,
                    attestationObject: attestationObject
                ),
                authenticatorAttachment: authenticatorAttachment,
                type: type
            ),
            expectedChallenge: expectedChallenge,
            credentialPublicKey: credentialPublicKey,
            credentialCurrentSignCount: credentialCurrentSignCount,
            requireUserVerification: requireUserVerification,
            allowedAlgorithms: allowedAlgorithms
        )
    }
}
